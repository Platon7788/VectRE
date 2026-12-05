//! Локальная сводка функции (CS-1): входы, `may_write`, сохранение любого
//! регистра с видом доказательства, выходы и точки вызова — на настоящем SSA
//! из ассемблера, Win64 и x86.

mod common;
use common::{ORIGIN, ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RAX, RBX, RCX, RDX, RSI, xmm};
use vect_decomp::frame::analyze_frame;
use vect_decomp::signature::{
    KeptHow, LocalSummary, Proof, SITES_MAX, WriteBy, local_summary, summary_registers,
};
use vect_decomp::{Budget, DiagnosticKind};
use vect_ir::Varnode;

const FP: [u8; 32] = [7; 32];

fn summary(bits: u32, ssa: &vect_ir::SsaFunc) -> LocalSummary {
    let abi = Abi::for_bits(bits);
    let fr = analyze_frame(ssa, &abi, budget()).value;
    let p = local_summary(ssa, &fr, &abi, FP, budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn written(s: &LocalSummary, r: Varnode) -> Option<WriteBy> {
    s.may_write.iter().find(|w| w.reg == r).map(|w| w.by)
}

/// Каждый регистр режима — ровно в одном из двух списков.
fn assert_partition(bits: u32, s: &LocalSummary) {
    for r in summary_registers(&Abi::for_bits(bits)) {
        let w = written(s, r).is_some();
        let k = s.keeps(r).is_some();
        assert!(w ^ k, "{r:?}: may_write {w}, preserved {k}");
    }
}

/// Листовая: `lea eax, [rcx+rdx]; ret` — входы rcx, rdx; портит только rax;
/// rcx (волатильный по ABI) не тронут и потому сохранён — то, чего ABI не
/// скажет; доказано целиком (вызовов нет).
#[test]
fn a_leaf_keeps_every_register_it_does_not_write() {
    let ssa = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx))?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(s.inputs, vec![RCX, RDX]);
    assert_eq!(written(&s, RAX), Some(WriteBy::Own));
    assert_eq!(s.may_write.len(), 1, "{:?}", s.may_write);
    let kept = s.keeps(RCX).expect("rcx не тронут");
    assert_eq!((kept.how, kept.proof), (KeptHow::Untouched, Proof::Proven));
    assert_eq!(s.outputs, vec![RAX]);
    assert_eq!(s.fingerprint, FP);
    assert!(s.calls.is_empty() && !s.noreturn && !s.exits_assumed);
    assert_partition(64, &s);
}

/// `push rbx … pop rbx`: rbx переписан, но восстановлен из слота `Saved`.
#[test]
fn a_pushed_and_popped_register_is_restored() {
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.mov(rbx, rcx)?;
        a.lea(rax, qword_ptr(rbx + 1))?;
        a.pop(rbx)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    let kept = s.keeps(RBX).expect("rbx восстановлен");
    assert_eq!((kept.how, kept.proof), (KeptHow::Restored, Proof::Proven));
    assert_eq!(written(&s, RAX), Some(WriteBy::Own));
    assert_partition(64, &s);
}

/// Сохранение в кадр `mov [rsp+k], rsi` и чтение обратно — тоже восстановление.
#[test]
fn a_register_saved_into_the_frame_is_restored() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.mov(qword_ptr(rsp + 0x20), rsi)?;
        a.mov(rsi, rcx)?;
        a.lea(rax, qword_ptr(rsi + 2))?;
        a.mov(rsi, qword_ptr(rsp + 0x20))?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(s.keeps(RSI).map(|k| k.how), Some(KeptHow::Restored));
    assert_partition(64, &s);
}

/// Регистр без восстановления — испорчен самой функцией.
#[test]
fn an_overwritten_nonvolatile_register_is_written_by_the_function() {
    let ssa = build(64, |a| {
        a.mov(rbx, rcx)?;
        a.mov(rax, rbx)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, RBX), Some(WriteBy::Own));
    assert!(s.keeps(RBX).is_none());
    assert_partition(64, &s);
}

/// Вызов: волатильные после него — результат вызова (`Call`), неволатильные
/// проходят насквозь и сохранены лишь по допущению о вызываемом.
#[test]
fn a_call_clobbers_volatiles_and_assumes_the_rest() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, RAX), Some(WriteBy::Call));
    assert_eq!(written(&s, RCX), Some(WriteBy::Call));
    let kept = s.keeps(RBX).expect("rbx сквозь вызов");
    assert_eq!(kept.proof, Proof::AssumedCallee);
    assert_eq!(s.calls.len(), 1);
    assert!(!s.calls[0].tail);
    assert!(s.calls[0].target.is_some());
    assert_partition(64, &s);
}

/// Рекурсия: цель вызова — вход самой функции.
#[test]
fn a_recursive_call_names_its_own_entry() {
    let ssa = build(64, |a| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.set_label(&mut top)?;
        a.test(ecx, ecx)?;
        a.je(done)?;
        a.sub(rsp, 40)?;
        a.dec(ecx)?;
        a.call(top)?;
        a.add(rsp, 40)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(s.calls.iter().map(|c| c.target).collect::<Vec<_>>(), vec![Some(ORIGIN)]);
    assert_eq!(s.inputs, vec![RCX]);
    assert_partition(64, &s);
}

/// Хвостовой переход наружу: выход предположен, цель названа, сохранение —
/// по допущению о цели.
#[test]
fn a_tail_jump_is_an_assumed_exit_with_its_target() {
    let target = ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.mov(ecx, 1)?;
        a.jmp(target)
    });
    let s = summary(64, &ssa);
    assert!(s.exits_assumed);
    assert_eq!(s.calls.len(), 1);
    assert!(s.calls[0].tail);
    assert_eq!(s.calls[0].target, Some(target));
    assert_eq!(written(&s, RCX), Some(WriteBy::Own));
    assert_eq!(s.keeps(RBX).map(|k| k.proof), Some(Proof::AssumedCallee));
}

/// Цикл: значение витка ходит по φ — обход не зацикливается, rax испорчен,
/// rbx не тронут.
#[test]
fn a_loop_phi_does_not_hide_a_write() {
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut l)?;
        a.inc(eax)?;
        a.cmp(eax, ecx)?;
        a.jl(l)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, RAX), Some(WriteBy::Own));
    assert_eq!(s.keeps(RBX).map(|k| (k.how, k.proof)), Some((KeptHow::Untouched, Proof::Proven)));
    assert_partition(64, &s);
}

/// xmm: записанный вещественный регистр — в `may_write` и выход `xmm0`;
/// `addsd` keeps the upper lanes of the incoming `xmm0` — a read, no
/// output (review 0631c4c0 #2).
#[test]
fn a_written_xmm_register_is_an_output() {
    let ssa = build(64, |a| {
        a.movapd(xmm0, xmm1)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, xmm(0)), Some(WriteBy::Own));
    assert!(s.outputs.contains(&xmm(0)));
    assert!(s.inputs.contains(&xmm(1)));
    assert!(s.keeps(xmm(6)).is_some());
    let ssa = build(64, |a| {
        a.addsd(xmm0, xmm1)?;
        a.ret()
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, xmm(0)), Some(WriteBy::Own));
    assert!(!s.outputs.contains(&xmm(0)));
}

/// Review 850a2460 #4: more calls than [`SITES_MAX`] in all, the incoming
/// `rax` written before any of them — still an output; the same calls
/// reached by it (each callee may hand it back to the next) — none: past
/// `SITES_MAX` sites reached nothing is proven.
#[test]
fn only_the_calls_the_incoming_value_reaches_count_against_the_cap() {
    let shape = |first_write: bool| {
        build(64, move |a| {
            a.sub(rsp, 0x28)?;
            if first_write {
                a.xor(eax, eax)?;
            }
            for _ in 0..SITES_MAX + 8 {
                a.call(ORIGIN + 0x10_0000)?;
            }
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        })
    };
    let s = summary(64, &shape(true));
    assert!(s.outputs.contains(&RAX), "{:?}", s.ret_deps);
    let s = summary(64, &shape(false));
    assert!(!s.outputs.contains(&RAX));
    assert!(s.ret_deps.iter().any(|d| d.reg == RAX && d.overflow), "{:?}", s.ret_deps);
}

/// x86 stdcall: `push esi … pop esi; ret 4` — esi восстановлен, снятие 4,
/// стековый вход — первый аргумент над адресом возврата.
#[test]
fn x86_stdcall_restores_esi_and_purges_its_argument() {
    let ssa = build(32, |a| {
        a.push(esi)?;
        a.mov(esi, dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esi + 1))?;
        a.pop(esi)?;
        a.ret_1(4)
    });
    let s = summary(32, &ssa);
    assert_eq!(s.purge, 4);
    assert_eq!(s.stack_inputs, vec![4]);
    assert_eq!(s.keeps(RSI).map(|k| k.how), Some(KeptHow::Restored));
    assert_eq!(written(&s, RAX), Some(WriteBy::Own));
    assert_partition(32, &s);
    let _ = ORIGIN32;
}

/// Бюджет кончился — сводка «ничего не известно» с причиной, а не
/// наполовину классифицированные регистры.
#[test]
fn an_exhausted_budget_gives_the_bottom_summary() {
    let ssa = build(64, |a| {
        a.mov(rbx, rcx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let tiny = Budget { ops: 1, ..budget() };
    let p = local_summary(&ssa, &fr, &abi, FP, tiny);
    assert!(!p.done);
    assert_eq!(p.diagnostics[0].kind, DiagnosticKind::BudgetExhausted);
    assert_eq!(p.value, LocalSummary::bottom(FP));
}

/// Хвост отдаёт цели и волатильные ABI: нетронутый `rdx` перед `jmp` —
/// испорчен целью по допущению, как после `call`.
#[test]
fn a_tail_leaves_volatile_registers_to_its_target() {
    let ssa = build(64, |a| {
        a.mov(ecx, 1)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, RDX), Some(WriteBy::Call));
    assert_eq!(written(&s, xmm(0)), Some(WriteBy::Call));
    assert_eq!(s.keeps(RSI).map(|k| k.proof), Some(Proof::AssumedCallee));
    assert_partition(64, &s);
}

/// Возврат и хвост в одной функции: выходы — оба, и регистр, испорченный
/// только на пути к хвосту, испорчен.
#[test]
fn a_tail_beside_a_return_is_an_exit_too() {
    let ssa = build(64, |a| {
        let mut tail = a.create_label();
        a.test(ecx, ecx)?;
        a.jne(tail)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut tail)?;
        a.mov(r8d, 5)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let s = summary(64, &ssa);
    assert!(!s.exits_assumed);
    assert_eq!(written(&s, vect_decomp::abi::R8), Some(WriteBy::Own));
    assert_eq!(s.keeps(RBX).map(|k| k.proof), Some(Proof::AssumedCallee));
    assert_partition(64, &s);
}

/// Переход через регистр без известных целей — выход в чужую функцию.
#[test]
fn an_indirect_jump_without_targets_is_an_exit() {
    let ssa = build(64, |a| {
        a.mov(eax, ecx)?;
        a.jmp(rdx)
    });
    let s = summary(64, &ssa);
    assert_eq!(written(&s, RAX), Some(WriteBy::Own));
    assert!(!s.may_write.iter().any(|w| w.by == WriteBy::Unknown));
    assert_partition(64, &s);
}
