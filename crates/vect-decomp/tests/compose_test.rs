//! Полная сводка (CS-2): локальная сводка ⊕ сводки вызываемых — на
//! настоящем SSA из ассемблера. Вызываемый — сводка, собранная вручную;
//! неподвижная точка взаимной рекурсии — итерациями [`compose`] от
//! оптимистичной головы, как это делает salsa.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, R8, RAX, RBX, RCX, RDX, xmm};
use vect_decomp::frame::analyze_frame;
use vect_decomp::signature::{
    Callee, Kept, KeptHow, LocalSummary, Proof, Summary, WriteBy, Written, compose, local_summary,
    summary_registers,
};
use vect_ir::Varnode;

fn local(ssa: &vect_ir::SsaFunc) -> LocalSummary {
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(ssa, &abi, budget()).value;
    let p = local_summary(ssa, &fr, &abi, [0; 32], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

/// Сводка вызываемого: портит `writes`, остальное сохраняет доказанно.
fn callee(writes: &[Varnode], inputs: &[Varnode], outputs: &[Varnode]) -> Summary {
    let abi = Abi::for_bits(64);
    let all = summary_registers(&abi);
    Summary {
        inputs: inputs.to_vec(),
        stack_inputs: Vec::new(),
        may_write: writes.iter().map(|&reg| Written { reg, by: WriteBy::Own }).collect(),
        preserved: all
            .into_iter()
            .filter(|r| !writes.contains(r))
            .map(|reg| Kept { reg, how: KeptHow::Untouched, proof: Proof::Proven })
            .collect(),
        outputs: outputs.to_vec(),
        ignores: outputs.to_vec(),
        purge: 0,
        noreturn: false,
        spilled: Vec::new(),
    }
}

/// Каждая точка — этот вызываемый.
fn with(l: &LocalSummary, c: &Summary) -> Summary {
    compose(l, &Abi::for_bits(64), |_| Callee::Known(c))
}

fn unknown(l: &LocalSummary) -> Summary {
    compose(l, &Abi::for_bits(64), |_| Callee::Unknown)
}

fn written(s: &Summary, r: Varnode) -> Option<WriteBy> {
    s.may_write.iter().find(|w| w.reg == r).map(|w| w.by)
}

fn assert_partition(s: &Summary) {
    for r in summary_registers(&Abi::for_bits(64)) {
        assert!(s.writes(r) ^ s.keeps(r).is_some(), "{r:?}: {s:?}");
    }
}

/// `sub rsp, 40; call g; add rsp, 40; ret`.
fn calls_g() -> vect_ir::SsaFunc {
    build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    })
}

/// Неизвестный вызываемый — ровно классификация CS-1 (ABI).
#[test]
fn an_unknown_callee_gives_the_abi_classification() {
    let l = local(&calls_g());
    let s = unknown(&l);
    for w in &l.may_write {
        assert_eq!(written(&s, w.reg), Some(w.by), "{w:?}");
    }
    for k in &l.preserved {
        assert_eq!(s.keeps(k.reg), Some(*k));
    }
    assert_eq!(s.inputs, l.inputs);
    // `rax` reaches `g`, which may keep it: no output, nothing ignored.
    assert_eq!(l.outputs, vec![RAX, xmm(0)]);
    assert!(s.outputs.is_empty() && s.ignores.is_empty(), "{s:?}");
    assert_partition(&s);
}

/// Вызываемый, который `rcx` не трогает: волатильный `rcx` у вызывающего
/// сохранён — доказанно, сводкой вызываемого, а не ABI.
#[test]
fn a_volatile_the_callee_does_not_touch_is_preserved() {
    let l = local(&calls_g());
    assert_eq!(l.may_write.iter().find(|w| w.reg == RCX).map(|w| w.by), Some(WriteBy::Call));
    let s = with(&l, &callee(&[RAX], &[], &[RAX]));
    let k = s.keeps(RCX).expect("rcx сохранён вызываемым");
    assert_eq!((k.how, k.proof), (KeptHow::Untouched, Proof::Proven));
    assert_eq!(written(&s, RAX), Some(WriteBy::Call));
    assert_eq!(s.keeps(RBX).map(|k| k.proof), Some(Proof::Proven));
    assert_partition(&s);
}

/// Вызываемый портит неволатильный `rbx` (не по ABI): вызывающий, у
/// которого `rbx` проходит сквозь вызов молча, — тоже портит.
#[test]
fn a_callee_writing_a_nonvolatile_spoils_the_caller() {
    let l = local(&calls_g());
    assert!(l.keeps(RBX).is_some());
    let s = with(&l, &callee(&[RAX, RBX], &[], &[]));
    assert_eq!(written(&s, RBX), Some(WriteBy::Call));
    assert_partition(&s);
}

/// `push rbx … call g … pop rbx`: вызываемый портит `rbx`, а вызывающий его
/// восстанавливает — сохранён, и доказанно.
#[test]
fn a_restored_register_survives_a_spoiling_callee() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.push(rbx)?;
        a.sub(rsp, 32)?;
        a.call(g)?;
        a.add(rsp, 32)?;
        a.pop(rbx)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let l = local(&ssa);
    let s = with(&l, &callee(&[RAX, RBX], &[], &[]));
    let k = s.keeps(RBX).expect("rbx восстановлен");
    assert_eq!((k.how, k.proof), (KeptHow::Restored, Proof::Proven));
    assert_partition(&s);
}

/// `mov ecx, 5; call g`: если `g` `rcx` не трогает, до выхода доходит своя
/// запись — испорчен самой функцией; если пишет — вызовом.
#[test]
fn an_own_write_behind_a_keeping_call_is_own() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(ecx, 5)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let l = local(&ssa);
    assert!(l.deps_of(RCX).is_some_and(|d| d.own_behind));
    assert_eq!(written(&with(&l, &callee(&[RAX], &[], &[])), RCX), Some(WriteBy::Own));
    assert_eq!(written(&with(&l, &callee(&[RAX, RCX], &[], &[])), RCX), Some(WriteBy::Call));
}

/// Функция только передаёт `rcx` вызываемому, который его читает, — `rcx`
/// её вход, хотя сама она его не читает.
#[test]
fn a_register_passed_through_to_a_reading_callee_is_an_input() {
    let l = local(&calls_g());
    assert!(!l.inputs.contains(&RCX));
    let s = with(&l, &callee(&[RAX], &[RCX], &[RAX]));
    assert_eq!(s.inputs, vec![RCX]);
    // Вызываемый `rdx` не читает — и вход не появляется.
    assert!(!s.inputs.contains(&RDX));
}

/// `mov r8, rdx` перед вызовом: вызываемый читает `r8` — вход вызывающего
/// `rdx` (он и так читается локально), а не `r8`.
#[test]
fn a_copied_register_maps_the_callee_input_back_to_its_source() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(r8, rdx)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let l = local(&ssa);
    let s = with(&l, &callee(&[RAX], &[R8], &[]));
    assert!(s.inputs.contains(&RDX));
    assert!(!s.inputs.contains(&R8));
}

/// Возврат — значение вызова: вызываемый `void` — у вызывающего выхода нет;
/// вызываемый с выходом `rax` — есть.
#[test]
fn the_output_follows_the_callee() {
    let l = local(&calls_g());
    assert_eq!(l.outputs, vec![RAX, xmm(0)]);
    assert!(with(&l, &callee(&[RAX], &[], &[])).outputs.is_empty());
    assert_eq!(with(&l, &callee(&[RAX], &[], &[RAX])).outputs, vec![RAX]);
    assert!(unknown(&l).outputs.is_empty());
}

/// Review c9a9b390 #4: `outputs` is what every exit writes on every path
/// into it — `if (c) rax = 0;` writes `rax` on one and hands the entry
/// value on the other; sites lost to the overflow may keep it.
#[test]
fn an_output_is_written_on_every_path() {
    let one_path = build(64, |a| {
        let mut skip = a.create_label();
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.xor(eax, eax)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert!(!local(&one_path).outputs.contains(&RAX));
    let both = build(64, |a| {
        let mut skip = a.create_label();
        a.xor(eax, eax)?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.mov(eax, 1)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert!(local(&both).outputs.contains(&RAX));
    let mut l = local(&calls_g());
    for d in l.ret_deps.iter_mut().filter(|d| d.reg == RAX) {
        d.overflow = true;
        d.sites.clear();
    }
    assert!(!with(&l, &callee(&[RAX], &[], &[RAX])).outputs.contains(&RAX));
}

/// A callee keeping `rax`: writes nothing, reads nothing, defines nothing.
fn keeper() -> Summary {
    let mut c = callee(&[], &[], &[]);
    c.ignores = vec![RAX];
    c
}

/// Review 0631c4c0 #1: an own write and a call's result meeting — in one
/// exit (a φ) or across exits (a `Return` and a tail) — are an output only
/// if the callee defines `rax`; the entry value reaches it and it may keep
/// it.
#[test]
fn an_own_write_beside_a_keeping_call_is_no_output() {
    let phi = build(64, |a| {
        let (mut skip, mut join, mut g) = (a.create_label(), a.create_label(), a.create_label());
        a.sub(rsp, 0x28)?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.xor(eax, eax)?;
        a.jmp(join)?;
        a.set_label(&mut skip)?;
        a.call(g)?;
        a.set_label(&mut join)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let tail = build(64, |a| {
        let mut skip = a.create_label();
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut skip)?;
        a.jmp(ORIGIN + 0x1000)
    });
    for (what, ssa) in [("phi", &phi), ("tail", &tail)] {
        let l = local(ssa);
        assert!(l.outputs.contains(&RAX), "{what}: the candidate: {:?}", l.ret_deps);
        assert!(!with(&l, &keeper()).outputs.contains(&RAX), "{what}");
        assert!(with(&l, &keeper()).ignores.contains(&RAX), "{what}");
        assert!(!unknown(&l).outputs.contains(&RAX), "{what}");
        assert!(with(&l, &callee(&[RAX], &[], &[RAX])).outputs.contains(&RAX), "{what}");
    }
}

/// Review 0631c4c0 #2: a memory round trip of `rax` (a spill and a reload,
/// `push`/`pop`, one path reloading) stores the incoming value — a read:
/// no output, whatever the reload is classified as.
#[test]
fn a_round_trip_of_rax_is_no_output() {
    let spill = build(64, |a| {
        a.mov(qword_ptr(rsp + 8), rax)?;
        a.xor(eax, eax)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.ret()
    });
    let push = build(64, |a| {
        a.push(rax)?;
        a.xor(eax, eax)?;
        a.pop(rax)?;
        a.ret()
    });
    let one_path = build(64, |a| {
        let (mut l, mut r) = (a.create_label(), a.create_label());
        a.mov(qword_ptr(rsp + 8), rax)?;
        a.test(ecx, ecx)?;
        a.jne(l)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.jmp(r)?;
        a.set_label(&mut l)?;
        a.xor(eax, eax)?;
        a.set_label(&mut r)?;
        a.ret()
    });
    for (what, ssa) in [("spill", &spill), ("push", &push), ("one path", &one_path)] {
        let l = local(ssa);
        assert!(!l.outputs.contains(&RAX), "{what}: {:?}", l.ret_deps);
        assert!(!unknown(&l).ignores.contains(&RAX), "{what}");
    }
}

/// A callee before the own write that ignores `rax` (a `void` one) leaves
/// the output standing; one reading `rax`, or one whose result the
/// function reads, does not.
#[test]
fn a_callee_ignoring_rax_before_the_write_keeps_the_output() {
    let ssa = |read: bool| {
        build(64, move |a| {
            let mut g = a.create_label();
            a.sub(rsp, 0x28)?;
            a.call(g)?;
            if read {
                a.mov(qword_ptr(rbx), rax)?;
            }
            a.xor(eax, eax)?;
            a.add(rsp, 0x28)?;
            a.ret()?;
            a.set_label(&mut g)?;
            a.ret()
        })
    };
    let l = local(&ssa(false));
    assert!(with(&l, &keeper()).outputs.contains(&RAX));
    assert!(!with(&l, &callee(&[], &[RAX], &[])).outputs.contains(&RAX));
    assert!(!unknown(&l).outputs.contains(&RAX));
    let l = local(&ssa(true));
    assert!(!with(&l, &keeper()).outputs.contains(&RAX));
    assert!(with(&l, &callee(&[RAX], &[], &[RAX])).outputs.contains(&RAX));
}

/// Хвост в цель, которая `rdx` и `xmm0` не трогает: у переходника они
/// сохранены; цель неизвестна — испорчены по ABI.
#[test]
fn a_tail_takes_its_target_summary() {
    let ssa = build(64, |a| {
        a.mov(ecx, 1)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let l = local(&ssa);
    let s = with(&l, &callee(&[RAX], &[], &[RAX]));
    assert!(s.keeps(RDX).is_some());
    assert!(s.keeps(xmm(0)).is_some());
    assert_eq!(written(&s, RCX), Some(WriteBy::Own));
    assert_eq!(written(&unknown(&l), RDX), Some(WriteBy::Call));
    assert_eq!(s.outputs, vec![RAX], "выход переходника — выход цели");
}

/// Взаимная рекурсия `f ↔ g`: `f` портит `rax`, `g` — `rdx`, обе сохраняют
/// `rcx`. Итерации от оптимистичной головы сходятся за две и дают каждой
/// объединение порчи цикла; `rcx` сохранён у обеих.
#[test]
fn mutual_recursion_converges_to_the_cycle_union() {
    // f: xor eax, eax; test ecx, ecx; je done; call g; done: ret
    // g: xor edx, edx; test ecx, ecx; je done; call f; done: ret
    let body = |write: AsmRegister32, other: u64| {
        build(64, move |a| {
            let mut done = a.create_label();
            a.sub(rsp, 40)?;
            a.xor(write, write)?;
            a.test(ecx, ecx)?;
            a.je(done)?;
            a.call(other)?;
            a.set_label(&mut done)?;
            a.add(rsp, 40)?;
            a.ret()
        })
    };
    let lf = local(&body(eax, ORIGIN + 0x1000));
    let lg = local(&body(edx, ORIGIN + 0x2000));
    let abi = Abi::for_bits(64);
    let mut f = compose(&lf, &abi, |_| Callee::Optimistic);
    let mut g = compose(&lg, &abi, |_| Callee::Optimistic);
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds < 8, "не сошлось");
        let nf = compose(&lf, &abi, |_| Callee::Known(&g));
        let ng = compose(&lg, &abi, |_| Callee::Known(&nf));
        if nf == f && ng == g {
            break;
        }
        (f, g) = (nf, ng);
    }
    assert!(rounds <= 3, "{rounds}");
    for s in [&f, &g] {
        assert!(s.writes(RAX) && s.writes(RDX), "{s:?}");
        assert!(s.keeps(RCX).is_some(), "{s:?}");
        assert!(s.keeps(RBX).is_some_and(|k| k.proof == Proof::Proven));
        assert_partition(s);
    }
}

/// Вариадическая `g(fmt, ...)` спасает `r8`/`r9` в домашние слоты и сама их
/// не читает: это её входы «может читаться», но вызывающему, который
/// передаёт ей только `rcx`, параметров `r8`/`r9` они не добавляют.
#[test]
fn spilled_home_registers_do_not_pass_to_the_caller() {
    let g = build(64, |a| {
        a.mov(qword_ptr(rsp + 0x18), r8)?;
        a.mov(qword_ptr(rsp + 0x20), r9)?;
        a.mov(rax, rcx)?;
        a.ret()
    });
    let lg = local(&g);
    assert!(lg.inputs.contains(&R8), "{:?}", lg.inputs);
    assert!(lg.spilled.contains(&R8) && !lg.spilled.contains(&RCX), "{:?}", lg.spilled);
    let sg = unknown(&lg);
    let s = with(&local(&calls_g()), &sg);
    assert_eq!(s.inputs, vec![RCX]);
}
