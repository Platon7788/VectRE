//! High против SSA на стыках, которые открыли куски `.pdata` и хвосты в
//! чужое начало (`lua-x64-O2`): φ флага, результат вызова после следующего
//! вызова, аргумент φ, определённый выше своего ребра.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::high::{HighFunc, build_high};
use vect_decomp::{Abi, Signature, eval_high};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::states::states;

const STATES: usize = 8;
const CALLEE: u64 = 0x1_4000_2000;

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let fr = vect_decomp::analyze_frame(ssa, &abi, budget()).value;
    let p = build_high(ssa, &fr, &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

/// Все 16 GPR и исход — как у SSA на первых восьми состояниях.
fn agree_on_every_gpr(ssa: &SsaFunc, high: &HighFunc) {
    let mut compared = 0;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let mut m_ssa = seed_machine(st, 64, None);
        let mut m_high = seed_machine(st, 64, None);
        let s = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let h = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end);
        assert_eq!(s, h, "состояние #{i}");
        if s.is_err() {
            continue;
        }
        compared += 1;
        for g in 0..16u64 {
            let vn = Varnode::reg(g * 8, 8);
            let (a, b) = (m_ssa.read(&vn).unwrap(), m_high.read(&vn).unwrap());
            assert_eq!(a, b, "состояние #{i}: GPR #{g} SSA {a:#x} High {b:#x}");
        }
    }
    assert!(compared > 0, "ни одно состояние не дошло до конца");
}

/// `cmp …; jmp join` и `cmp …; join: sete al` (общий хвост MSVC,
/// `luaV_equalobj`): φ ZF без слота у входов пишется на рёбрах, иначе
/// `sete` читает флаг машины, который High не писал.
#[test]
fn a_flag_merged_at_a_shared_setcc_tail_is_written_on_both_edges() {
    let ssa = build(64, |a| {
        let mut other = a.create_label();
        let mut join = a.create_label();
        a.test(r9d, r9d)?;
        a.jz(other)?;
        a.xor(eax, eax)?;
        a.cmp(ecx, edx)?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.xor(eax, eax)?;
        a.cmp(ecx, r8d)?;
        a.set_label(&mut join)?;
        a.sete(al)?;
        a.ret()
    });
    agree_on_every_gpr(&ssa, &from_ssa(&ssa));
}

/// Результат первого вызова, который протяжка копий оставила в `rax` вместо
/// `rbx` (`lua_newstate`): второй вызов его не портит.
#[test]
fn a_call_result_read_after_the_next_call_keeps_its_value() {
    let ssa = build(64, |a| {
        a.push(rbx)?;
        a.sub(rsp, 32)?;
        a.call(CALLEE)?;
        a.mov(rbx, rax)?;
        a.call(CALLEE)?;
        a.lea(rax, qword_ptr(rbx + 8))?;
        a.add(rsp, 32)?;
        a.pop(rbx)?;
        a.ret()
    });
    agree_on_every_gpr(&ssa, &from_ssa(&ssa));
}

/// Аргумент φ `r10`, определённый во входе, а в `r10` положенный только
/// одной ветвью (`luaK_nil`: `movsxd rax, …; … mov r10, rax`): запись r10
/// во входе портила бы r10 входа на второй ветви.
#[test]
fn a_phi_argument_defined_above_its_edge_does_not_write_the_slot_early() {
    let ssa = build(64, |a| {
        let mut skip = a.create_label();
        let mut join = a.create_label();
        a.movsxd(rax, ecx)?;
        a.cmp(eax, edx)?;
        a.jle(skip)?;
        a.mov(r10, rax)?;
        a.jmp(join)?;
        a.set_label(&mut skip)?;
        a.lea(r9, qword_ptr(rdx + 4))?;
        a.set_label(&mut join)?;
        a.mov(eax, 7)?;
        a.ret()
    });
    agree_on_every_gpr(&ssa, &from_ssa(&ssa));
}

/// φ `rax` стыка двух вызовов, которую читают после вызова в следующем
/// блоке (`lua_pushlstring`: `mov rdi, rax; …; call luaC_step; lea rax,
/// [rdi+18h]`): на входе в чужой блок φ не перечитывается из испорченного
/// `rax`.
#[test]
fn a_phi_of_one_block_is_not_reread_on_entry_to_another() {
    let ssa = build(64, |a| {
        let mut other = a.create_label();
        let mut join = a.create_label();
        let mut done = a.create_label();
        a.push(rdi)?;
        a.sub(rsp, 32)?;
        a.test(r8, r8)?;
        a.jne(other)?;
        a.call(CALLEE)?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.call(CALLEE + 0x10)?;
        a.set_label(&mut join)?;
        a.mov(rdi, rax)?;
        a.test(edx, edx)?;
        a.jle(done)?;
        a.call(CALLEE + 0x20)?;
        a.set_label(&mut done)?;
        a.lea(rax, qword_ptr(rdi + 0x18))?;
        a.add(rsp, 32)?;
        a.pop(rdi)?;
        a.ret()
    });
    agree_on_every_gpr(&ssa, &from_ssa(&ssa));
}
