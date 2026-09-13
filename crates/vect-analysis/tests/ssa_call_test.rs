//! Вызов в SSA (B0, задача 3): за `Call`/`CallInd` построитель заводит
//! новую версию каждого волатильного слота — `Origin::Call` — и явный
//! возврат стека; DCE вызов не удаляет; чтение после вызова читает версию
//! вызова. Мутация — SSA без версий вызова — расходится с Low у оракула 2.

use iced_x86::code_asm::*;
use vect_analysis::oracle2::{Outcome, compare_one};
use vect_analysis::{CodeSource, LiftedFunc, build_ssa, lift_function, recover_cfg, run_passes};
use vect_disasm::Disassembler;
use vect_ir::{Location, OpCode, Operand, Origin, Space, SsaFunc, SsaOp, ValueId, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_vir_interp::clobber::volatile_slots;
use vect_vir_interp::states::{self, DATA};

const ORIGIN: u64 = 0x1_4000_1000;

const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RBX: Varnode = Varnode { space: Space::Register, offset: 24, size: 8 };
const RSP: Varnode = Varnode { space: Space::Register, offset: 32, size: 8 };

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

fn build(
    bits: u32,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(bits).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(bits);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete());
    let ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    ssa.validate().expect("valid SSA");
    (lifted, ssa)
}

fn ops(ssa: &SsaFunc) -> impl Iterator<Item = &SsaOp> {
    ssa.blocks.iter().flat_map(|b| b.ops.iter())
}

/// Версии слота с источником «вызов».
fn call_defs(ssa: &SsaFunc, slot: Varnode) -> Vec<ValueId> {
    ssa.call_results()
        .values()
        .flatten()
        .copied()
        .filter(|v| ssa.values[v.index()].location == Location::Slot(slot))
        .collect()
}

/// `mov rax, 1; call rbx; mov [DATA], rax; ret` — то, что после вызова
/// читает `rax`, видит результат вызова, а не единицу.
fn store_after_call(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, 1i64)?;
    a.call(rbx)?;
    a.mov(qword_ptr(DATA), rax)?;
    a.ret()
}

#[test]
fn every_volatile_slot_gets_a_call_version_and_no_other_slot_does() {
    let (lifted, ssa) = build(64, store_after_call);
    let call = ops(&ssa).find(|op| op.code == OpCode::CallInd).expect("вызов");
    let results = ssa.call_results();
    let mine = results.get(&call.addr).expect("у вызова есть результаты");
    let slots: Vec<Varnode> = mine
        .iter()
        .map(|v| match ssa.values[v.index()].location {
            Location::Slot(s) => s,
            Location::Scratch => panic!("результат вызова без слота"),
        })
        .collect();
    assert_eq!(slots, volatile_slots(lifted.bits), "ровно волатильные слоты, в их порядке");
    assert!(mine.iter().all(|v| ssa.values[v.index()].origin == Origin::Call { at: call.addr }));
    assert!(call_defs(&ssa, RBX).is_empty(), "rbx неволатильный:\n{ssa}");
    assert!(call_defs(&ssa, RSP).is_empty(), "rsp не результат вызова, а операция:\n{ssa}");
    assert_eq!(results.len(), 1, "один вызов — одна группа результатов");
}

#[test]
fn the_store_after_the_call_reads_the_call_version_of_rax() {
    let (_, ssa) = build(64, store_after_call);
    // Первый `Store` — адрес возврата от самого `call`; нужен последний.
    let store = ops(&ssa).filter(|op| op.code == OpCode::Store).last().expect("store");
    let Operand::Value(v) = store.inputs[1] else { panic!("store читает значение") };
    assert_eq!(ssa.values[v.index()].location, Location::Slot(RAX));
    assert!(matches!(ssa.values[v.index()].origin, Origin::Call { .. }), "{ssa}");
}

#[test]
fn the_call_pops_the_return_address_with_an_explicit_add_to_rsp() {
    // Лифтер кладёт адрес возврата (`rsp = rsp - 8; store`), построитель
    // ставит вслед за вызовом `rsp = rsp + 8` — с адресом вызова.
    let (_, ssa) = build(64, store_after_call);
    let block = &ssa.blocks[0];
    let at = block.ops.iter().position(|op| op.code == OpCode::CallInd).expect("вызов");
    let pop = &block.ops[at + 1];
    assert_eq!(pop.code, OpCode::IntAdd, "{ssa}");
    assert_eq!(pop.addr, block.ops[at].addr);
    assert_eq!(pop.inputs[1], Operand::Const { value: 8, size: 8 });
    let out = pop.output.expect("выход");
    assert_eq!(ssa.values[out.index()].location, Location::Slot(RSP));
}

#[test]
fn in_32_bit_mode_the_pop_is_four_bytes_and_a_partial_write_of_the_slot() {
    let (lifted, ssa) = build(32, |a| {
        a.mov(eax, 1i32)?;
        a.call(ebx)?;
        a.mov(dword_ptr(DATA as u32), eax)?;
        a.ret()
    });
    assert_eq!(lifted.bits, 32);
    let call = ops(&ssa).find(|op| op.code == OpCode::CallInd).expect("вызов");
    let n = ssa.call_results()[&call.addr].len();
    assert_eq!(n, volatile_slots(32).len(), "eax ecx edx, xmm0–7, шесть флагов");
    let add = ops(&ssa)
        .find(|op| op.code == OpCode::IntAdd && op.addr == call.addr)
        .expect("возврат стека");
    assert_eq!(add.inputs[1], Operand::Const { value: 4, size: 4 });
    // Четырёхбайтная запись в восьмибайтный слот — через `Piece`, как у
    // `add esp, 4` самого лифтера.
    assert!(ops(&ssa).any(|op| op.code == OpCode::Piece && op.addr == call.addr), "{ssa}");
}

#[test]
fn dce_keeps_the_call_and_its_live_results_and_drops_the_dead_ones() {
    let (_, mut ssa) = build(64, store_after_call);
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(ops(&ssa).filter(|op| op.code == OpCode::CallInd).count(), 1, "{ssa}");
    let rax_after = call_defs(&ssa, RAX);
    assert_eq!(rax_after.len(), 1, "rax после вызова читает store — жив:\n{ssa}");
    for (flag, _) in regfile::FLAG_BITS {
        assert!(call_defs(&ssa, flag).is_empty(), "флаг {flag} после вызова мёртв:\n{ssa}");
    }
    // Волатильный регистр, которого после вызова никто не читает, доходит
    // до `ret` — и это корень: его версия вызова жива.
    assert_eq!(call_defs(&ssa, Varnode::reg(8, 8)).len(), 1, "rcx доходит до ret:\n{ssa}");
}

#[test]
fn the_ssa_prints_the_call_results_right_after_the_call() {
    let (_, mut ssa) = build(64, store_after_call);
    run_passes(&mut ssa);
    let text = ssa.to_string();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines.iter().position(|l| l.starts_with("CallInd")).expect("строка вызова");
    assert!(lines[at + 1].contains("= CALL_RESULT reg[0]"), "за вызовом — результат rax:\n{text}");
    assert!(lines[at + 1].starts_with("reg[0]#"), "версия слота слева:\n{text}");
}

#[test]
fn without_call_versions_the_oracle_diverges_on_the_stored_rax() {
    // Мутация: результат вызова для `rax` подменён версией до вызова —
    // как строил бы построитель, не знающий о вызове. Low пишет в память
    // синтетику, SSA — единицу: расхождение по памяти.
    let (lifted, mut ssa) = build(64, store_after_call);
    let returned = call_defs(&ssa, RAX)[0];
    let before = ops(&ssa)
        .find_map(|op| op.output.filter(|o| ssa.values[o.index()].location == Location::Slot(RAX)))
        .expect("mov rax, 1");
    ssa.replace_uses(returned, before);
    let st = &states::states()[0];
    match compare_one(&lifted, &ssa, 64, st, None) {
        Outcome::Diverged { what, .. } => {
            assert!(what.starts_with("память"), "расхождение по памяти, а не {what}")
        }
        other => panic!("мутация не замечена: {other:?}"),
    }
    // Та же функция без мутации — согласна.
    let (lifted, mut ssa) = build(64, store_after_call);
    run_passes(&mut ssa);
    assert!(matches!(compare_one(&lifted, &ssa, 64, st, None), Outcome::Same(_)));
}
