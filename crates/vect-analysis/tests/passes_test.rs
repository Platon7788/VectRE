//! Проходы над SSA — протяжка копий, DCE — и метрики флагов: что именно
//! остаётся в функции после прохода. Согласие с Low проверяет оракул 2
//! (`oracle2_test.rs`); здесь — структура.

use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use vect_analysis::{
    CodeSource, LiftedFunc, build_ssa, eliminate_dead, flag_metrics, lift_function,
    propagate_copies, recover_cfg, run_passes,
};
use vect_disasm::Disassembler;
use vect_ir::{Location, OpCode, Operand, Origin, Space, SsaFunc, SsaOp, Varnode};
use vect_lift::x86::{X86Lifter, regfile};

const ORIGIN: u64 = 0x1_4000_1000;

const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RCX: Varnode = Varnode { space: Space::Register, offset: 8, size: 8 };
const RDX: Varnode = Varnode { space: Space::Register, offset: 16, size: 8 };
const RBX: Varnode = Varnode { space: Space::Register, offset: 24, size: 8 };

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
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

/// Собрать, поднять, построить SSA — до проходов.
fn build(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    build_code(a.assemble(ORIGIN).expect("encodes"), None)
}

/// То же, но функция кончается на метке, которую вернул `f`: байты за ней
/// есть, но функции не принадлежат — как граница из `.pdata`.
fn build_bounded(
    f: impl FnOnce(&mut CodeAssembler) -> Result<CodeLabel, IcedError>,
) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let end = f(&mut a).expect("assembles");
    let result = a
        .assemble_options(ORIGIN, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .expect("encodes");
    let limit = result.label_ip(&end).expect("метка конца поставлена");
    build_code(result.inner.code_buffer, Some(limit))
}

fn build_code(bytes: Vec<u8>, limit: Option<u64>) -> (LiftedFunc, SsaFunc) {
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, limit);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    let ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    ssa.validate().expect("valid SSA");
    (lifted, ssa)
}

/// Все операции функции, по блокам.
fn ops(ssa: &SsaFunc) -> impl Iterator<Item = &SsaOp> {
    ssa.blocks.iter().flat_map(|b| b.ops.iter())
}

fn count(ssa: &SsaFunc, code: OpCode) -> usize {
    ops(ssa).filter(|op| op.code == code).count()
}

/// Операции, чей выход — версия слота `slot`.
fn defs_of(ssa: &SsaFunc, slot: Varnode) -> Vec<&SsaOp> {
    ops(ssa)
        .filter(|op| {
            op.output.is_some_and(|o| ssa.values[o.index()].location == Location::Slot(slot))
        })
        .collect()
}

/// Сколько операций пишут в какой-нибудь флаг.
fn flag_defs(ssa: &SsaFunc) -> usize {
    regfile::FLAG_BITS.iter().map(|(f, _)| defs_of(ssa, *f).len()).sum()
}

/// Значение слота на выходе блока по `live_out_candidates`.
fn live_out(ssa: &SsaFunc, block: usize, slot: Varnode) -> Option<vect_ir::ValueId> {
    ssa.blocks[block].live_out_candidates.iter().find(|(s, _)| *s == slot).map(|(_, v)| *v)
}

// ── Протяжка копий ───────────────────────────────────────────────────────

#[test]
fn after_copy_propagation_nobody_reads_the_copy_but_the_copy_itself_stays() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.add(rdx, rax)?;
        a.ret()
    });
    let copy = defs_of(&ssa, RAX)[0].clone();
    assert_eq!(copy.code, OpCode::Copy);
    let rax1 = copy.output.unwrap();
    let rcx0 = match copy.inputs[0] {
        Operand::Value(v) => v,
        _ => panic!("копия из константы"),
    };
    // До прохода rax#1 читают `add` и его флаги.
    assert!(ssa.uses_of(rax1) >= 1, "{ssa}");

    propagate_copies(&mut ssa);
    ssa.validate().expect("valid after copies");
    assert_eq!(ssa.uses_of(rax1), 0, "{ssa}");
    assert!(ops(&ssa).any(|op| *op == copy), "сама копия остаётся до DCE:\n{ssa}");
    // Сложение читает теперь rcx#0 — а не rax#1.
    let add = ops(&ssa).find(|op| op.code == OpCode::IntAdd && op.addr != ORIGIN).unwrap();
    assert_eq!(add.inputs[1], Operand::Value(rcx0), "{ssa}");
    // А живое-на-выходе для rax — по-прежнему rax#1: это версия слота rax,
    // и её определение — та самая запись регистра, которую DCE обязан
    // сохранить (исполнитель пишет регистры сквозь по определениям).
    assert_eq!(live_out(&ssa, 0, RAX), Some(rax1));
}

#[test]
fn a_register_written_by_a_copy_keeps_the_copy_when_it_is_live_at_exit() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.mov(rdx, 1i64)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    // rax#1 = Copy rcx#0 — жив на `ret`, остаётся; rdx#1 = 1 перекрыт
    // rdx#2 = 2 до выхода — удалён.
    assert_eq!(defs_of(&ssa, RAX).len(), 1, "{ssa}");
    assert_eq!(defs_of(&ssa, RAX)[0].code, OpCode::Copy);
    let rdx_defs = defs_of(&ssa, RDX);
    assert_eq!(rdx_defs.len(), 1, "{ssa}");
    assert_eq!(rdx_defs[0].inputs[0], Operand::Const { value: 2, size: 8 }, "{ssa}");
}

#[test]
fn copy_chains_resolve_to_the_root() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.mov(rdx, rax)?;
        a.mov(rbx, rdx)?;
        a.ret()
    });
    let rcx0 = ssa
        .values
        .iter()
        .position(|d| d.location == Location::Slot(RCX) && d.origin == Origin::Entry)
        .expect("rcx на входе");
    propagate_copies(&mut ssa);
    ssa.validate().expect("valid after copies");
    let rbx_copy = defs_of(&ssa, RBX)[0];
    assert_eq!(rbx_copy.code, OpCode::Copy);
    match rbx_copy.inputs[0] {
        Operand::Value(v) => assert_eq!(v.index(), rcx0, "{ssa}"),
        _ => panic!("копия из константы"),
    }
    // Версия rbx на выходе — по-прежнему выход самой копии.
    assert_eq!(live_out(&ssa, 0, RBX), rbx_copy.output);
}

// ── DCE ──────────────────────────────────────────────────────────────────

#[test]
fn a_compare_before_ret_loses_all_six_flags_and_the_subtraction() {
    let (_, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.ret()
    });
    assert_eq!(flag_defs(&ssa), 6, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSub), 1);

    eliminate_dead(&mut ssa);
    ssa.validate().expect("valid after DCE");
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSub), 0, "{ssa}");
    assert_no_orphans(&ssa);
}

/// Ни одного значения-сироты: всё, что осталось, либо с эффектом, либо
/// читается, либо живёт на выходе.
fn assert_no_orphans(ssa: &SsaFunc) {
    for op in ops(ssa) {
        let Some(out) = op.output else { continue };
        let live_at_exit =
            ssa.blocks.iter().any(|b| b.live_out_candidates.iter().any(|(_, v)| *v == out));
        assert!(
            op.code == OpCode::Load || ssa.uses_of(out) > 0 || live_at_exit,
            "лишняя операция {op:?}:\n{ssa}"
        );
    }
}

/// Значения, от которых `v` зависит транзитивно — через входы определяющей
/// операции и аргументы φ, — вместе с самим `v`.
fn depends_on(ssa: &SsaFunc, v: vect_ir::ValueId) -> Vec<vect_ir::ValueId> {
    let mut seen = vec![v];
    let mut work = vec![v];
    while let Some(cur) = work.pop() {
        let mut inputs: Vec<vect_ir::ValueId> = Vec::new();
        for b in &ssa.blocks {
            for p in b.phis.iter().filter(|p| p.output == cur) {
                inputs.extend(p.args.iter().map(|&(_, a)| a));
            }
            for op in b.ops.iter().filter(|op| op.output == Some(cur)) {
                inputs.extend(op.inputs.iter().filter_map(|i| match i {
                    Operand::Value(x) => Some(*x),
                    Operand::Const { .. } => None,
                }));
            }
        }
        for i in inputs {
            if !seen.contains(&i) {
                seen.push(i);
                work.push(i);
            }
        }
    }
    seen
}

#[test]
fn a_compare_before_jl_keeps_sf_of_and_the_subtraction_only() {
    let (_, mut ssa) = build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    eliminate_dead(&mut ssa);
    ssa.validate().expect("valid after DCE");
    assert_eq!(defs_of(&ssa, regfile::SF).len(), 1, "{ssa}");
    assert_eq!(defs_of(&ssa, regfile::OF).len(), 1, "{ssa}");
    for dead in [regfile::CF, regfile::ZF, regfile::PF, regfile::AF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
    assert_eq!(count(&ssa, OpCode::IntSub), 1, "{ssa}");
    assert_eq!(count(&ssa, OpCode::CBranch), 1);
    // Ровно то, что нужно `jl`: ни `IntLess` (CF), ни `IntEqual` (ZF, PF),
    // ни цепочки чётности — и ничего осиротевшего.
    for gone in [OpCode::IntLess, OpCode::IntEqual, OpCode::IntRight, OpCode::IntXor] {
        assert_eq!(count(&ssa, gone), 0, "{gone:?} лишний:\n{ssa}");
    }
    assert_no_orphans(&ssa);
    // Предикат перехода транзитивно читает SF и OF.
    let cbranch = ops(&ssa).find(|op| op.code == OpCode::CBranch).unwrap();
    let Operand::Value(pred) = cbranch.inputs[1] else {
        panic!("предикат — константа")
    };
    let deps = depends_on(&ssa, pred);
    for flag in [regfile::SF, regfile::OF] {
        assert!(
            deps.iter().any(|v| ssa.values[v.index()].location == Location::Slot(flag)),
            "предикат не читает {flag}:\n{ssa}"
        );
    }
}

#[test]
fn the_carry_of_an_add_survives_when_adc_reads_it() {
    let (_, mut ssa) = build(|a| {
        a.add(rax, rcx)?;
        a.adc(rdx, rbx)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let cf = defs_of(&ssa, regfile::CF);
    assert_eq!(cf.len(), 1, "остаётся только CF от add:\n{ssa}");
    assert_eq!(cf[0].code, OpCode::IntCarry, "{ssa}");
    assert_eq!(cf[0].addr, ORIGIN, "CF — от первой инструкции");
    // Остальные флаги обеих инструкций мертвы.
    for dead in [regfile::ZF, regfile::SF, regfile::PF, regfile::AF, regfile::OF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
}

#[test]
fn the_load_of_a_cmov_stays_even_though_the_condition_may_be_false() {
    let (_, mut ssa) = build(|a| {
        a.test(rax, rax)?;
        a.cmovz(rax, qword_ptr(rsp + 8))?;
        a.ret()
    });
    // `ret` тоже читает память: два Load до и два после.
    assert_eq!(count(&ssa, OpCode::Load), 2, "{ssa}");
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::Load), 2, "{ssa}");
    // ZF жив: его читает выбор; остальные флаги `test` мертвы.
    assert_eq!(defs_of(&ssa, regfile::ZF).len(), 1, "{ssa}");
    for dead in [regfile::CF, regfile::SF, regfile::PF, regfile::AF, regfile::OF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
}

#[test]
fn pushfq_keeps_every_flag_of_the_compare() {
    let (_, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.pushfq()?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    for flag in [regfile::CF, regfile::PF, regfile::AF, regfile::ZF, regfile::SF, regfile::OF] {
        assert_eq!(defs_of(&ssa, flag).len(), 1, "{flag} обязан выжить:\n{ssa}");
    }
    assert_eq!(count(&ssa, OpCode::Store), 1);
}

#[test]
fn a_partial_write_keeps_its_piece_because_the_register_is_live_at_exit() {
    let (_, mut ssa) = build(|a| {
        a.mov(al, 1u32)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::Piece), 1, "{ssa}");
    assert_eq!(count(&ssa, OpCode::SubPiece), 1, "верхние семь байт rax#0:\n{ssa}");
    let rax1 = defs_of(&ssa, RAX);
    assert_eq!(rax1.len(), 1);
    assert_eq!(rax1[0].code, OpCode::Piece);
    assert_eq!(live_out(&ssa, 0, RAX), rax1[0].output);
}

#[test]
fn temporaries_without_readers_are_removed_but_the_register_they_feed_is_kept() {
    let (_, mut ssa) = build(|a| {
        // `xor` пишет rax (жив на выходе) и шесть флагов через цепочку
        // временных чётности; флаги и их временные — мертвы.
        a.xor(rax, rcx)?;
        a.ret()
    });
    let before = ssa.values.len();
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::IntXor), 1, "{ssa}");
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    // Всякая оставшаяся временная кем-то читается: цепочка чётности ушла
    // целиком, а адрес возврата у `ret` читает `Return`.
    for (i, d) in ssa.values.iter().enumerate() {
        if d.location == Location::Scratch {
            let v = ops(&ssa).find_map(|op| op.output.filter(|o| o.index() == i)).unwrap();
            assert!(ssa.uses_of(v) > 0, "временная #{i} без читателей:\n{ssa}");
        }
    }
    assert_eq!(count(&ssa, OpCode::IntRight), 0, "цепочка чётности:\n{ssa}");
    assert!(ssa.values.len() < before, "значения перенумерованы: {before} → {}", ssa.values.len());
}

#[test]
fn a_call_inside_a_block_keeps_the_registers_reaching_it_not_only_the_blocks_end() {
    let (_, mut ssa) = build(|a| {
        a.xor(rcx, rcx)?;
        a.mov(rax, 0x9000i64)?;
        a.call(rax)?;
        a.mov(rcx, 7i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    // rcx#1 = 0 видит вызываемый, rcx#2 = 7 — вызывающий: живы оба.
    // Корень «в конце блока» один этого не даёт: там только rcx#2.
    let rcx_defs = defs_of(&ssa, RCX);
    assert_eq!(rcx_defs.len(), 2, "{ssa}");
    assert_eq!(count(&ssa, OpCode::CallInd), 1, "{ssa}");
    // Флаги `xor` вызываемому по ABI не нужны — и временные его цепочки
    // чётности тоже: временная сама себе слот, но не регистр.
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntRight), 0, "{ssa}");
}

#[test]
fn a_function_ending_in_a_conditional_jump_is_an_exit_on_its_fall_through() {
    // Граница функции — сразу за `jl`: невзятая дорога уходит наружу, и в
    // CFG у блока один преемник — взятая цель. `rcx = 5` видит тот, кто
    // получит управление за границей, — определение обязано выжить.
    let (_, mut ssa) = build_bounded(|a| {
        let mut head = a.create_label();
        let mut end = a.create_label();
        a.and(rax, 63i32)?;
        a.and(rbx, 63i32)?;
        a.set_label(&mut head)?;
        a.inc(rax)?;
        a.mov(rcx, 5i64)?;
        a.cmp(rax, rbx)?;
        a.jl(head)?;
        a.set_label(&mut end)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        Ok(end)
    });
    let jl_block = ssa.blocks.iter().find(|b| b.ops.iter().any(|op| op.code == OpCode::CBranch));
    let jl_block = jl_block.expect("блок с jl");
    assert_eq!(jl_block.succs.len(), 1, "проваливание наружу дуги не даёт:\n{ssa}");
    assert!(ssa.blocks.iter().all(|b| b.start != jl_block.end), "за jl блока нет:\n{ssa}");

    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let rcx_defs = defs_of(&ssa, RCX);
    assert_eq!(rcx_defs.len(), 1, "{ssa}");
    assert_eq!(rcx_defs[0].inputs[0], Operand::Const { value: 5, size: 8 }, "{ssa}");
}

#[test]
fn a_loop_keeps_its_phi_and_counter_but_loses_the_flags_of_the_body() {
    let (_, mut ssa) = build(|a| {
        let mut head = a.create_label();
        a.and(rcx, 63i32)?;
        a.inc(rcx)?;
        a.set_label(&mut head)?;
        a.add(rax, rcx)?;
        a.loop_(head)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let phis: usize = ssa.blocks.iter().map(|b| b.phis.len()).sum();
    assert_eq!(phis, 2, "rax и rcx сливаются в заголовке:\n{ssa}");
    assert_eq!(flag_defs(&ssa), 0, "`loop` флагов не читает, `ret` их не отдаёт:\n{ssa}");
}

// ── Метрики ──────────────────────────────────────────────────────────────

#[test]
fn flag_metrics_of_a_compare_before_ret_are_six_zero_zero() {
    let (lifted, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.ret()
    });
    let before = flag_metrics(&lifted.ir, &ssa);
    assert_eq!((before.low_flag_ops, before.ssa_flag_ops), (6, 6));
    run_passes(&mut ssa);
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.low_flag_ops, 6);
    assert_eq!(m.ssa_flag_ops, 0, "{ssa}");
    assert_eq!(m.ssa_flag_reads, 0, "{ssa}");
}

#[test]
fn flag_metrics_of_a_compare_before_jl_count_the_flag_reads() {
    let (lifted, mut ssa) = build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.low_flag_ops, 6);
    assert_eq!(m.ssa_flag_ops, 2, "SF и OF:\n{ssa}");
    assert!(m.ssa_flag_reads >= 1, "{ssa}");
}
