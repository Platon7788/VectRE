//! `Machine::run_ssa`: исполнение SSA, собранной вручную.
//!
//! Здесь нет лифтера: функции строятся руками, как в `vect-ir/tests/ssa_test.rs`,
//! и каждый тест проверяет одно свойство исполнителя — φ по предшественнику,
//! сквозную запись, `Entry` из регистрового файла, остановки.

use vect_ir::{
    BlockId, CfgBuilder, IntrinsicId, Location, OpCode, Operand, Origin, Phi, RegisterLayout,
    SsaBlock, SsaFunc, SsaOp, ValueId, Varnode,
};
use vect_vir_interp::{InterpError, Machine, Stop};

const REGS: usize = 64;
const R0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const R1: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };
const R2: Varnode = Varnode { space: vect_ir::Space::Register, offset: 16, size: 8 };
const R3: Varnode = Varnode { space: vect_ir::Space::Register, offset: 24, size: 8 };
/// Шестнадцатибайтный слот — как xmm у лифтера.
const W0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 32, size: 16 };

fn layout() -> RegisterLayout {
    RegisterLayout::new(vec![R0, R1, R2, R3, W0], vec![])
}

fn c(value: u64, size: u16) -> Operand {
    Operand::Const { value, size }
}

fn v(id: ValueId) -> Operand {
    Operand::Value(id)
}

fn op(code: OpCode, output: Option<ValueId>, inputs: &[Operand], addr: u64) -> SsaOp {
    SsaOp { code, output, inputs: inputs.iter().copied().collect(), addr }
}

fn block(id: BlockId, start: u64, end: u64, succs: &[BlockId], preds: &[BlockId]) -> SsaBlock {
    SsaBlock {
        id,
        start,
        end,
        phis: vec![],
        ops: vec![],
        succs: succs.to_vec(),
        preds: preds.to_vec(),
        live_out_candidates: vec![],
    }
}

fn slot(f: &mut SsaFunc, vn: Varnode, origin: Origin) -> ValueId {
    f.new_value(Location::Slot(vn), vn.size, origin)
}

fn scratch(f: &mut SsaFunc, size: u16) -> ValueId {
    f.new_value(Location::Scratch, size, Origin::Op)
}

#[test]
fn a_straight_line_writes_the_register_through_and_exits() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let five = slot(&mut f, R0, Origin::Op);
    let seven = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Copy, Some(five), &[c(5, 8)], 0x100));
    b.ops.push(op(OpCode::IntAdd, Some(seven), &[v(five), c(2, 8)], 0x103));
    f.add_block(b);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    let stop = m.run_ssa(&f, 0x100, 0x110, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 7, "последняя версия r0 записана в регистровый файл");
}

/// `mov rax, 5; ret`, как SSA: `r0 = Copy 5`, `r1` остаётся `Entry` (B1,
/// задача 3, шаг 1). `run_ssa_values` обязана вернуть то же `Stop`, что
/// `run_ssa`, значение выхода `Copy` и значение входа `Entry`.
#[test]
fn run_ssa_values_reports_the_value_of_every_ssa_value_at_the_stop() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r1_in = slot(&mut f, R1, Origin::Entry);
    let rax = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Copy, Some(rax), &[c(5, 8)], 0x100));
    f.add_block(b);
    assert_eq!(f.validate(), Ok(()));

    let mut reference = Machine::new(REGS);
    reference.write(&R1, 77).unwrap();
    let expected = reference.run_ssa(&f, 0x100, 0x110, 100);

    let mut m = Machine::new(REGS);
    m.write(&R1, 77).unwrap();
    let (stop, values) = m.run_ssa_values(&f, 0x100, 0x110, 100);
    assert_eq!(stop, expected);
    assert_eq!(values[rax.index()], Some(5));
    assert_eq!(values[r1_in.index()], Some(77));
}

#[test]
fn an_entry_value_is_read_from_the_register_file() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let out = slot(&mut f, R1, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::IntAdd, Some(out), &[v(r0_in), c(1, 8)], 0x100));
    f.add_block(b);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    m.write(&R0, 41).unwrap();
    m.run_ssa(&f, 0x100, 0x110, 100).expect("runs");
    assert_eq!(m.read(&R1).unwrap(), 42);
    assert_eq!(m.read(&R0).unwrap(), 41, "r0 никто не писал");
}

#[test]
fn a_scratch_value_reaches_the_register_file_only_through_a_slot_definition() {
    // s = r0 + 1 — безымянное; r1 = Copy s. В регистровом файле меняется
    // только r1: у Scratch места в машине нет.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let s = scratch(&mut f, 8);
    let r1 = slot(&mut f, R1, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::IntAdd, Some(s), &[v(r0_in), c(1, 8)], 0x100));
    b.ops.push(op(OpCode::Copy, Some(r1), &[v(s)], 0x104));
    f.add_block(b);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    m.write(&R0, 9).unwrap();
    m.write(&R1, 0xAAAA).unwrap();
    m.write(&R2, 0xBBBB).unwrap();
    m.run_ssa(&f, 0x100, 0x110, 100).expect("runs");
    assert_eq!(m.read(&R1).unwrap(), 10);
    assert_eq!(m.read(&R2).unwrap(), 0xBBBB);
}

#[test]
fn a_sixteen_byte_value_survives_the_scratch_round_trip() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let w_in = slot(&mut f, W0, Origin::Entry);
    let w_out = slot(&mut f, W0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::IntNot, Some(w_out), &[v(w_in)], 0x100));
    f.add_block(b);
    assert_eq!(f.validate(), Ok(()));

    let value: u128 = 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10;
    let mut m = Machine::new(REGS);
    m.write_wide(&W0, value).unwrap();
    m.run_ssa(&f, 0x100, 0x110, 100).expect("runs");
    assert_eq!(m.read_wide(&W0).unwrap(), !value);
}

/// `if (r0 == 0) r1 стоит; else r1 = 1; r0 = r1`.
///
/// b0 @0x100: CBranch 0x120, (r0 == 0); проваливание в b1.
/// b1 @0x110: r1 = 1.
/// b2 @0x120: r1 = φ(b0: r1₀, b1: 1); r0 = r1.
fn merge_func() -> SsaFunc {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let b2 = cb.add_block(0x120, 0x130);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x130);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let r1_in = slot(&mut f, R1, Origin::Entry);
    let cond = scratch(&mut f, 1);
    let one = slot(&mut f, R1, Origin::Op);
    let merged = slot(&mut f, R1, Origin::Phi);
    let r0_out = slot(&mut f, R0, Origin::Op);

    let mut head = block(b0, 0x100, 0x110, &[b2, b1], &[]);
    head.ops.push(op(OpCode::IntEqual, Some(cond), &[v(r0_in), c(0, 8)], 0x100));
    head.ops.push(op(OpCode::CBranch, None, &[c(0x120, 8), v(cond)], 0x100));
    f.add_block(head);

    let mut side = block(b1, 0x110, 0x120, &[b2], &[b0]);
    side.ops.push(op(OpCode::Copy, Some(one), &[c(1, 8)], 0x110));
    f.add_block(side);

    let mut merge = block(b2, 0x120, 0x130, &[], &[b0, b1]);
    merge.phis.push(Phi { output: merged, args: vec![(b0, r1_in), (b1, one)] });
    merge.ops.push(op(OpCode::Copy, Some(r0_out), &[v(merged)], 0x120));
    f.add_block(merge);
    assert_eq!(f.validate(), Ok(()));
    f
}

#[test]
fn a_phi_at_a_merge_takes_the_argument_of_the_predecessor_actually_taken() {
    let f = merge_func();

    // Переход взят: b0 → b2, φ берёт r1 со входа.
    let mut taken = Machine::new(REGS);
    taken.write(&R0, 0).unwrap();
    taken.write(&R1, 77).unwrap();
    assert_eq!(taken.run_ssa(&f, 0x100, 0x130, 100).expect("runs"), Stop::Exit);
    assert_eq!(taken.read(&R0).unwrap(), 77);
    assert_eq!(taken.read(&R1).unwrap(), 77);

    // Проваливание: b0 → b1 → b2, φ берёт единицу.
    let mut fell = Machine::new(REGS);
    fell.write(&R0, 5).unwrap();
    fell.write(&R1, 77).unwrap();
    assert_eq!(fell.run_ssa(&f, 0x100, 0x130, 100).expect("runs"), Stop::Exit);
    assert_eq!(fell.read(&R0).unwrap(), 1);
    assert_eq!(fell.read(&R1).unwrap(), 1);
}

/// Цикл: `do { r1 += 1; r0 -= 1; } while (r0 != 0)`.
///
/// b0 @0x100: пустой вход, проваливается в b1.
/// b1 @0x110: r0 = φ(b0: r0₀, b1: r0'); r1 = φ(b0: r1₀, b1: r1');
///            r1' = r1 + 1; r0' = r0 - 1; CBranch 0x110, (r0' != 0).
/// Выход — 0x120: проваливание из b1 идёт на адрес, где блока нет, и он и
/// есть `exit`.
fn loop_func() -> SsaFunc {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let r1_in = slot(&mut f, R1, Origin::Entry);
    let cnt = slot(&mut f, R0, Origin::Phi);
    let acc = slot(&mut f, R1, Origin::Phi);
    let acc_next = slot(&mut f, R1, Origin::Op);
    let cnt_next = slot(&mut f, R0, Origin::Op);
    let again = scratch(&mut f, 1);

    f.add_block(block(b0, 0x100, 0x110, &[b1], &[]));
    let mut body = block(b1, 0x110, 0x120, &[b1], &[b0, b1]);
    body.phis.push(Phi { output: cnt, args: vec![(b0, r0_in), (b1, cnt_next)] });
    body.phis.push(Phi { output: acc, args: vec![(b0, r1_in), (b1, acc_next)] });
    body.ops.push(op(OpCode::IntAdd, Some(acc_next), &[v(acc), c(1, 8)], 0x110));
    body.ops.push(op(OpCode::IntSub, Some(cnt_next), &[v(cnt), c(1, 8)], 0x114));
    body.ops.push(op(OpCode::IntNotEqual, Some(again), &[v(cnt_next), c(0, 8)], 0x118));
    body.ops.push(op(OpCode::CBranch, None, &[c(0x110, 8), v(again)], 0x118));
    f.add_block(body);
    assert_eq!(f.validate(), Ok(()));
    f
}

#[test]
fn a_loop_with_phis_counts_down_to_zero() {
    let f = loop_func();
    let mut m = Machine::new(REGS);
    m.write(&R0, 5).unwrap();
    m.write(&R1, 100).unwrap();
    assert_eq!(m.run_ssa(&f, 0x100, 0x120, 1000).expect("runs"), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0);
    assert_eq!(m.read(&R1).unwrap(), 105);
}

#[test]
fn phis_are_resolved_in_parallel_so_a_swap_loop_swaps() {
    // r2 = φ(b0: r2₀, b1: r3φ); r3 = φ(b0: r3₀, b1: r2φ) — каждая φ читает
    // выход другой. Последовательное разрешение записало бы r2 раньше, чем
    // r3 прочитала старое r2, и обе стали бы равны. Два витка: после первого
    // обратного ребра значения меняются местами.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let r2_in = slot(&mut f, R2, Origin::Entry);
    let r3_in = slot(&mut f, R3, Origin::Entry);
    let cnt = slot(&mut f, R0, Origin::Phi);
    let a = slot(&mut f, R2, Origin::Phi);
    let b = slot(&mut f, R3, Origin::Phi);
    let cnt_next = slot(&mut f, R0, Origin::Op);
    let again = scratch(&mut f, 1);

    f.add_block(block(b0, 0x100, 0x110, &[b1], &[]));
    let mut body = block(b1, 0x110, 0x120, &[b1], &[b0, b1]);
    body.phis.push(Phi { output: cnt, args: vec![(b0, r0_in), (b1, cnt_next)] });
    body.phis.push(Phi { output: a, args: vec![(b0, r2_in), (b1, b)] });
    body.phis.push(Phi { output: b, args: vec![(b0, r3_in), (b1, a)] });
    body.ops.push(op(OpCode::IntSub, Some(cnt_next), &[v(cnt), c(1, 8)], 0x110));
    body.ops.push(op(OpCode::IntNotEqual, Some(again), &[v(cnt_next), c(0, 8)], 0x114));
    body.ops.push(op(OpCode::CBranch, None, &[c(0x110, 8), v(again)], 0x114));
    f.add_block(body);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    m.write(&R0, 2).unwrap();
    m.write(&R2, 0x22).unwrap();
    m.write(&R3, 0x33).unwrap();
    assert_eq!(m.run_ssa(&f, 0x100, 0x120, 1000).expect("runs"), Stop::Exit);
    assert_eq!(m.read(&R2).unwrap(), 0x33);
    assert_eq!(m.read(&R3).unwrap(), 0x22);
}

#[test]
fn a_branch_to_an_address_without_a_block_leaves_and_names_it() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0 = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Branch, None, &[c(0x9000, 8)], 0x100));
    b.ops.push(op(OpCode::Copy, Some(r0), &[c(1, 8)], 0x105));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x110, 100).expect("runs"), Stop::Left(0x9000));
    assert_eq!(m.read(&R0).unwrap(), 0, "после ухода ничего не исполняется");
}

#[test]
fn a_branch_exactly_to_the_exit_is_an_exit_not_a_departure() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Branch, None, &[c(0x110, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x110, 100).expect("runs"), Stop::Exit);
}

#[test]
fn an_entry_outside_the_function_leaves_at_once() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    f.add_block(block(b0, 0x100, 0x110, &[], &[]));

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x9000, 0x110, 100).expect("runs"), Stop::Left(0x9000));
}

#[test]
fn a_block_falling_through_to_an_address_without_a_block_leaves() {
    // Блок кончается не переходом, а его `end` — не выход и не начало
    // другого блока: управление ушло из функции на `end`.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0 = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Copy, Some(r0), &[c(1, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x200, 100).expect("runs"), Stop::Left(0x110));
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn an_endless_loop_runs_out_of_fuel() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let mut b = block(b0, 0x100, 0x110, &[b0], &[b0]);
    b.ops.push(op(OpCode::Branch, None, &[c(0x100, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(
        m.run_ssa(&f, 0x100, 0x110, 10),
        Err(InterpError::OutOfFuel { fuel: 10, at: Some(0x100) })
    );
}

#[test]
fn an_intrinsic_is_unsupported_like_in_run() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0 = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Intrinsic(IntrinsicId(3)), Some(r0), &[c(1, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(
        m.run_ssa(&f, 0x100, 0x110, 100),
        Err(InterpError::Unsupported(OpCode::Intrinsic(IntrinsicId(3))))
    );
}

#[test]
fn a_division_by_zero_is_the_same_error_as_in_run() {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let r0 = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::IntDiv, Some(r0), &[v(r0_in), c(0, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    m.write(&R0, 7).unwrap();
    assert_eq!(m.run_ssa(&f, 0x100, 0x110, 100), Err(InterpError::DivideByZero));
    assert_eq!(m.read(&R0).unwrap(), 7, "отказавшая операция ничего не пишет");
}

#[test]
fn reading_a_value_nobody_defined_is_an_error_not_a_panic() {
    // Значение с `Origin::Op` без определяющей операции — SSA, которую
    // `validate()` отверг бы; исполнитель на ней обязан отказать, а не
    // выдать ноль.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let ghost = scratch(&mut f, 8);
    let r0 = slot(&mut f, R0, Origin::Op);
    let mut b = block(b0, 0x100, 0x110, &[], &[]);
    b.ops.push(op(OpCode::Copy, Some(r0), &[v(ghost)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(
        m.run_ssa(&f, 0x100, 0x110, 100),
        Err(InterpError::UndefinedValue(ghost.index() as u32))
    );
}

#[test]
fn a_phi_in_the_entry_block_on_first_entry_is_an_error_not_a_panic() {
    // Входу с предшественником построитель ставит синтетический блок (B0,
    // задача 4), но исполнитель получает `SsaFunc` откуда угодно — и на φ
    // без предшественника обязан ответить ошибкой.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let looped = slot(&mut f, R0, Origin::Phi);
    let mut b = block(b0, 0x100, 0x110, &[b0], &[b0]);
    b.phis.push(Phi { output: looped, args: vec![(b0, r0_in)] });
    b.ops.push(op(OpCode::Branch, None, &[c(0x100, 8)], 0x100));
    f.add_block(b);

    let mut m = Machine::new(REGS);
    assert_eq!(
        m.run_ssa(&f, 0x100, 0x110, 100),
        Err(InterpError::UndefinedValue(looped.index() as u32))
    );
}

#[test]
fn a_call_into_a_block_of_the_same_function_returns_without_executing_it() {
    // Вызов — не ребро CFG: у второго блока нет предшественника «середина
    // первого», и его версии считают, что первый блок исполнился до конца.
    // Исполнять его по вызову значило бы читать ещё не произведённые
    // значения; на уровне функции вызов возвращается, куда бы он ни вёл
    // (B0, задача 3): блок вызываемого по вызову не исполняется, операция
    // после — да; первый блок уходит на выход переходом, чтобы не
    // провалиться во второй. `R3` здесь — `rbx`, неволатильный: вызов его
    // не портит.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let after = slot(&mut f, R1, Origin::Op);
    let inside = slot(&mut f, R3, Origin::Op);
    let mut head = block(b0, 0x100, 0x110, &[b1], &[]);
    head.ops.push(op(OpCode::Call, None, &[c(0x110, 8)], 0x100));
    head.ops.push(op(OpCode::Copy, Some(after), &[c(2, 8)], 0x105));
    head.ops.push(op(OpCode::Branch, None, &[c(0x120, 8)], 0x108));
    f.add_block(head);
    let mut callee = block(b1, 0x110, 0x120, &[], &[b0]);
    callee.ops.push(op(OpCode::Copy, Some(inside), &[c(1, 8)], 0x110));
    f.add_block(callee);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x120, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R3).unwrap(), 0, "блок за вызовом не исполняется");
    assert_eq!(m.read(&R1).unwrap(), 2, "операция после вызова исполняется");
}

/// Вход внутри цикла с синтетическим входным блоком — как строит
/// `build_ssa` (B0, задача 4): `b0 @ 0x100: r0 = φ(front: r0₀, b0: r0');
/// r0' = r0 - 1; CBranch 0x100, (r0' != 0)`; выход — 0x110.
fn synthetic_entry_func() -> SsaFunc {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x110);
    let r0_in = slot(&mut f, R0, Origin::Entry);
    let cnt = slot(&mut f, R0, Origin::Phi);
    let cnt_next = slot(&mut f, R0, Origin::Op);
    let again = scratch(&mut f, 1);
    let mut b = block(b0, 0x100, 0x110, &[b0], &[b0]);
    b.phis.push(Phi { output: cnt, args: vec![(b0, cnt_next)] });
    b.ops.push(op(OpCode::IntSub, Some(cnt_next), &[v(cnt), c(1, 8)], 0x100));
    b.ops.push(op(OpCode::IntNotEqual, Some(again), &[v(cnt_next), c(0, 8)], 0x104));
    b.ops.push(op(OpCode::CBranch, None, &[c(0x100, 8), v(again)], 0x104));
    f.add_block(b);
    let front = f.add_synthetic_entry();
    f.block_mut(b0).phis[0].args.insert(0, (front, r0_in));
    assert_eq!(f.validate(), Ok(()));
    f
}

#[test]
fn a_synthetic_entry_starts_the_run_and_the_back_edge_lands_on_the_real_one() {
    // Старт по адресу входа — с синтетического блока: φ настоящего входа
    // берёт `Entry`-значение через него. Обратное ребро на тот же адрес —
    // на настоящий вход: φ берёт версию из блока, а не `Entry` снова.
    let f = synthetic_entry_func();
    let mut m = Machine::new(REGS);
    m.write(&R0, 3).unwrap();
    assert_eq!(m.run_ssa(&f, 0x100, 0x110, 1000).expect("runs"), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0, "три витка — до нуля, а не заново от Entry");
}

#[test]
fn falling_through_the_synthetic_entry_costs_no_fuel() {
    // Три витка — три `CBranch`: топлива ровно на три хватает, на два —
    // нет. Проваливание из синтетического блока переходом не считается: в
    // Low его нет, и счёт обеих сторон обязан совпадать.
    let f = synthetic_entry_func();
    let mut m = Machine::new(REGS);
    m.write(&R0, 3).unwrap();
    assert_eq!(m.run_ssa(&f, 0x100, 0x110, 3).expect("runs"), Stop::Exit);
    let mut m = Machine::new(REGS);
    m.write(&R0, 3).unwrap();
    assert_eq!(
        m.run_ssa(&f, 0x100, 0x110, 2),
        Err(InterpError::OutOfFuel { fuel: 2, at: Some(0x104) })
    );
}

#[test]
fn an_indirect_jump_onto_a_block_of_the_same_function_leaves_rather_than_enters_it() {
    // Как в `run_test`: `BranchInd` на начало второго блока **без дуги** —
    // уход `Left(цель)`, а не исполнение блока с φ, у которой нет аргумента
    // для такого предшественника (kernel32 `0x180004391`).
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let target = slot(&mut f, R0, Origin::Op);
    let inside = slot(&mut f, R3, Origin::Op);
    let mut head = block(b0, 0x100, 0x110, &[], &[]);
    head.ops.push(op(OpCode::Copy, Some(target), &[c(0x110, 8)], 0x100));
    head.ops.push(op(OpCode::BranchInd, None, &[v(target)], 0x103));
    f.add_block(head);
    let mut other = block(b1, 0x110, 0x120, &[], &[]);
    other.ops.push(op(OpCode::Copy, Some(inside), &[c(1, 8)], 0x110));
    f.add_block(other);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x120, 100).unwrap(), Stop::Left(0x110));
    assert_eq!(m.read(&R3).unwrap(), 0, "блок за косвенным переходом не исполняется");
}

#[test]
fn an_indirect_jump_along_a_cfg_edge_enters_the_successor() {
    // Тот же граф с дугой b0 → b1: `BranchInd` на начало преемника —
    // переход, φ с этого предшественника, второй блок исполняется.
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);
    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let target = slot(&mut f, R0, Origin::Op);
    let inside = slot(&mut f, R3, Origin::Op);
    let mut head = block(b0, 0x100, 0x110, &[b1], &[]);
    head.ops.push(op(OpCode::Copy, Some(target), &[c(0x110, 8)], 0x100));
    head.ops.push(op(OpCode::BranchInd, None, &[v(target)], 0x103));
    f.add_block(head);
    let mut other = block(b1, 0x110, 0x120, &[], &[b0]);
    other.ops.push(op(OpCode::Copy, Some(inside), &[c(1, 8)], 0x110));
    f.add_block(other);
    assert_eq!(f.validate(), Ok(()));

    let mut m = Machine::new(REGS);
    assert_eq!(m.run_ssa(&f, 0x100, 0x120, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R3).unwrap(), 1, "преемник по дуге исполняется");
}
