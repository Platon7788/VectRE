//! `Machine::run`: исполнение IR с переходами по адресам инструкций.
//!
//! До этой стадии интерпретатор был степпером — записывал взятый переход и
//! не прыгал. `rep` требует витков, и витки должен крутить исполнитель, а
//! не тест.

use vect_ir::{FuncIr, Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine, Stop};

const REGS: usize = 64;
const R0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const R1: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };

fn c(v: u64, size: u16) -> Varnode {
    Varnode::constant(v, size)
}

#[test]
fn a_straight_line_runs_to_the_end_and_reports_exit() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(5, 8)]));
    ir.push(0x103, Op::with_output(OpCode::IntAdd, R0, &[R0, c(2, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x106, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 7);
}

#[test]
fn a_backward_branch_loops_until_the_counter_is_spent() {
    // 0x100: CBranch 0x110, (r0 == 0)
    //        r1 = r1 + 1
    //        r0 = r0 - 1
    //        Branch 0x100
    // 0x110: (выход)
    let mut ir = FuncIr::new();
    let zero = Varnode::temp(0, 1);
    ir.push(0x100, Op::with_output(OpCode::IntEqual, zero, &[R0, c(0, 8)]));
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x110, 8), zero]));
    ir.push(0x100, Op::with_output(OpCode::IntAdd, R1, &[R1, c(1, 8)]));
    ir.push(0x100, Op::with_output(OpCode::IntSub, R0, &[R0, c(1, 8)]));
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    m.write(&R0, 5).unwrap();
    let stop = m.run(&ir, 0x100, 0x110, 1000).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0);
    assert_eq!(m.read(&R1).unwrap(), 5);
}

#[test]
fn a_zero_counter_skips_the_body_entirely() {
    let mut ir = FuncIr::new();
    let zero = Varnode::temp(0, 1);
    ir.push(0x100, Op::with_output(OpCode::IntEqual, zero, &[R0, c(0, 8)]));
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x110, 8), zero]));
    ir.push(0x100, Op::with_output(OpCode::IntAdd, R1, &[R1, c(1, 8)]));
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x110, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R1).unwrap(), 0);
}

#[test]
fn a_branch_to_an_address_without_ops_leaves_and_names_it() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x9000, 8)]));
    ir.push(0x105, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x10A, 100).expect("runs");
    assert_eq!(stop, Stop::Left(0x9000));
    assert_eq!(m.read(&R0).unwrap(), 0, "после ухода ничего не исполняется");
}

#[test]
fn a_branch_exactly_to_the_exit_is_an_exit_not_a_departure() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x10A, 8)]));
    ir.push(0x105, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x10A, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0);
}

#[test]
fn an_endless_loop_runs_out_of_fuel_instead_of_hanging() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x110, 50), Err(InterpError::OutOfFuel { fuel: 50 }));
}

#[test]
fn an_entry_without_ops_is_a_departure_before_the_first_step() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x200, 0x300, 10).unwrap(), Stop::Left(0x200));
}

#[test]
fn a_branch_onto_an_address_without_ops_continues_at_the_next_op() {
    // Переход на 0x105, где операций нет (там был бы `nop`), продолжает с
    // первой операции по большему адресу — 0x106.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x105, 8)]));
    ir.push(0x106, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x10B, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn a_branch_onto_a_trailing_nop_before_exit_is_an_exit() {
    // Переход на 0x105 до выхода 0x106, но следующей операции нет: адрес
    // 0x103 лежит РАНЬШЕ цели и не исполняется. Это хвостовой `nop` — выход.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x105, 8)]));
    ir.push(0x103, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x106, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0, "операция раньше цели не исполняется");
}

#[test]
fn a_branch_below_the_first_op_leaves() {
    // Цель ниже первой операции — уход наружу, а не продолжение с неё.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x50, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x110, 100).unwrap(), Stop::Left(0x50));
}

#[test]
fn an_entry_without_ops_continues_at_the_next_op() {
    // Вход на 0x100, где операций нет (ведущий `nop`), продолжает с первой
    // операции по большему адресу — 0x101.
    let mut ir = FuncIr::new();
    ir.push(0x101, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x106, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn an_entry_whose_next_op_lies_past_exit_does_not_run_it() {
    // Первая операция за `exit`: исполнять её нельзя, это вход мимо кода.
    let mut ir = FuncIr::new();
    ir.push(0x110, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x108, 100).unwrap(), Stop::Left(0x100));
    assert_eq!(m.read(&R0).unwrap(), 0, "операция за выходом не исполняется");
}

#[test]
fn a_not_taken_cbranch_falls_through_to_the_next_op() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x9000, 8), c(0, 1)]));
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x110, 10).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}
