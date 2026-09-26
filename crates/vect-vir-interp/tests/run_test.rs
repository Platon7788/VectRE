//! `Machine::run`: исполнение IR с переходами по адресам инструкций.
//!
//! До этой стадии интерпретатор был степпером — записывал взятый переход и
//! не прыгал. `rep` требует витков, и витки должен крутить исполнитель, а
//! не тест.

use vect_ir::{CfgBuilder, FuncIr, Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine, Stop};

const REGS: usize = 64;
const R0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const R1: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };
/// `rbx` — неволатильный по любому ABI: вызов его не портит.
const RBX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 24, size: 8 };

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
    assert_eq!(
        m.run(&ir, 0x100, 0x110, 50),
        Err(InterpError::OutOfFuel { fuel: 50, at: Some(0x100) })
    );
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

/// Функция из двух блоков с разрывом между ними: `0x100..0x103` и
/// `0x110..0x113`, операции — по одной на блок.
fn two_blocks_with_a_gap() -> FuncIr {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x108, 8)]));
    ir.push(0x110, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x103);
    let b1 = cb.add_block(0x110, 0x113);
    ir.add_block(b0, 0x100, 0x103, 0..1);
    ir.add_block(b1, 0x110, 0x113, 1..2);
    ir
}

#[test]
fn a_branch_into_a_gap_between_blocks_leaves() {
    // Цель 0x108 лежит между блоками — ни в одном. Без блоков это «nop,
    // продолжаем со следующей операции», и исполнение уходило бы в чужой
    // блок 0x110; с блоками это уход наружу: функция — это её блоки, а не
    // всё между первым и последним адресом.
    let ir = two_blocks_with_a_gap();
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Left(0x108));
    assert_eq!(m.read(&R0).unwrap(), 0, "операция за разрывом не исполняется");
}

#[test]
fn a_branch_onto_a_leading_nop_of_a_block_continues_in_that_block() {
    // Блок 0x108..0x113, первая операция — на 0x110 (0x108..0x110 — `nop`).
    // Переход на начало блока — внутрь функции, продолжается с 0x110.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x108, 8)]));
    ir.push(0x110, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x103);
    let b1 = cb.add_block(0x108, 0x113);
    ir.add_block(b0, 0x100, 0x103, 0..1);
    ir.add_block(b1, 0x108, 0x113, 1..2);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn a_branch_onto_a_trailing_nop_of_a_block_falls_to_the_block_end() {
    // Блок 0x100..0x108: операция на 0x100, дальше `nop` до 0x108; переход на
    // 0x104 — внутрь блока за последней операцией — проваливается на его
    // конец, а конец — начало следующего блока.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x104, 8), c(1, 1)]));
    ir.push(0x108, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x108);
    let b1 = cb.add_block(0x108, 0x10B);
    ir.add_block(b0, 0x100, 0x108, 0..1);
    ir.add_block(b1, 0x108, 0x10B, 1..2);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x10B, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn falling_off_a_block_whose_end_is_a_gap_leaves() {
    // Невзятый CBranch в конце блока 0x100..0x103: проваливание — на 0x103,
    // а там разрыв. Это уход, а не следующая операция арены.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x110, 8), c(0, 1)]));
    ir.push(0x110, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x103);
    let b1 = cb.add_block(0x110, 0x113);
    ir.add_block(b0, 0x100, 0x103, 0..1);
    ir.add_block(b1, 0x110, 0x113, 1..2);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Left(0x103));
    assert_eq!(m.read(&R0).unwrap(), 0);
}

#[test]
fn falling_off_the_last_block_at_exit_is_an_exit() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x103);
    ir.add_block(b0, 0x100, 0x103, 0..1);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x103, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn a_call_into_a_block_of_the_same_function_returns_without_executing_it() {
    // Функция из двух блоков; в первом — `Call` на начало второго. Форма из
    // wintrust64 (`0x180032b50`): функция дважды зовёт то, куда потом
    // уходит хвостовым `jmp`, и CFG держит блоки вызываемого как свои. Но
    // вызов — не ребро CFG: исполнить второй блок «как вызванного» — значит
    // исполнить чужую функцию. Вызов возвращается (B0, задача 3): блок
    // вызываемого не исполняется по вызову, операция после вызова —
    // исполняется, а `rbx` (неволатильный) не тронут. Первый блок уходит
    // на выход переходом, чтобы не провалиться во второй как в следующую
    // инструкцию.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Call, &[c(0x110, 8)]));
    ir.push(0x105, Op::with_output(OpCode::Copy, R1, &[c(2, 8)]));
    ir.push(0x108, Op::new(OpCode::Branch, &[c(0x113, 8)]));
    ir.push(0x110, Op::with_output(OpCode::Copy, RBX, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x113);
    ir.add_block(b0, 0x100, 0x110, 0..3);
    ir.add_block(b1, 0x110, 0x113, 3..4);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RBX).unwrap(), 0, "блок за вызовом не исполняется");
    assert_eq!(m.read(&R1).unwrap(), 2, "операция после вызова исполняется");
}

#[test]
fn without_blocks_a_call_inside_the_slice_is_a_jump() {
    // Без блоков `ir` — срез инструкций, как у оракула 1, и `call` на метку
    // внутри среза продолжается с неё: так исполняет эмулятор, с которым
    // этот срез сверяется.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Call, &[c(0x110, 8)]));
    ir.push(0x110, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}

#[test]
fn an_indirect_jump_onto_a_block_of_the_same_function_leaves_rather_than_enters_it() {
    // `jmp r0` с r0 = начало второго блока, **без дуги**. Форма из kernel32
    // (`0x180004391`): цель в той же функции, но нет ребра CFG — `Left(цель)`,
    // блок не исполняется. С дугой — `an_indirect_jump_along_a_cfg_edge_enters_the_successor`.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(0x110, 8)]));
    ir.push(0x103, Op::new(OpCode::BranchInd, &[R0]));
    ir.push(0x110, Op::with_output(OpCode::Copy, RBX, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x113);
    ir.add_block(b0, 0x100, 0x110, 0..2);
    ir.add_block(b1, 0x110, 0x113, 2..3);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Left(0x110));
    assert_eq!(m.read(&RBX).unwrap(), 0, "блок за косвенным переходом не исполняется");
}

#[test]
fn an_indirect_jump_along_a_cfg_edge_enters_the_successor() {
    // Тот же граф, но дуга b0 → b1 есть: `BranchInd` на начало преемника —
    // переход, второй блок исполняется, выход.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(0x110, 8)]));
    ir.push(0x103, Op::new(OpCode::BranchInd, &[R0]));
    ir.push(0x110, Op::with_output(OpCode::Copy, RBX, &[c(1, 8)]));
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x113);
    ir.add_block(b0, 0x100, 0x110, 0..2);
    ir.add_block(b1, 0x110, 0x113, 2..3);
    ir.blocks_mut()[0].succs.push(b1);
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RBX).unwrap(), 1, "преемник по дуге исполняется");
}

#[test]
fn without_blocks_an_indirect_jump_inside_the_slice_is_a_jump() {
    // Срез оракула 1: эмулятор идёт по `jmp r0`, и исполнитель — тоже.
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(0x110, 8)]));
    ir.push(0x103, Op::new(OpCode::BranchInd, &[R0]));
    ir.push(0x110, Op::with_output(OpCode::Copy, RBX, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x113, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&RBX).unwrap(), 1);
}

/// RV-F3: непрозрачный интринсик — выход как хеш номера и входов, байты
/// 0/1; по умолчанию и у ловушек без выхода — прежний отказ.
#[test]
fn an_opaque_intrinsic_is_a_function_of_its_inputs_and_a_trap_still_refuses() {
    let intr = |id: u32, out: Option<Varnode>, ins: &[Varnode]| match out {
        Some(o) => Op::with_output(OpCode::Intrinsic(vect_ir::IntrinsicId(id)), o, ins),
        None => Op::new(OpCode::Intrinsic(vect_ir::IntrinsicId(id)), ins),
    };
    let run = |op: &Op, r1: u64, opaque: bool| {
        let mut m = Machine::new(REGS);
        m.set_opaque_intrinsics(opaque);
        m.write(&R1, r1).unwrap();
        m.step_op(op).map(|()| m.read(&R0).unwrap())
    };
    let op = intr(1351, Some(R0), &[R1, c(7, 8)]);
    assert_eq!(
        run(&op, 1, false),
        Err(InterpError::Unsupported(OpCode::Intrinsic(vect_ir::IntrinsicId(1351)))),
        "по умолчанию — отказ, как у оракула 1"
    );
    let a = run(&op, 1, true).unwrap();
    assert_eq!(run(&op, 1, true).unwrap(), a, "детерминированно");
    assert_ne!(run(&op, 2, true).unwrap(), a, "другой вход — другой выход");
    assert_ne!(run(&intr(1369, Some(R0), &[R1, c(7, 8)]), 1, true).unwrap(), a, "другой номер");
    assert!(a.to_le_bytes().iter().all(|&b| b <= 1), "байты 0/1: {a:#x}");
    let trap = intr(421, None, &[c(0x29, 1)]);
    assert_eq!(
        run(&trap, 1, true),
        Err(InterpError::Unsupported(OpCode::Intrinsic(vect_ir::IntrinsicId(421))))
    );
}
