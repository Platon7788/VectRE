use vect_ir::{FuncIr, Op, OpCode, Varnode};

#[test]
fn an_operation_records_its_inputs_and_output() {
    let sum = Varnode::reg(0, 8);
    let op = Op::with_output(
        OpCode::IntAdd,
        sum,
        &[Varnode::reg(0, 8), Varnode::constant(1, 8)],
    );

    assert_eq!(op.code, OpCode::IntAdd);
    assert_eq!(op.output, Some(sum));
    assert_eq!(op.inputs.len(), 2);
}

#[test]
fn a_store_has_no_output() {
    let op = Op::new(
        OpCode::Store,
        &[Varnode::reg(32, 8), Varnode::reg(0, 8)],
    );

    assert_eq!(op.output, None);
}

#[test]
fn the_arena_keeps_operations_in_the_order_they_were_pushed() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::with_output(OpCode::Copy, Varnode::temp(0, 8), &[Varnode::reg(0, 8)]));
    let b = ir.push(0x1000, Op::with_output(OpCode::IntAdd, Varnode::reg(0, 8), &[Varnode::temp(0, 8), Varnode::constant(1, 8)]));

    assert_eq!(ir.len(), 2);
    assert_eq!(ir.op(a).code, OpCode::Copy);
    assert_eq!(ir.op(b).code, OpCode::IntAdd);
    assert_eq!(ir.ops().count(), 2);
}

#[test]
fn operations_remember_which_instruction_produced_them() {
    // Одна инструкция даёт несколько операций, и карта «операция → адрес»
    // это то, чем позже живёт синхронизация видов: клик по строке находит
    // породившие её байты.
    let mut ir = FuncIr::new();
    ir.push(0x1000, Op::with_output(OpCode::IntSub, Varnode::temp(0, 8), &[Varnode::reg(0, 8), Varnode::reg(8, 8)]));
    ir.push(0x1000, Op::with_output(OpCode::IntEqual, Varnode::reg(131, 1), &[Varnode::temp(0, 8), Varnode::constant(0, 8)]));
    ir.push(0x1004, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.ops_at(0x1000).count(), 2);
    assert_eq!(ir.ops_at(0x1004).count(), 1);
    assert_eq!(ir.ops_at(0x2000).count(), 0);
}

#[test]
fn a_fresh_arena_is_empty() {
    let ir = FuncIr::new();
    assert!(ir.is_empty());
    assert_eq!(ir.len(), 0);
}
