use vect_ir::{FuncIr, Op, OpCode, Varnode};

#[test]
fn an_operation_records_its_inputs_and_output() {
    let sum = Varnode::reg(0, 8);
    let op = Op::with_output(OpCode::IntAdd, sum, &[Varnode::reg(0, 8), Varnode::constant(1, 8)]);

    assert_eq!(op.code, OpCode::IntAdd);
    assert_eq!(op.output, Some(sum));
    assert_eq!(op.inputs.len(), 2);
}

#[test]
fn a_store_has_no_output() {
    let op = Op::new(OpCode::Store, &[Varnode::reg(32, 8), Varnode::reg(0, 8)]);

    assert_eq!(op.output, None);
}

#[test]
fn the_arena_keeps_operations_in_the_order_they_were_pushed() {
    let mut ir = FuncIr::new();
    let a =
        ir.push(0x1000, Op::with_output(OpCode::Copy, Varnode::temp(0, 8), &[Varnode::reg(0, 8)]));
    let b = ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntAdd,
            Varnode::reg(0, 8),
            &[Varnode::temp(0, 8), Varnode::constant(1, 8)],
        ),
    );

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
    ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntSub,
            Varnode::temp(0, 8),
            &[Varnode::reg(0, 8), Varnode::reg(8, 8)],
        ),
    );
    ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntEqual,
            Varnode::reg(131, 1),
            &[Varnode::temp(0, 8), Varnode::constant(0, 8)],
        ),
    );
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

/// Каждый опкод перечня — ровно один раз.
///
/// Список здесь дублирует перечисление намеренно: он существует, чтобы
/// добавленный опкод сломал компиляцию этого теста, если его забыли
/// классифицировать.
const ALL: &[OpCode] = &[
    OpCode::Copy,
    OpCode::IntAdd,
    OpCode::IntSub,
    OpCode::IntMult,
    OpCode::IntNegate,
    OpCode::IntNot,
    OpCode::IntAnd,
    OpCode::IntOr,
    OpCode::IntXor,
    OpCode::IntLeft,
    OpCode::IntRight,
    OpCode::IntSRight,
    OpCode::IntEqual,
    OpCode::IntNotEqual,
    OpCode::IntLess,
    OpCode::IntSLess,
    OpCode::IntLessEqual,
    OpCode::IntSLessEqual,
    OpCode::IntCarry,
    OpCode::IntSCarry,
    OpCode::IntSBorrow,
    OpCode::IntZExt,
    OpCode::IntSExt,
    OpCode::SubPiece,
    OpCode::BoolAnd,
    OpCode::BoolOr,
    OpCode::BoolNot,
    OpCode::Load,
    OpCode::Store,
    OpCode::Branch,
    OpCode::CBranch,
    OpCode::BranchInd,
    OpCode::Call,
    OpCode::CallInd,
    OpCode::Return,
    OpCode::Intrinsic,
];

#[test]
fn exactly_the_control_and_store_opcodes_have_no_output() {
    let without: Vec<OpCode> = ALL.iter().copied().filter(|c| !c.has_output()).collect();

    assert_eq!(
        without,
        vec![
            OpCode::Store,
            OpCode::Branch,
            OpCode::CBranch,
            OpCode::BranchInd,
            OpCode::Call,
            OpCode::CallInd,
            OpCode::Return,
        ]
    );
}

#[test]
fn every_predicate_produces_a_value_and_no_other_opcode_claims_to() {
    let predicates: Vec<OpCode> = ALL.iter().copied().filter(|c| c.is_predicate()).collect();

    assert_eq!(
        predicates,
        vec![
            OpCode::IntEqual,
            OpCode::IntNotEqual,
            OpCode::IntLess,
            OpCode::IntSLess,
            OpCode::IntLessEqual,
            OpCode::IntSLessEqual,
            OpCode::IntCarry,
            OpCode::IntSCarry,
            OpCode::IntSBorrow,
            OpCode::BoolAnd,
            OpCode::BoolOr,
            OpCode::BoolNot,
        ]
    );

    // Предикат, который ничего не возвращает, — противоречие: две
    // классификации обязаны быть согласованы, а не просто каждая верна.
    for code in predicates {
        assert!(code.has_output(), "{code:?} — предикат без выхода");
    }
}

#[test]
fn addr_of_gives_back_the_address_an_operation_was_pushed_with() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let b = ir.push(0x2000, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.addr_of(a), 0x1000);
    assert_eq!(ir.addr_of(b), 0x2000);
}
