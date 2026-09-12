use vect_ir::{Op, OpCode, Varnode};

#[test]
fn blocks_are_ranges_over_the_flat_op_arena() {
    let mut ir = vect_ir::FuncIr::new();
    let r = Varnode::reg(0, 8);
    ir.push(0x100, Op::with_output(OpCode::Copy, r, &[Varnode::constant(1, 8)]));
    ir.push(0x103, Op::with_output(OpCode::Copy, r, &[Varnode::constant(2, 8)]));
    ir.push(0x106, Op::new(OpCode::Return, &[r]));
    // `BlockId` конструируется только `CfgBuilder::add_block` — тестового
    // конструктора в `vect-ir` не заводить.
    let mut cb = vect_ir::CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x106);
    let b1 = cb.add_block(0x106, 0x107);
    ir.add_block(b0, 0..2);
    ir.add_block(b1, 2..3);
    assert_eq!(ir.blocks().len(), 2);
    assert_eq!(ir.blocks()[1].ops, 2..3);
}
