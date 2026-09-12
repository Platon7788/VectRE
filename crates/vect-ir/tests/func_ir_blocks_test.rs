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
    ir.add_block(b0, 0x100, 0x106, 0..2);
    ir.add_block(b1, 0x106, 0x107, 2..3);
    assert_eq!(ir.blocks().len(), 2);
    assert_eq!(ir.blocks()[1].ops, 2..3);
}

#[test]
fn a_block_carries_its_addresses_as_the_cfg_gave_them() {
    // Адреса — от CFG, не от операций: у блока из одних `nop` операций нет,
    // а адреса есть.
    let mut ir = vect_ir::FuncIr::new();
    let mut cb = vect_ir::CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x108);
    ir.add_block(b0, 0x100, 0x108, 0..0);
    assert_eq!((ir.blocks()[0].start, ir.blocks()[0].end), (0x100, 0x108));
}

#[test]
#[should_panic(expected = "идёт раньше предыдущего")]
fn add_block_refuses_addresses_that_overlap_the_previous_block() {
    let mut ir = vect_ir::FuncIr::new();
    let mut cb = vect_ir::CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x108);
    let b1 = cb.add_block(0x104, 0x110);
    ir.add_block(b0, 0x100, 0x108, 0..0);
    ir.add_block(b1, 0x104, 0x110, 0..0);
}
