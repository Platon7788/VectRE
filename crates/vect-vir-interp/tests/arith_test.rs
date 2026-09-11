use vect_ir::{Op, OpCode, Varnode};
use vect_vir_interp::Machine;

/// Прогнать одну операцию на машине с заданными начальными значениями.
fn run(op: Op, init: &[(Varnode, u64)]) -> Machine {
    let mut m = Machine::new(256);
    for (vn, value) in init {
        m.write(vn, *value).expect("начальная запись");
    }
    m.step_op(&op).expect("операция исполняется");
    m
}

#[test]
fn addition_wraps_at_the_operand_width_not_at_64_bits() {
    let out = Varnode::reg(0, 4);
    let m = run(
        Op::with_output(OpCode::IntAdd, out, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0xFFFF_FFFF)],
    );
    assert_eq!(m.read(&out).unwrap(), 0);
}

#[test]
fn carry_is_computed_as_a_separate_predicate() {
    // Флаг — не побочный эффект сложения, а отдельная операция в отдельный
    // варнод. Ровно это делает семантику честной, а вывод — пока нечитаемым;
    // схлопывать цепочки флагов будет стадия A3.
    let cf = Varnode::reg(128, 1);
    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0xFFFF_FFFF)],
    );
    assert_eq!(m.read(&cf).unwrap(), 1);

    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0)],
    );
    assert_eq!(m.read(&cf).unwrap(), 0);
}

#[test]
fn signed_overflow_differs_from_carry() {
    let of = Varnode::reg(133, 1);
    // 0x7FFF_FFFF + 1 переполняет знаково, но не беззнаково.
    let m = run(
        Op::with_output(OpCode::IntSCarry, of, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0x7FFF_FFFF)],
    );
    assert_eq!(m.read(&of).unwrap(), 1);

    let cf = Varnode::reg(128, 1);
    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0x7FFF_FFFF)],
    );
    assert_eq!(m.read(&cf).unwrap(), 0);
}

#[test]
fn signed_and_unsigned_comparison_disagree_where_they_should() {
    let p = Varnode::temp(0, 1);
    let minus_one = Varnode::constant(0xFFFF_FFFF, 4);
    let one = Varnode::constant(1, 4);

    let m = run(Op::with_output(OpCode::IntLess, p, &[minus_one, one]), &[]);
    assert_eq!(m.read(&p).unwrap(), 0, "беззнаково 0xFFFFFFFF больше единицы");

    let m = run(Op::with_output(OpCode::IntSLess, p, &[minus_one, one]), &[]);
    assert_eq!(m.read(&p).unwrap(), 1, "знаково это -1, и она меньше");
}

#[test]
fn arithmetic_shift_right_preserves_the_sign_bit() {
    let out = Varnode::temp(0, 4);
    let m = run(
        Op::with_output(
            OpCode::IntSRight,
            out,
            &[Varnode::constant(0x8000_0000, 4), Varnode::constant(4, 4)],
        ),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0xF800_0000);

    let m = run(
        Op::with_output(
            OpCode::IntRight,
            out,
            &[Varnode::constant(0x8000_0000, 4), Varnode::constant(4, 4)],
        ),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0x0800_0000);
}

#[test]
fn zero_and_sign_extension_differ_on_a_negative_value() {
    let out = Varnode::temp(0, 8);
    let byte = Varnode::constant(0xFF, 1);

    let m = run(Op::with_output(OpCode::IntZExt, out, &[byte]), &[]);
    assert_eq!(m.read(&out).unwrap(), 0xFF);

    let m = run(Op::with_output(OpCode::IntSExt, out, &[byte]), &[]);
    assert_eq!(m.read(&out).unwrap(), 0xFFFF_FFFF_FFFF_FFFF);
}

#[test]
fn subpiece_takes_the_bytes_it_is_told_to() {
    let out = Varnode::temp(0, 1);
    let m = run(
        Op::with_output(
            OpCode::SubPiece,
            out,
            &[Varnode::constant(0x1122_3344, 4), Varnode::constant(1, 4)],
        ),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0x33, "один байт от младшего края");
}

#[test]
fn writing_a_subregister_leaves_its_neighbour_alone() {
    // AH не должен трогать AL. Это то, ради чего варноды устроены как окна.
    let mut m = Machine::new(256);
    m.write(&Varnode::reg(0, 2), 0x1234).unwrap();
    m.write(&Varnode::reg(1, 1), 0xFF).unwrap();

    assert_eq!(m.read(&Varnode::reg(0, 1)).unwrap(), 0x34);
    assert_eq!(m.read(&Varnode::reg(1, 1)).unwrap(), 0xFF);
    assert_eq!(m.read(&Varnode::reg(0, 2)).unwrap(), 0xFF34);
}

#[test]
fn a_constant_cannot_be_written_to() {
    let mut m = Machine::new(256);
    assert!(m.write(&Varnode::constant(5, 4), 7).is_err());
}
