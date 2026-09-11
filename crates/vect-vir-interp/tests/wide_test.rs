use vect_ir::{Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine};

fn m() -> Machine {
    Machine::new(512)
}

#[test]
fn a_sixteen_byte_register_round_trips() {
    let mut m = m();
    let x = Varnode::reg(256, 16);
    let v = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFFu128;
    m.write_wide(&x, v).unwrap();
    assert_eq!(m.read_wide(&x).unwrap(), v);
    // Младшие восемь байт читаются старым путём.
    assert_eq!(m.read(&Varnode::reg(256, 8)).unwrap(), 0x8899_AABB_CCDD_EEFF);
    // И старшие — как субварнод.
    assert_eq!(m.read(&Varnode::reg(264, 8)).unwrap(), 0x0011_2233_4455_6677);
}

#[test]
fn piece_glues_and_subpiece_cuts() {
    let mut m = m();
    let hi = Varnode::reg(16, 8);
    let lo = Varnode::reg(0, 8);
    m.write(&hi, 0xDEAD).unwrap();
    m.write(&lo, 0xBEEF).unwrap();
    let out = Varnode::temp(0, 16);
    m.step_op(&Op::with_output(OpCode::Piece, out, &[hi, lo])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), (0xDEADu128 << 64) | 0xBEEF);
    let back = Varnode::temp(16, 8);
    m.step_op(&Op::with_output(OpCode::SubPiece, back, &[out, Varnode::constant(8, 1)])).unwrap();
    assert_eq!(m.read(&back).unwrap(), 0xDEAD);
}

#[test]
fn wide_multiply_keeps_the_high_half() {
    let mut m = m();
    let a = Varnode::temp(0, 16);
    let b = Varnode::temp(16, 16);
    m.write_wide(&a, u64::MAX as u128).unwrap();
    m.write_wide(&b, u64::MAX as u128).unwrap();
    let out = Varnode::temp(32, 16);
    m.step_op(&Op::with_output(OpCode::IntMult, out, &[a, b])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), (u64::MAX as u128) * (u64::MAX as u128));
}

#[test]
fn division_and_remainder_both_signs() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let b = Varnode::temp(16, 8);
    m.write(&a, (-7i64) as u64).unwrap();
    m.write(&b, 2).unwrap();
    let q = Varnode::temp(32, 8);
    let r = Varnode::temp(48, 8);
    m.step_op(&Op::with_output(OpCode::IntSDiv, q, &[a, b])).unwrap();
    m.step_op(&Op::with_output(OpCode::IntSRem, r, &[a, b])).unwrap();
    assert_eq!(m.read(&q).unwrap() as i64, -3);
    assert_eq!(m.read(&r).unwrap() as i64, -1);
    m.step_op(&Op::with_output(OpCode::IntDiv, q, &[a, b])).unwrap();
    m.step_op(&Op::with_output(OpCode::IntRem, r, &[a, b])).unwrap();
    assert_eq!(m.read(&q).unwrap(), ((-7i64) as u64) / 2);
    assert_eq!(m.read(&r).unwrap(), 1);
}

#[test]
fn dividing_by_zero_is_an_error_not_a_value() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let out = Varnode::temp(16, 8);
    m.write(&a, 5).unwrap();
    let err = m.step_op(&Op::with_output(OpCode::IntDiv, out, &[a, Varnode::constant(0, 8)]));
    assert_eq!(err, Err(InterpError::DivideByZero));
}

#[test]
fn signed_min_over_minus_one_does_not_panic() {
    // i64::MIN / -1 переполняет; у процессора это #DE. Интерпретатор обязан
    // ответить ошибкой, а не упасть в debug и промолчать в release.
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let out = Varnode::temp(16, 8);
    m.write(&a, i64::MIN as u64).unwrap();
    let err =
        m.step_op(&Op::with_output(OpCode::IntSDiv, out, &[a, Varnode::constant(u64::MAX, 8)]));
    assert_eq!(err, Err(InterpError::DivideByZero));
}

#[test]
fn sign_extension_reaches_sixteen_bytes() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    m.write(&a, u64::MAX).unwrap();
    let out = Varnode::temp(16, 16);
    m.step_op(&Op::with_output(OpCode::IntSExt, out, &[a])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), u128::MAX);
}
