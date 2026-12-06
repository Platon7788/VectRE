use super::{OpCode, Part, equal_width_part, whole};

#[test]
fn empty_and_full_width_masks() {
    assert_eq!(whole(0), 0);
    assert_eq!(whole(63), u64::MAX >> 1);
    assert_eq!(whole(64), u64::MAX);
    assert_eq!(whole(u16::MAX), u64::MAX);
    assert_eq!(Part::Prefix.carry(0), 0);
    assert_eq!(Part::Prefix.carry(1 << 63), u64::MAX);
}

#[test]
fn checked_structural_transfers_preserve_holes() {
    let mask = 0b0101_1001;
    assert_eq!(Part::Same.carry(mask), mask);
    assert_eq!(Part::Low(4).carry(mask), 0b1001);
    assert_eq!(Part::High(4).carry(mask), 0b0101);
    assert_eq!(Part::Slice(4).carry(mask), mask << 4);
    assert_eq!(Part::Slice(63).carry(1), 1 << 63);
    assert_eq!(Part::High(63).carry(1 << 63), 1);
    assert_eq!(Part::Slice(64).carry(1), 0);
    assert_eq!(Part::High(64).carry(1 << 63), 0);
    assert_eq!(Part::Slice(u64::MAX).carry(1), 0);
    assert_eq!(Part::High(u64::MAX).carry(1 << 63), 0);
    assert_eq!(Part::Sign(4).carry(0b0001), 0b0001);
    assert_eq!(Part::Sign(4).carry(0b0100_0001), 0b1001);
    assert_eq!(Part::Sign(63).carry(1 << 63), 1 << 62);
}

#[test]
fn equal_width_parts_distinguish_prefix_dependency_and_arity() {
    for (code, arity, dependency) in [
        (OpCode::IntAdd, 2, 0b0111),
        (OpCode::IntSub, 2, 0b0111),
        (OpCode::IntMult, 2, 0b0111),
        (OpCode::IntNegate, 1, 0b0111),
        (OpCode::IntAnd, 2, 0b0100),
        (OpCode::IntOr, 2, 0b0100),
        (OpCode::IntXor, 2, 0b0100),
        (OpCode::IntNot, 1, 0b0100),
    ] {
        assert_eq!(equal_width_part(code, arity).unwrap().carry(0b0100), dependency);
        assert!(equal_width_part(code, 3 - arity).is_none());
    }
    assert!(equal_width_part(OpCode::IntLeft, 2).is_none());
    assert!(equal_width_part(OpCode::IntEqual, 2).is_none());
    assert!(equal_width_part(OpCode::Copy, 1).is_none());
}
