//! What a scalar SSE floating-point intrinsic computes, for consumers that
//! print or evaluate it.
//!
//! The lifter keeps these instructions as `INTRINSIC` nodes numbered by their
//! exact encoding (`super::intrinsic`). A consumer that wants their value —
//! the C printer, which writes `double` arithmetic for them — asks here by
//! that number instead of keeping its own table of encodings: the numbers are
//! iced's, and this crate is the one that knows them.
//!
//! Node shape (see `super::intrinsic`): inputs are what the instruction
//! reads — the destination lane first when it is read, then the source — and
//! the output is the destination lane. Every operation here except the
//! two-operand arithmetic ignores the destination lane's old value, but the
//! decoder still names it as read (the upper lanes survive), so it arrives as
//! the first input; [`FpOp::reads_dest`] says whether it matters.

use iced_x86::Code;
use vect_ir::IntrinsicId;

/// A two-operand arithmetic operation: `dest = dest OP src`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FpBin {
    Add,
    Sub,
    Mul,
    Div,
    /// `MINSD`: `dest < src ? dest : src` (NaN or equal → `src`).
    Min,
    /// `MAXSD`: `dest > src ? dest : src` (NaN or equal → `src`).
    Max,
}

/// A scalar SSE floating-point operation. Widths are in bytes: 4 is
/// `float`, 8 is `double`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FpOp {
    /// `addsd`/`addss`, …: inputs `(dest, src)`.
    Bin { op: FpBin, width: u16 },
    /// `sqrtsd`/`sqrtss`: inputs `(dest, src)`, the result is `sqrt(src)`.
    Sqrt { width: u16 },
    /// `cvtsi2sd`/`cvtsi2ss`: inputs `(dest, int)`, a signed integer of
    /// `int_width` bytes rounded to the float (current rounding mode; the
    /// default is to nearest).
    FromInt { int_width: u16, width: u16 },
    /// `cvttsd2si`/`cvttss2si`: input `(src)`, truncated toward zero to a
    /// signed integer of `int_width` bytes; NaN or out of range gives the
    /// integer indefinite (only the sign bit set).
    ToIntTrunc { width: u16, int_width: u16 },
    /// `cvtss2sd`: inputs `(dest, src)`, a `float` widened to `double`.
    Widen,
    /// `cvtsd2ss`: inputs `(dest, src)`, a `double` rounded to `float`.
    Narrow,
    /// `ucomisd`/`comisd`/`ucomiss`/`comiss`: inputs `(a, b)`, no lane is
    /// written; the output is the three flags it sets, one byte each, in the
    /// order [`compare_flag`] names. (`comisd` differs from `ucomisd` only
    /// in raising invalid on a quiet NaN, which is masked by default: the
    /// flags are the same.)
    Compare { width: u16 },
}

/// A flag a scalar compare sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FpFlag {
    /// CF: `a < b` or unordered.
    Carry,
    /// PF: unordered (either operand NaN).
    Parity,
    /// ZF: `a == b` or unordered.
    Zero,
}

/// The flag at byte `offset` of a compare's output. The lifter writes the
/// flags an instruction sets in register-file order (CF, PF, ZF; AF, SF and
/// OF are cleared by separate constant writes), one byte each.
pub fn compare_flag(offset: u64) -> Option<FpFlag> {
    match offset {
        0 => Some(FpFlag::Carry),
        1 => Some(FpFlag::Parity),
        2 => Some(FpFlag::Zero),
        _ => None,
    }
}

impl FpOp {
    /// Whether the destination lane's old value is an operand.
    pub fn reads_dest(self) -> bool {
        matches!(self, FpOp::Bin { .. } | FpOp::Compare { .. })
    }
}

/// The operation of an `INTRINSIC` node, if it is one of the scalar SSE
/// floating-point instructions with a register or memory source.
pub fn scalar_fp(id: IntrinsicId) -> Option<FpOp> {
    let code = Code::try_from(usize::try_from(id.0).ok()?).ok()?;
    use FpBin::*;
    Some(match code {
        Code::Addsd_xmm_xmmm64 => FpOp::Bin { op: Add, width: 8 },
        Code::Subsd_xmm_xmmm64 => FpOp::Bin { op: Sub, width: 8 },
        Code::Mulsd_xmm_xmmm64 => FpOp::Bin { op: Mul, width: 8 },
        Code::Divsd_xmm_xmmm64 => FpOp::Bin { op: Div, width: 8 },
        Code::Minsd_xmm_xmmm64 => FpOp::Bin { op: Min, width: 8 },
        Code::Maxsd_xmm_xmmm64 => FpOp::Bin { op: Max, width: 8 },
        Code::Addss_xmm_xmmm32 => FpOp::Bin { op: Add, width: 4 },
        Code::Subss_xmm_xmmm32 => FpOp::Bin { op: Sub, width: 4 },
        Code::Mulss_xmm_xmmm32 => FpOp::Bin { op: Mul, width: 4 },
        Code::Divss_xmm_xmmm32 => FpOp::Bin { op: Div, width: 4 },
        Code::Minss_xmm_xmmm32 => FpOp::Bin { op: Min, width: 4 },
        Code::Maxss_xmm_xmmm32 => FpOp::Bin { op: Max, width: 4 },
        Code::Sqrtsd_xmm_xmmm64 => FpOp::Sqrt { width: 8 },
        Code::Sqrtss_xmm_xmmm32 => FpOp::Sqrt { width: 4 },
        Code::Cvtsi2sd_xmm_rm32 => FpOp::FromInt { int_width: 4, width: 8 },
        Code::Cvtsi2sd_xmm_rm64 => FpOp::FromInt { int_width: 8, width: 8 },
        Code::Cvtsi2ss_xmm_rm32 => FpOp::FromInt { int_width: 4, width: 4 },
        Code::Cvtsi2ss_xmm_rm64 => FpOp::FromInt { int_width: 8, width: 4 },
        Code::Cvttsd2si_r32_xmmm64 => FpOp::ToIntTrunc { width: 8, int_width: 4 },
        Code::Cvttsd2si_r64_xmmm64 => FpOp::ToIntTrunc { width: 8, int_width: 8 },
        Code::Cvttss2si_r32_xmmm32 => FpOp::ToIntTrunc { width: 4, int_width: 4 },
        Code::Cvttss2si_r64_xmmm32 => FpOp::ToIntTrunc { width: 4, int_width: 8 },
        Code::Cvtss2sd_xmm_xmmm32 => FpOp::Widen,
        Code::Cvtsd2ss_xmm_xmmm64 => FpOp::Narrow,
        Code::Ucomisd_xmm_xmmm64 | Code::Comisd_xmm_xmmm64 => FpOp::Compare { width: 8 },
        Code::Ucomiss_xmm_xmmm32 | Code::Comiss_xmm_xmmm32 => FpOp::Compare { width: 4 },
        _ => return None,
    })
}

/// A packed convert whose low lane is a scalar convert of its source's low
/// lane: `cvtdq2pd` (two `int32` to two `double`) and `cvtps2pd` (two
/// `float` to two `double`). Returns the number of that scalar operation — a
/// [`scalar_fp`] node without its destination input (it ignores the
/// destination lane) — and the width of the source lane. Both conversions
/// are exact, so the low lane is the scalar result in any rounding mode.
pub fn packed_low_lane(id: IntrinsicId) -> Option<(IntrinsicId, u16)> {
    let code = Code::try_from(usize::try_from(id.0).ok()?).ok()?;
    let scalar = match code {
        Code::Cvtdq2pd_xmm_xmmm64 => Code::Cvtsi2sd_xmm_rm32,
        Code::Cvtps2pd_xmm_xmmm64 => Code::Cvtss2sd_xmm_xmmm32,
        _ => return None,
    };
    Some((IntrinsicId(scalar as u32), 4))
}

/// Whether the low `double` lane of the intrinsic's result is a scalar value
/// of its operands' low lanes: a scalar operation ([`scalar_fp`]), a packed
/// convert ([`packed_low_lane`]: MSVC's `(double)i` as `cvtdq2pd`), the
/// packed `addpd`/`subpd`/`mulpd` (lane by lane) and `unpcklpd` (the low
/// lane is the destination's). A consumer asking whether a 16-byte `xmm`
/// value carries a scalar `double` (a return in `xmm0`) takes these; any
/// other packed operation — an integer shuffle (`punpcklqdq`), `shufpd`
/// (its immediate may pick the high lane) — computes lanes, not a scalar.
pub fn low_lane_scalar(id: IntrinsicId) -> bool {
    if scalar_fp(id).is_some() || packed_low_lane(id).is_some() {
        return true;
    }
    let Some(code) = usize::try_from(id.0).ok().and_then(|n| Code::try_from(n).ok()) else {
        return false;
    };
    matches!(
        code,
        Code::Addpd_xmm_xmmm128
            | Code::Subpd_xmm_xmmm128
            | Code::Mulpd_xmm_xmmm128
            | Code::Unpcklpd_xmm_xmmm128
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packed_convert_names_its_scalar_lane() {
        let id = |c: Code| IntrinsicId(c as u32);
        let (s, w) = packed_low_lane(id(Code::Cvtdq2pd_xmm_xmmm64)).unwrap();
        assert_eq!((scalar_fp(s), w), (Some(FpOp::FromInt { int_width: 4, width: 8 }), 4));
        let (s, w) = packed_low_lane(id(Code::Cvtps2pd_xmm_xmmm64)).unwrap();
        assert_eq!((scalar_fp(s), w), (Some(FpOp::Widen), 4));
        assert_eq!(packed_low_lane(id(Code::Cvtdq2ps_xmm_xmmm128)), None);
    }

    #[test]
    fn a_low_lane_scalar_is_a_double_lane_not_an_integer_shuffle() {
        let id = |c: Code| IntrinsicId(c as u32);
        for c in [
            Code::Mulsd_xmm_xmmm64,
            Code::Cvtdq2pd_xmm_xmmm64,
            Code::Cvtps2pd_xmm_xmmm64,
            Code::Addpd_xmm_xmmm128,
            Code::Unpcklpd_xmm_xmmm128,
        ] {
            assert!(low_lane_scalar(id(c)), "{c:?}");
        }
        for c in [
            Code::Punpcklqdq_xmm_xmmm128,
            Code::Shufpd_xmm_xmmm128_imm8,
            Code::Pshufd_xmm_xmmm128_imm8,
        ] {
            assert!(!low_lane_scalar(id(c)), "{c:?}");
        }
    }

    #[test]
    fn the_number_is_the_encoding() {
        let id = |c: Code| IntrinsicId(c as u32);
        assert_eq!(
            scalar_fp(id(Code::Mulsd_xmm_xmmm64)),
            Some(FpOp::Bin { op: FpBin::Mul, width: 8 })
        );
        assert_eq!(
            scalar_fp(id(Code::Cvttsd2si_r32_xmmm64)),
            Some(FpOp::ToIntTrunc { width: 8, int_width: 4 })
        );
        assert_eq!(scalar_fp(id(Code::Ucomisd_xmm_xmmm64)), Some(FpOp::Compare { width: 8 }));
        assert_eq!(scalar_fp(id(Code::Pshufd_xmm_xmmm128_imm8)), None);
        assert_eq!(scalar_fp(IntrinsicId(u32::MAX)), None);
    }
}
