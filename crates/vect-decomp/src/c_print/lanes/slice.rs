//! The low lane of a 16-byte operation: the same operation on the
//! operands' low bytes (`andps`/`xorps`/`orps`, `+`, `-`, `*`), the scalar
//! convert of a packed one (`cvtdq2pd`, `cvtps2pd`), or the scalar
//! arithmetic of a packed one working lane by lane (`addpd` → `addsd`,
//! `unpcklpd` → its destination's low lane).
use super::*;
use vect_ir::IntrinsicId;
use vect_lift::x86::scalar_fp::{PackedLow, packed_lane_op, packed_low_lane};

/// How deep [`slice_of`] follows an operation tree.
pub(super) const SLICE_DEPTH: usize = 16;

/// `SubPiece(e, 0)` of `W ≤ 8` bytes over a 16-byte `e` whose low bytes
/// depend only on its operands' low bytes ([`is_wide_low_op`]) is the same
/// operation on the low `W` bytes of its operands: bitwise operations do not
/// carry between bytes, and addition, subtraction, multiplication and
/// negation carry only upward (`adc` chains, `luaV_idiv`). `andps xmm0, [mask]` (`fabs`: `xmm0 = zext(x) &
/// load16(mask)`, then `movsd [dst], xmm0`) becomes `x & load8(mask)`; the
/// vector variable under it is then read only through its low slice, and
/// [`super::project`] narrows it. A slice of a 16-byte load is a load of `W`
/// bytes at the same address (little-endian), of a constant — its low
/// bytes, of `IntZExt(y)`/`Piece(_, y)` — `y` (or its slice). Any other
/// operand keeps the expression as it is.
pub(super) fn push_low_slices(high: &mut HighFunc) {
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code: OpCode::SubPiece, args, size } = &high.exprs[i] else { continue };
        let (&[e, _], w) = (&args[..], *size) else { continue };
        if !matches!(w, 1 | 2 | 4 | 8)
            || semantic::subpiece_offset(high, &args[..]) != Some(0)
            || !(is_wide_low_op(high, e)
                || is_wide_extension(high, e)
                || packed_convert(high, e).is_some()
                || packed_lanes(high, e).is_some())
            || !sliceable(high, e, w, SLICE_DEPTH)
        {
            continue;
        }
        let low = slice_of(high, e, w);
        high.exprs[i] = high.exprs[low.index()].clone();
    }
}

/// A 16-byte operation whose low bytes are the same operation on its
/// operands' low bytes: bitwise, `+`, `-`, `*`, negation, complement.
fn is_wide_low_op(high: &HighFunc, e: ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op {
            code:
                OpCode::IntAnd
                | OpCode::IntOr
                | OpCode::IntXor
                | OpCode::IntAdd
                | OpCode::IntSub
                | OpCode::IntMult,
            args,
            size,
        } => args.len() == 2 && *size > 8,
        ExprKind::Op { code: OpCode::IntNegate | OpCode::IntNot, args, size } => {
            args.len() == 1 && *size > 8
        }
        _ => false,
    }
}

/// A packed convert of one source ([`packed_low_lane`]): its scalar
/// operation, the width of the source lane and the source.
pub(super) fn packed_convert(high: &HighFunc, e: ExprId) -> Option<(IntrinsicId, u16, ExprId)> {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::Intrinsic(id), args, .. } if args.len() == 1 => {
            packed_low_lane(*id).map(|(scalar, lane)| (scalar, lane, args[0]))
        }
        _ => None,
    }
}

/// A packed operation working lane by lane ([`packed_lane_op`]): its low
/// lane and its operands.
fn packed_lanes(high: &HighFunc, e: ExprId) -> Option<(PackedLow, [ExprId; 2])> {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::Intrinsic(id), args, size }
            if args.len() == 2 && *size > 8 =>
        {
            packed_lane_op(*id).map(|low| (low, [args[0], args[1]]))
        }
        _ => None,
    }
}

/// A widening to more than eight bytes: `IntZExt`, `IntSExt`, `Piece`.
fn is_wide_extension(high: &HighFunc, e: ExprId) -> bool {
    matches!(
        high.expr(e),
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Piece, size, .. }
            if *size > 8
    )
}

/// The operand under a low slice that [`slice_of`] can narrow to `w` bytes.
pub(super) fn sliceable(high: &HighFunc, e: ExprId, w: u16, depth: usize) -> bool {
    let size = expr_size(high, e);
    if size == w {
        return true;
    }
    if size < w || depth == 0 {
        return false;
    }
    match high.expr(e) {
        ExprKind::Const { .. } | ExprKind::Var(_) | ExprKind::Load { .. } => true,
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. } if args.len() == 1 => {
            expr_size(high, args[0]) <= w || sliceable(high, args[0], w, depth - 1)
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            sliceable(high, args[1], w, depth - 1)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2 && semantic::subpiece_offset(high, args) == Some(0) =>
        {
            sliceable(high, args[0], w, depth - 1)
        }
        ExprKind::Op { .. } if is_wide_low_op(high, e) => {
            let ExprKind::Op { args, .. } = high.expr(e) else { return false };
            args.iter().all(|&a| sliceable(high, a, w, depth - 1))
        }
        // The low lane is eight bytes; a narrower slice is a slice of it.
        ExprKind::Op { .. } if w <= 8 && packed_convert(high, e).is_some() => {
            packed_convert(high, e)
                .is_some_and(|(_, lane, src)| sliceable(high, src, lane, depth - 1))
        }
        ExprKind::Op { .. } if w <= 8 => match packed_lanes(high, e) {
            Some((PackedLow::Dest, args)) => sliceable(high, args[0], w, depth - 1),
            Some((PackedLow::Scalar(_), args)) => {
                args.iter().all(|&a| sliceable(high, a, 8, depth - 1))
            }
            None => false,
        },
        _ => false,
    }
}

/// The low `w` bytes of `e`, which [`sliceable`] accepted.
pub(super) fn slice_of(high: &mut HighFunc, e: ExprId, w: u16) -> ExprId {
    if expr_size(high, e) == w {
        return e;
    }
    if let Some((scalar, lane, src)) = packed_convert(high, e) {
        let low = slice_of(high, src, lane);
        let args = smallvec::smallvec![low];
        let lane = high.intern(ExprKind::Op { code: OpCode::Intrinsic(scalar), args, size: 8 });
        return if w == 8 { lane } else { low_subpiece(high, lane, w) };
    }
    match packed_lanes(high, e) {
        Some((PackedLow::Dest, args)) => return slice_of(high, args[0], w),
        Some((PackedLow::Scalar(scalar), args)) => {
            let args = args.iter().map(|&a| slice_of(high, a, 8)).collect();
            let lane = high.intern(ExprKind::Op { code: OpCode::Intrinsic(scalar), args, size: 8 });
            return if w == 8 { lane } else { low_subpiece(high, lane, w) };
        }
        None => {}
    }
    match high.expr(e).clone() {
        ExprKind::Const { value, .. } => {
            let mask = if w >= 8 { u64::MAX } else { (1u64 << (w * 8)) - 1 };
            high.intern(ExprKind::Const { value: value & mask, size: w })
        }
        ExprKind::Load { addr, class, .. } => high.intern(ExprKind::Load { addr, size: w, class }),
        ExprKind::Var(_) => low_subpiece(high, e, w),
        ExprKind::Op { code: code @ (OpCode::IntZExt | OpCode::IntSExt), args, .. }
            if expr_size(high, args[0]) < w =>
        {
            high.intern(ExprKind::Op { code, args, size: w })
        }
        ExprKind::Op {
            code: OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece, args, ..
        } => slice_of(high, args[0], w),
        ExprKind::Op { code: OpCode::Piece, args, .. } => slice_of(high, args[1], w),
        ExprKind::Op { code, args, .. } if is_wide_low_op(high, e) => {
            let args = args.iter().map(|&a| slice_of(high, a, w)).collect();
            high.intern(ExprKind::Op { code, args, size: w })
        }
        // Not reached after `sliceable`; the plain slice keeps the value.
        ExprKind::Op { .. } => low_subpiece(high, e, w),
    }
}

/// `SubPiece(e, 0)` of `w` bytes.
fn low_subpiece(high: &mut HighFunc, e: ExprId, w: u16) -> ExprId {
    let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: smallvec::smallvec![e, zero],
        size: w,
    })
}
