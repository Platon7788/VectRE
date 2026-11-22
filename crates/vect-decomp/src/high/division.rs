//! Divisions that may trap, shared by every pass that drops or moves an
//! expression as pure.
//!
//! x86 `div`/`idiv` traps (`#DE`) on a zero divisor and on a quotient that
//! does not fit (`MIN / -1`); the trap is the instruction's observable
//! outcome. A division whose divisor is not a constant that rules both out
//! ([`HighFunc::may_trap`]) is therefore no pure expression: it may go only
//! where an equal division — same operands, same signedness, so the same
//! trap ([`same_trap`]) — is still evaluated at the same point of the
//! effects around it.
use std::collections::HashSet;

use vect_ir::OpCode;

use super::{ExprId, ExprKind, HighFunc, TypeHint, VarId};

/// How deep [`same`] compares two trees.
pub(crate) const SAME_DEPTH: usize = 8;

/// Upper bound on visited nodes per walk.
const MAX_NODES: usize = 4096;

/// The width of `e` in bytes (a variable's from its hint).
fn width(high: &HighFunc, e: ExprId) -> Option<u16> {
    match high.expr(e) {
        ExprKind::Const { size, .. } | ExprKind::Load { size, .. } | ExprKind::Op { size, .. } => {
            Some(*size)
        }
        ExprKind::Var(v) => high.vars.get(v.index()).map(|var| match var.hint {
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size } => size,
        }),
    }
}

/// `e` without identity wrappers: a `Copy` or a `SubPiece` at offset 0 of
/// its own width (narrowing leaves `SubPiece(v, 0)` over a variable that
/// became that wide).
fn bare(high: &HighFunc, mut e: ExprId) -> ExprId {
    for _ in 0..SAME_DEPTH {
        let inner = match high.expr(e) {
            ExprKind::Op { code: OpCode::Copy, args, size } if args.len() == 1 => (args[0], *size),
            ExprKind::Op { code: OpCode::SubPiece, args, size }
                if args.len() == 2
                    && matches!(high.expr(args[1]), ExprKind::Const { value: 0, .. }) =>
            {
                (args[0], *size)
            }
            _ => return e,
        };
        if width(high, inner.0) != Some(inner.1) {
            return e;
        }
        e = inner.0;
    }
    e
}

/// Two trees of one expression that compute the same value: the same node,
/// or the same shape over the same variables, constants and loads (loads
/// of one expression read memory at the same point), identity wrappers
/// aside ([`bare`]).
pub(crate) fn same(high: &HighFunc, a: ExprId, b: ExprId, depth: usize) -> bool {
    if a == b {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let (a, b) = (bare(high, a), bare(high, b));
    if a == b {
        return true;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (ExprKind::Const { value: x, size: s }, ExprKind::Const { value: y, size: t }) => {
            x == y && s == t
        }
        (ExprKind::Load { addr: x, size: s, .. }, ExprKind::Load { addr: y, size: t, .. }) => {
            s == t && same(high, *x, *y, depth - 1)
        }
        (
            ExprKind::Op { code: c, args: x, size: s },
            ExprKind::Op { code: d, args: y, size: t },
        ) => {
            c == d
                && s == t
                && x.len() == y.len()
                && x.iter().zip(y.iter()).all(|(&p, &q)| same(high, p, q, depth - 1))
        }
        _ => false,
    }
}

/// `e` may read memory (or is too deep to tell).
pub(crate) fn reads_memory(high: &HighFunc, e: ExprId, depth: usize) -> bool {
    match high.expr(e) {
        ExprKind::Load { .. } => true,
        ExprKind::Var(_) | ExprKind::Const { .. } => false,
        ExprKind::Op { args, .. } => {
            depth == 0 || args.iter().any(|&a| reads_memory(high, a, depth - 1))
        }
    }
}

/// `e` may read variable `v` (or is too deep to tell).
pub(crate) fn reads_var(high: &HighFunc, e: ExprId, v: VarId, depth: usize) -> bool {
    match high.expr(e) {
        ExprKind::Var(x) => *x == v,
        ExprKind::Const { .. } => false,
        ExprKind::Load { addr, .. } => depth == 0 || reads_var(high, *addr, v, depth - 1),
        ExprKind::Op { args, .. } => {
            depth == 0 || args.iter().any(|&a| reads_var(high, a, v, depth - 1))
        }
    }
}

/// `e` (a dividend) is the zero (`signed`: sign) extension of its low half,
/// so a quotient by a constant other than 0 (and -1) fits the half x86
/// `div`/`idiv` writes ([`vect_ir::OpCode::division_may_trap`]): a constant
/// that is, an extension from at most the half, or `Piece(hi, lo)` whose
/// `hi` is zero (`xor edx, edx`) or the sign of `lo` (`cdq`, `sar edx,
/// 31`). Anything else — a variable, a `Piece` with an upper word of its
/// own — may hold junk above: unproven.
pub(crate) fn dividend_extended(high: &HighFunc, e: ExprId, signed: bool) -> bool {
    let e = bare(high, e);
    let Some(size) = width(high, e) else { return false };
    match high.expr(e) {
        ExprKind::Const { value, size } => {
            OpCode::constant_dividend_extended(*value, *size, signed)
        }
        ExprKind::Op { code: OpCode::IntZExt, args, .. } if !signed && args.len() == 1 => {
            width(high, args[0]).is_some_and(|w| w * 2 <= size)
        }
        ExprKind::Op { code: OpCode::IntSExt, args, .. } if signed && args.len() == 1 => {
            width(high, args[0]).is_some_and(|w| w * 2 <= size)
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let (hi, lo) = (args[0], args[1]);
            let n = width(high, lo).unwrap_or(0);
            n * 2 == size
                && width(high, hi) == Some(n)
                && if signed { sign_of(high, hi, lo, n) } else { zero(high, hi, SAME_DEPTH) }
        }
        _ => false,
    }
}

/// `e` is zero: a constant, a copy, extension or low part of zero, `x ^ x`,
/// `x - x`.
fn zero(high: &HighFunc, e: ExprId, depth: usize) -> bool {
    match high.expr(e) {
        ExprKind::Const { value, size } => {
            let mask = if *size >= 8 { u64::MAX } else { (1u64 << (u32::from(*size) * 8)) - 1 };
            value & mask == 0
        }
        ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt, args, .. }
            if args.len() == 1 && depth > 0 =>
        {
            zero(high, args[0], depth - 1)
        }
        ExprKind::Op { code: OpCode::IntXor | OpCode::IntSub, args, .. } if args.len() == 2 => {
            same(high, args[0], args[1], SAME_DEPTH)
        }
        // The low part of zero.
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2
                && depth > 0
                && matches!(high.expr(args[1]), ExprKind::Const { value: 0, .. }) =>
        {
            zero(high, args[0], depth - 1)
        }
        _ => false,
    }
}

/// `hi` (`n` bytes) is the sign of `lo`: `IntSRight(lo, 8n - 1)` or
/// `SubPiece(IntSExt(lo), n)`, or two constants that agree.
fn sign_of(high: &HighFunc, hi: ExprId, lo: ExprId, n: u16) -> bool {
    let hi = bare(high, hi);
    let is_const =
        |e: ExprId, v: u64| matches!(high.expr(e), ExprKind::Const { value, .. } if *value == v);
    match high.expr(hi) {
        ExprKind::Op { code: OpCode::IntSRight, args, .. } if args.len() == 2 => {
            is_const(args[1], u64::from(n) * 8 - 1)
                && width(high, args[0]) == Some(n)
                && same(high, args[0], lo, SAME_DEPTH)
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2 && is_const(args[1], u64::from(n)) =>
        {
            matches!(high.expr(args[0]), ExprKind::Op { code: OpCode::IntSExt, args: inner, .. }
                if inner.len() == 1
                    && width(high, inner[0]) == Some(n)
                    && same(high, inner[0], lo, SAME_DEPTH))
        }
        ExprKind::Const { value: h, .. } => {
            let ExprKind::Const { value: l, .. } = high.expr(lo) else { return false };
            let bits = u32::from(n) * 8;
            if bits == 0 || bits > 32 {
                return false;
            }
            let mask = (1u64 << bits) - 1;
            let sign = if (l & mask) >> (bits - 1) & 1 == 1 { mask } else { 0 };
            h & mask == sign
        }
        _ => false,
    }
}

/// The signedness of a division or remainder that may trap
/// ([`HighFunc::may_trap`]); `None` for anything else, a division by a
/// constant that cannot trap included.
pub(crate) fn trapping(high: &HighFunc, e: ExprId) -> Option<bool> {
    let ExprKind::Op { code, .. } = high.expr(e) else { return None };
    code.division_signedness().filter(|_| high.may_trap_expr(e))
}

/// `a` and `b` are divisions that trap together: the same signedness and
/// the same operands ([`same`]). Quotient and remainder of one `div` do.
pub(crate) fn same_trap(high: &HighFunc, a: ExprId, b: ExprId) -> bool {
    let (Some(s), Some(t)) = (trapping(high, a), trapping(high, b)) else { return false };
    let (ExprKind::Op { args: x, .. }, ExprKind::Op { args: y, .. }) = (high.expr(a), high.expr(b))
    else {
        return false;
    };
    s == t && x.len() == y.len() && x.iter().zip(y).all(|(&p, &q)| same(high, p, q, SAME_DEPTH))
}

/// Appends the divisions that may trap which evaluating `e` evaluates
/// unconditionally (not under the right side of `&&`/`||`, which may not
/// run) — or, with `all`, at all; `None` past the bound.
pub(crate) fn divisions(
    high: &HighFunc,
    e: ExprId,
    all: bool,
    out: &mut Vec<ExprId>,
) -> Option<()> {
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() > MAX_NODES {
            return None;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Op { code: OpCode::BoolAnd | OpCode::BoolOr, args, .. } if !all => {
                stack.extend(args.first().copied());
            }
            ExprKind::Op { args, .. } => {
                if trapping(high, e).is_some() {
                    out.push(e);
                }
                stack.extend(args.iter().copied());
            }
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    Some(())
}
