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

/// The signedness of a division or remainder that may trap
/// ([`HighFunc::may_trap`]); `None` for anything else, a division by a
/// constant that cannot trap included.
pub(crate) fn trapping(high: &HighFunc, e: ExprId) -> Option<bool> {
    let ExprKind::Op { code, args, .. } = high.expr(e) else { return None };
    code.division_signedness().filter(|_| high.may_trap(*code, args))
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
