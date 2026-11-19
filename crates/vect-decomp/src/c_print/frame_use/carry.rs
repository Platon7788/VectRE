//! How an escaping value carries a frame address through an operation
//! ([`FrameUse`] `walk`): whether the result may still be that address,
//! by how much it may be moved, and whether its offset stays exact.
use super::*;

/// Largest alignment slack of an `and` mask that still keeps an escaping
/// address a stack address ([`carried_pointer`]): page alignment.
pub(super) const MAX_ALIGN_SLACK: u64 = 0xfff;

/// Operand `o` of `code(args)` carries the result's address — the result
/// may be that address moved by an offset, a part of it, rounded or
/// selected — and by how many bytes the operation may move it down (an
/// `and` alignment mask). `None` only for operations positively known to
/// leave no address of `o` in the result: `^` (`cookie ^ rsp`), `*`, `/`,
/// `%`, shifts, comparisons and other predicates, `stack - stack`, the high
/// part of a `piece` or a `subpiece`, a constant mask that is no alignment
/// (`& 0xff`). Everything else carries: an escape missed leaves a separate
/// C variable the callee may overwrite (wrong C), one assumed costs only a
/// wider array.
///
/// A lifted `cmov` select `(x & m) | (y & ~m)` is recognized before this
/// ([`select_arms`]). A non-constant `and` reaching here is a select of
/// another shape (`neg; sbb; and`: `c ? &a : 0`) or a mask computed at run
/// time: it carries with no slack — a variable mask rounding an address
/// down below its base is not modelled (an accepted risk, like a negative
/// index) — and the escape is [`Escaped::wild`] ([`moves_exactly`]).
pub(super) fn carried_pointer(
    high: &HighFunc,
    abi: &Abi,
    code: OpCode,
    args: &[ExprId],
    size: u16,
    o: ExprId,
) -> Option<u64> {
    let first = args.first() == Some(&o);
    match code {
        OpCode::IntXor
        | OpCode::IntMult
        | OpCode::IntDiv
        | OpCode::IntSDiv
        | OpCode::IntRem
        | OpCode::IntSRem
        | OpCode::IntLeft
        | OpCode::IntRight
        | OpCode::IntSRight
        | OpCode::IntEqual
        | OpCode::IntNotEqual
        | OpCode::IntLess
        | OpCode::IntSLess
        | OpCode::IntLessEqual
        | OpCode::IntSLessEqual
        | OpCode::IntCarry
        | OpCode::IntSCarry
        | OpCode::IntSBorrow
        | OpCode::BoolAnd
        | OpCode::BoolOr
        | OpCode::BoolNot => None,
        // A difference of two stack addresses is an integer.
        OpCode::IntSub => {
            let stack = |e: &ExprId| expr_is_sp_fp(high, *e, abi);
            (!(args.len() == 2 && args.iter().all(stack))).then_some(0)
        }
        // The low part of an address is that address; the high part is not.
        OpCode::SubPiece => {
            (first && args.get(1).and_then(|&k| as_const(high, k)) == Some(0)).then_some(0)
        }
        // `piece(high, low)`: the address is the low part.
        OpCode::Piece => (args.get(1) == Some(&o)).then_some(0),
        OpCode::IntAnd => {
            let Some(other) = args.iter().copied().find(|&a| a != o) else { return Some(0) };
            let Some(mask) = as_const(high, other) else { return Some(0) };
            let bits = u32::from(size).saturating_mul(8);
            let width = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
            let slack = !mask & width;
            (slack <= MAX_ALIGN_SLACK).then_some(slack)
        }
        _ => Some(0),
    }
}

/// Whether the result of `code(args)` is operand `o`'s address moved by a
/// proven amount: a copy, an extension, the low part, an alignment mask
/// (its slack is widened, [`carried_pointer`]). Anything else — a sum with
/// a value, a non-constant mask, an arbitrary operation — moves it by an
/// unknown amount: the escape is [`Escaped::wild`].
pub(super) fn moves_exactly(high: &HighFunc, code: OpCode, args: &[ExprId], o: ExprId) -> bool {
    match code {
        OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece | OpCode::Piece => true,
        OpCode::IntAnd => args.iter().any(|&a| a != o && as_const(high, a).is_some()),
        _ => false,
    }
}

/// `(x - y) & m` with `x`, `y` stack values and a non-constant mask `m`:
/// the select `y + ((x - y) & m)` (`sbb eax, eax; and eax, ecx; add eax,
/// edx`) gives exactly `x` or `y`, so both escape although their
/// difference alone is an integer ([`carried_pointer`]). The difference may
/// sit in a variable assigned once ([`single_defs`]).
pub(super) fn masked_difference(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    (code, args): (OpCode, &[ExprId]),
    o: ExprId,
) -> Option<[ExprId; 2]> {
    if code != OpCode::IntAnd || args.iter().any(|&a| a != o && as_const(high, a).is_some()) {
        return None;
    }
    match high.expr(through_var(high, defs, o)) {
        ExprKind::Op { code: OpCode::IntSub | OpCode::IntXor, args: d, .. }
            if d.len() == 2 && d.iter().all(|&a| expr_is_sp_fp(high, a, abi)) =>
        {
            Some([d[0], d[1]])
        }
        _ => None,
    }
}

/// The lifted `cmov` select `(x & m) | (y & ~m)` in any operand order
/// (`vect_lift` x86 `select`), `m` a predicate mask (`0` or `-1`,
/// [`predicate_mask`]): `(x, y, m)`. The result is exactly `x` or `y`, so
/// each carries the address with no slack and its offset stays exact.
pub(super) fn select_arms(
    high: &HighFunc,
    defs: &HashMap<VarId, ExprId>,
    code: OpCode,
    args: &[ExprId],
) -> Option<(ExprId, ExprId, ExprId)> {
    if code != OpCode::IntOr || args.len() != 2 {
        return None;
    }
    let and = |e: ExprId| match high.expr(e) {
        ExprKind::Op { code: OpCode::IntAnd, args, .. } if args.len() == 2 => {
            Some((args[0], args[1]))
        }
        _ => None,
    };
    let not = |e: ExprId| match high.expr(peel_copies(high, e)) {
        ExprKind::Op { code: OpCode::IntNot, args, .. } if args.len() == 1 => {
            Some(peel_copies(high, args[0]))
        }
        _ => None,
    };
    let (p, q) = (and(args[0])?, and(args[1])?);
    for (p, q) in [(p, q), (q, p)] {
        for (x, m) in [(p.0, p.1), (p.1, p.0)] {
            if !predicate_mask(high, defs, m) {
                continue;
            }
            for (y, n) in [(q.0, q.1), (q.1, q.0)] {
                if not(n) == Some(peel_copies(high, m)) {
                    return Some((x, y, m));
                }
            }
        }
    }
    None
}

/// A store address that may point into the frame though it names no slot:
/// a stack address or a stack variable reached through operations that carry
/// an address ([`carried_pointer`], a masked difference) — `[rsp+rax*8+8]`,
/// a `cmov` select of `&a` and a foreign pointer. Such a store may write any
/// slot (the stores' own checks of [`super::super::param_copies`] and
/// [`super::super::param_proof`]).
pub(in crate::c_print) fn may_point_into_frame(high: &HighFunc, abi: &Abi, addr: ExprId) -> bool {
    let no_defs = HashMap::new();
    let mut stack = vec![addr];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        if stack_address(high, e, abi).is_some() {
            return true;
        }
        match *high.expr(e) {
            ExprKind::Var(v) if high.is_stack_var(v, abi) => return true,
            ExprKind::Op { code, ref args, size } => {
                for &o in args {
                    if carried_pointer(high, abi, code, args, size, o).is_some() {
                        stack.push(o);
                    }
                    let pair = masked_difference(high, abi, &no_defs, (code, args), o);
                    stack.extend(pair.into_iter().flatten());
                }
            }
            _ => {}
        }
    }
    false
}

/// `e` under `Copy` wrappers.
fn peel_copies(high: &HighFunc, mut e: ExprId) -> ExprId {
    for _ in 0..MAX_CHAIN {
        match high.expr(e) {
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => e = args[0],
            _ => break,
        }
    }
    e
}

/// `m` is `0` or `-1`: `-(zext(p))` of a predicate `p`, or a variable
/// assigned once from one ([`single_defs`]).
fn predicate_mask(high: &HighFunc, defs: &HashMap<VarId, ExprId>, m: ExprId) -> bool {
    mask_expr(high, through_var(high, defs, m))
}

/// `-(zext(p))`, `p` a predicate (a comparison, a flag, a boolean op).
fn mask_expr(high: &HighFunc, m: ExprId) -> bool {
    let ExprKind::Op { code: OpCode::IntNegate, args, .. } = high.expr(peel_copies(high, m)) else {
        return false;
    };
    let Some(&z) = args.first() else { return false };
    let ExprKind::Op { code: OpCode::IntZExt, args, .. } = high.expr(peel_copies(high, z)) else {
        return false;
    };
    args.first().is_some_and(|&p| match high.expr(peel_copies(high, p)) {
        ExprKind::Op { code, .. } => code.is_predicate(),
        _ => false,
    })
}

/// Variables assigned exactly once (and by no call) → the value: High keeps
/// the mask of a `cmov` in a variable read by both arms, and the difference
/// of a masked-difference select in another.
pub(super) fn single_defs(high: &HighFunc) -> HashMap<VarId, ExprId> {
    let mut defs: HashMap<VarId, Option<ExprId>> = HashMap::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        let (dst, src) = match s {
            Stmt::Assign { dst, src, .. } => (*dst, Some(*src)),
            Stmt::Call { ret: Some(dst), .. } => (*dst, None),
            _ => continue,
        };
        defs.entry(dst).and_modify(|d| *d = None).or_insert(src);
    }
    defs.into_iter().filter_map(|(v, d)| Some((v, d?))).collect()
}

/// `e`, or the single definition of the variable `e` is ([`single_defs`]).
fn through_var(high: &HighFunc, defs: &HashMap<VarId, ExprId>, e: ExprId) -> ExprId {
    let e = peel_copies(high, e);
    match *high.expr(e) {
        ExprKind::Var(v) => defs.get(&v).map_or(e, |&d| peel_copies(high, d)),
        _ => e,
    }
}
