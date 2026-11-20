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
/// A select — a lifted `cmov` `(x & m) | (y & ~m)`, `y + ((x - y) & m)`,
/// `y ^ ((x ^ y) & m)` — is recognized before this ([`select`]).
/// A non-constant `and` reaching here is a select of another shape (`neg;
/// sbb; and`: `c ? &a : 0`) or a mask computed at run time: it carries with no slack — a variable mask rounding an address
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

/// `(x - y) & m` with `x`, `y` stack values and a non-constant mask `m`,
/// reached as an `and` whose result escapes outside a [`select`] — kept in
/// a variable assigned once and added later, or added to another value
/// (`z + ((x - y) & m)`): it is `0` or the difference, so either address
/// may be in whatever it is added to, although the difference alone is an
/// integer ([`carried_pointer`]). The pair, and whether `m` is a predicate
/// mask ([`predicate_mask`]: the and moves neither address by an unknown
/// amount; the sum it goes into decides the rest). The difference may sit
/// in a variable assigned once ([`single_defs`]).
pub(super) fn masked_difference(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    (code, args): (OpCode, &[ExprId]),
    o: ExprId,
) -> Option<([ExprId; 2], bool)> {
    if code != OpCode::IntAnd || args.len() != 2 {
        return None;
    }
    let m = args.iter().copied().find(|&a| a != o)?;
    if as_const(high, m).is_some() {
        return None;
    }
    match high.expr(through_var(high, defs, o)) {
        ExprKind::Op { code: OpCode::IntSub | OpCode::IntXor, args: d, .. }
            if d.len() == 2 && d.iter().all(|&a| expr_is_sp_fp(high, a, abi)) =>
        {
            Some(([d[0], d[1]], predicate_mask(high, defs, m)))
        }
        _ => None,
    }
}

/// The lifted `cmov` select `(x & m) | (y & ~m)` in any operand order
/// (`vect_lift` x86 `select`), `m` a predicate mask (`0` or `-1`,
/// [`predicate_mask`]): `(x, y, m)`. The result is exactly `x` or `y`, so
/// each carries the address with no slack and its offset stays exact.
fn select_arms(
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

/// A select recognized at its outer node ([`select`]): the result is one
/// of `arms`, chosen by `mask`.
pub(super) struct Select {
    pub arms: [ExprId; 2],
    pub mask: ExprId,
    /// `mask` is a predicate mask (`0` or `-1`, [`predicate_mask`]): the
    /// result is exactly one arm, its offset unchanged. Otherwise the bits of
    /// the arms are mixed by a mask computed at run time: either arm's base
    /// escapes, by an unknown amount ([`Escaped::wild`]).
    pub exact: bool,
}

/// A select at the node `code(args)` whose value escapes:
/// - the lifted `cmov` `(x & m) | (y & ~m)` ([`select_arms`]), always exact;
/// - a select by the difference of the arms, `y + ((x - y) & m)` (`neg;
///   sbb; and; add`) or `y ^ ((x ^ y) & m)` (`xor; and; xor`), the
///   difference and the mask in any operand order, the difference possibly
///   in a variable assigned once ([`single_defs`]). The outer `^` alone
///   carries no address (`cookie ^ rsp`, [`carried_pointer`]), so the xor
///   select is only seen here, before the operands are split.
///
/// The difference select is exact only when the `y` inside the difference
/// is the outer `y`'s value: one node of the same tree (read at the same
/// time), or a stack address of the same proven offset (the same at any
/// time). A `y` read through a variable — the difference or the `and` kept
/// in one, or `y` matched by its definition — may be a later value (`t =
/// (x - y) & m` before `y` is assigned again, then `y + t`): the arms
/// escape, by an unknown amount ([`Escaped::wild`]).
pub(super) fn select(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    code: OpCode,
    args: &[ExprId],
) -> Option<Select> {
    if let Some((x, y, m)) = select_arms(high, defs, code, args) {
        return Some(Select { arms: [x, y], mask: m, exact: true });
    }
    let diff = match code {
        OpCode::IntAdd => OpCode::IntSub,
        OpCode::IntXor => OpCode::IntXor,
        _ => return None,
    };
    if args.len() != 2 {
        return None;
    }
    let ident = |a: ExprId, b: ExprId| peel_copies(high, a) == peel_copies(high, b);
    let same = |a: ExprId, b: ExprId| {
        ident(a, b) || through_var(high, defs, a) == through_var(high, defs, b)
    };
    let invariant = |a: ExprId, b: ExprId| {
        stack_address(high, a, abi).is_some_and(|o| stack_address(high, b, abi) == Some(o))
    };
    for (y, and) in [(args[0], args[1]), (args[1], args[0])] {
        let and_e = through_var(high, defs, and);
        let ExprKind::Op { code: OpCode::IntAnd, args: a, .. } = high.expr(and_e) else {
            continue;
        };
        if a.len() != 2 {
            continue;
        }
        for (dop, m) in [(a[0], a[1]), (a[1], a[0])] {
            if as_const(high, m).is_some() {
                continue;
            }
            let d_e = through_var(high, defs, dop);
            let ExprKind::Op { code: c, args: d, .. } = high.expr(d_e) else {
                continue;
            };
            if *c != diff || d.len() != 2 {
                continue;
            }
            // `x - y`: the subtrahend is the outer `y`; `x ^ y` either way.
            let (x, inner) = if same(d[1], y) {
                (d[0], d[1])
            } else if diff == OpCode::IntXor && same(d[0], y) {
                (d[1], d[0])
            } else {
                continue;
            };
            let inline =
                and_e == peel_copies(high, and) && d_e == peel_copies(high, dop) && ident(inner, y);
            let exact = predicate_mask(high, defs, m) && (inline || invariant(inner, y));
            return Some(Select { arms: [x, y], mask: m, exact });
        }
    }
    None
}

/// Operand `o` of an `^` no [`select`] explains, `(d) & m` with `d` an `^`
/// or a `-` of a stack value (`z ^ ((&a ^ y) & m)`, possibly through
/// variables assigned once): the stack values of `d`, whose addresses may be
/// in the result moved by an unknown amount ([`Escaped::wild`]) — the `^`
/// alone carries none ([`carried_pointer`]).
///
/// Known limit: only one level under the `and` — `d` itself, not a stack
/// value nested deeper in it (`z ^ (((&a ^ y) + c) & m)`, `z ^ ((&a ^ y) &
/// m & n)`). Such a shape is not seen here, so its stack value escapes only
/// if another operand carries it; no compiler pattern met so far nests it.
pub(super) fn xor_masked(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    code: OpCode,
    o: ExprId,
) -> Vec<ExprId> {
    if code != OpCode::IntXor {
        return Vec::new();
    }
    let ExprKind::Op { code: OpCode::IntAnd, args, .. } = high.expr(through_var(high, defs, o))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &a in args {
        if let ExprKind::Op { code: OpCode::IntXor | OpCode::IntSub, args: d, .. } =
            high.expr(through_var(high, defs, a))
        {
            out.extend(d.iter().copied().filter(|&x| expr_is_sp_fp(high, x, abi)));
        }
    }
    out
}

/// A store address that may point into the frame though it names no slot:
/// a stack address or a stack variable reached through operations that carry
/// an address ([`carried_pointer`], a select by [`select`], a masked
/// difference) — `[rsp+rax*8+8]`, a `cmov` select of `&a` and a foreign
/// pointer, `y ^ ((&a ^ y) & m)`, `z ^ ((&a ^ y) & m)` ([`xor_masked`]).
/// Such a store may write any slot (the stores' own checks of
/// [`super::super::param_copies`] and [`super::super::param_proof`]).
/// `defs`: [`single_defs`] of the same High.
pub(in crate::c_print) fn may_point_into_frame(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, ExprId>,
    addr: ExprId,
) -> bool {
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
                if let Some(sel) = select(high, abi, defs, code, args) {
                    stack.extend(sel.arms);
                    if !sel.exact {
                        stack.push(sel.mask);
                    }
                    continue;
                }
                for &o in args {
                    stack.extend(xor_masked(high, abi, defs, code, o));
                    if carried_pointer(high, abi, code, args, size, o).is_some() {
                        stack.push(o);
                    }
                    let pair = masked_difference(high, abi, defs, (code, args), o);
                    stack.extend(pair.into_iter().flat_map(|(p, _)| p));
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

/// `-(zext(p))` or `0 - zext(p)` (`neg; sbb r, r`: `(r - r) - zext(cf)`),
/// `p` a predicate (a comparison, a flag, a boolean op).
fn mask_expr(high: &HighFunc, m: ExprId) -> bool {
    let z = match high.expr(peel_copies(high, m)) {
        ExprKind::Op { code: OpCode::IntNegate, args, .. } if args.len() == 1 => args[0],
        ExprKind::Op { code: OpCode::IntSub, args, .. }
            if args.len() == 2 && zero(high, args[0]) =>
        {
            args[1]
        }
        _ => return false,
    };
    let ExprKind::Op { code: OpCode::IntZExt, args, .. } = high.expr(peel_copies(high, z)) else {
        return false;
    };
    args.first().is_some_and(|&p| match high.expr(peel_copies(high, p)) {
        ExprKind::Op { code, .. } => code.is_predicate(),
        _ => false,
    })
}

/// `0`, or `r - r` / `r ^ r` (the `sbb r, r` / `xor r, r` idiom).
fn zero(high: &HighFunc, e: ExprId) -> bool {
    match high.expr(peel_copies(high, e)) {
        ExprKind::Op { code: OpCode::IntSub | OpCode::IntXor, args, .. } if args.len() == 2 => {
            peel_copies(high, args[0]) == peel_copies(high, args[1])
        }
        _ => as_const(high, e) == Some(0),
    }
}

/// Variables assigned exactly once (and by no call) → the value: High keeps
/// the mask of a `cmov` in a variable read by both arms, and the difference
/// of a masked-difference select in another. The prologue's copies
/// ([`crate::out_of_ssa::OutOfSsa::prologue`]) are definitions too, and a
/// variable with an implicit definition — a parameter, an entry value
/// ([`HighFunc::entry_values`]), a value the machine sets at a call
/// ([`HighFunc::call_values`]) — has another value besides any assignment.
pub(in crate::c_print) fn single_defs(
    high: &HighFunc,
    prologue: &[Stmt],
) -> HashMap<VarId, ExprId> {
    let implicit: HashSet<VarId> =
        high.entry_values.iter().chain(&high.call_values).map(|&(v, _)| v).collect();
    let mut defs: HashMap<VarId, Option<ExprId>> = HashMap::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        let (dst, src) = match s {
            Stmt::Assign { dst, src, .. } => (*dst, Some(*src)),
            Stmt::Call { ret: Some(dst), .. } => (*dst, None),
            _ => continue,
        };
        defs.entry(dst).and_modify(|d| *d = None).or_insert(src);
    }
    let param = |v: VarId| {
        high.vars.get(v.index()).is_some_and(|x| matches!(x.origin, VarOrigin::Param { .. }))
    };
    defs.into_iter()
        .filter(|&(v, _)| !implicit.contains(&v) && !param(v))
        .filter_map(|(v, d)| Some((v, d?)))
        .collect()
}

/// `e`, or the single definition of the variable `e` is ([`single_defs`]).
fn through_var(high: &HighFunc, defs: &HashMap<VarId, ExprId>, e: ExprId) -> ExprId {
    let e = peel_copies(high, e);
    match *high.expr(e) {
        ExprKind::Var(v) => defs.get(&v).map_or(e, |&d| peel_copies(high, d)),
        _ => e,
    }
}
