//! A loop's pointer into a frame object (`p = &buf[0]; … *p; p += d` — a
//! lifted `rep movsb`, an inlined `memcmp`): High keeps the address of the
//! indexed access in a variable of several definitions, which
//! [`super::indexed::indexed_base`] cannot sum up. The access is still the
//! frame's ([`HighFunc::indexed_loads`]): when every definition of the
//! variable is the one stack address it starts from or itself moved by an
//! offset, the frame's object of the access bounds every byte it touches,
//! and the printer holds that object as for a folded address.
use super::*;

/// Every definition of each variable assigned in `high` or `prologue`:
/// `None` — one the printer cannot see (a call's result, an entry or call
/// value, a parameter).
pub(super) fn all_defs(high: &HighFunc, prologue: &[Stmt]) -> HashMap<VarId, Option<Vec<ExprId>>> {
    let mut defs: HashMap<VarId, Option<Vec<ExprId>>> = HashMap::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if let Some(d) = defs.entry(*dst).or_insert_with(|| Some(Vec::new())) {
                    d.push(*src);
                }
            }
            Stmt::Call { ret: Some(dst), .. } => {
                defs.insert(*dst, None);
            }
            _ => {}
        }
    }
    for &(v, _) in high.entry_values.iter().chain(&high.call_values) {
        defs.insert(v, None);
    }
    for v in &high.vars {
        if matches!(v.origin, VarOrigin::Param { .. }) {
            defs.insert(v.id, None);
        }
    }
    defs
}

/// `addr` as a loop's pointer (module doc): `(the stack term every start
/// of it is, the base of the frame's object of the access)`. `None` for any
/// other shape: a definition the printer cannot see, two starts, a step
/// that is no `p ± d`.
pub(super) fn stepped_pointer(
    high: &HighFunc,
    abi: &Abi,
    defs: &HashMap<VarId, Option<Vec<ExprId>>>,
    addr: ExprId,
    base: i64,
) -> Option<(i64, i64)> {
    let mut e = addr;
    for _ in 0..frame_slots::MAX_CHAIN {
        match high.expr(e) {
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => e = args[0],
            _ => break,
        }
    }
    let ExprKind::Var(v) = *high.expr(e) else { return None };
    let mut term = None;
    for &d in defs.get(&v)?.as_deref()? {
        let start = stack_address(high, d, abi)
            .or_else(|| super::indexed::indexed_base(high, d, abi, &HashMap::new()).map(|t| t.0));
        match start {
            Some(t) if term.is_none_or(|x| x == t) => term = Some(t),
            Some(_) => return None,
            None if steps_itself(high, abi, d, v) => {}
            None => return None,
        }
    }
    Some((term?, base))
}

/// `d` is `v` plus terms that neither name a stack address nor `v`: `v ±
/// d`, `v + (1 - 2 * df)`.
fn steps_itself(high: &HighFunc, abi: &Abi, d: ExprId, v: VarId) -> bool {
    let mut stack = vec![(d, true)];
    let (mut own, mut steps) = (0usize, 0usize);
    while let Some((e, plus)) = stack.pop() {
        steps += 1;
        if steps > frame_slots::MAX_CHAIN || stack_address(high, e, abi).is_some() {
            return false;
        }
        match high.expr(e) {
            ExprKind::Var(w) if *w == v => {
                if !plus {
                    return false;
                }
                own += 1;
            }
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                stack.extend(args.iter().map(|&a| (a, plus)));
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                stack.push((args[0], plus));
                stack.push((args[1], !plus));
            }
            ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => {
                stack.push((args[0], plus));
            }
            _ if names(high, abi, e, v) => return false,
            _ => {}
        }
    }
    own == 1
}

/// `e` reads `v` or a stack address somewhere.
fn names(high: &HighFunc, abi: &Abi, e: ExprId, v: VarId) -> bool {
    let mut stack = vec![e];
    let mut steps = 0usize;
    while let Some(e) = stack.pop() {
        steps += 1;
        if steps > frame_slots::MAX_CHAIN || stack_address(high, e, abi).is_some() {
            return true;
        }
        match high.expr(e) {
            ExprKind::Var(w) if *w == v => return true,
            ExprKind::Var(_) | ExprKind::Const { .. } => {}
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
        }
    }
    false
}
