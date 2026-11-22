//! Division traps an expression raises, and when a dropped division's trap
//! is raised anyway.
//!
//! x86 `div`/`idiv` traps (`#DE`); its C division is undefined exactly then
//! ([`super::lanes`] narrows only such divisions). Printing may drop an
//! operand whose only effect is a division ([`droppable`]) when the same
//! division — same operands, same signedness, so the same trap — is
//! evaluated anyway: by the kept value, or by an earlier statement of the
//! same block ([`Earlier`]). One `div` yields quotient and remainder; the
//! lifter keeps x86 registers in eight-byte slots, so `mov eax, edx` leaves
//! the quotient in the upper lane of `eax`'s slot (which no x86 code reads)
//! while the remainder is the value.
use super::*;

/// How deep [`same`] compares two trees.
pub(super) const SAME_DEPTH: usize = 8;

/// Upper bound on visited nodes per walk.
const MAX_NODES: usize = 4096;

/// Two trees of one expression that compute the same value: the same node,
/// or the same shape over the same variables, constants and loads (loads
/// of one expression read memory at the same point).
pub(super) fn same(high: &HighFunc, a: ExprId, b: ExprId, depth: usize) -> bool {
    if a == b {
        return true;
    }
    if depth == 0 {
        return false;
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
pub(super) fn reads_memory(high: &HighFunc, e: ExprId, depth: usize) -> bool {
    match high.expr(e) {
        ExprKind::Load { .. } => true,
        ExprKind::Var(_) | ExprKind::Const { .. } => false,
        ExprKind::Op { args, .. } => {
            depth == 0 || args.iter().any(|&a| reads_memory(high, a, depth - 1))
        }
    }
}

/// The signedness of a division or remainder.
fn signed(code: OpCode) -> Option<bool> {
    match code {
        OpCode::IntDiv | OpCode::IntRem => Some(false),
        OpCode::IntSDiv | OpCode::IntSRem => Some(true),
        _ => None,
    }
}

/// Appends the divisions evaluating `e` evaluates unconditionally (not
/// under the right side of `&&`/`||`, which may not run); `None` past the
/// bound.
fn evaluated(high: &HighFunc, e: ExprId, out: &mut Vec<ExprId>) -> Option<()> {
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
            ExprKind::Op { code: OpCode::BoolAnd | OpCode::BoolOr, args, .. } => {
                stack.extend(args.first().copied());
            }
            ExprKind::Op { code, args, .. } => {
                if signed(*code).is_some() {
                    out.push(e);
                }
                stack.extend(args.iter().copied());
            }
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    Some(())
}

/// Variables some statement or region reads.
fn read_vars(high: &HighFunc) -> HashSet<VarId> {
    let mut stack: Vec<ExprId> = Vec::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Assign { src, .. } => stack.push(*src),
            Stmt::Store { addr, val, .. } => stack.extend([*addr, *val]),
            Stmt::Call { target, args, .. } => {
                if let CallTarget::Indirect(e) = target {
                    stack.push(*e);
                }
                stack.extend(args.iter().copied());
            }
            Stmt::Branch { cond, .. } => stack.extend(*cond),
            Stmt::Return { val, .. } => stack.extend(*val),
            Stmt::JumpInd { target, .. } => stack.push(*target),
        }
    }
    let mut read = HashSet::new();
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                read.insert(*v);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } => {}
        }
    }
    read
}

/// Divisions evaluated by the statements before each statement of a block:
/// those of every `Store` and of every `Assign` whose variable is read (an
/// unread one may be dropped out of SSA), with operands that read no memory
/// (a store between the statements may change it; variables are SSA
/// values, the same at both).
pub(super) struct Earlier {
    divisions: Vec<ExprId>,
    /// Per block, per statement: the range of `divisions` it sees.
    at: Vec<Vec<(usize, usize)>>,
}

impl Earlier {
    pub(super) fn collect(high: &HighFunc) -> Self {
        let read = read_vars(high);
        let mut divisions = Vec::new();
        let mut at = Vec::with_capacity(high.blocks.len());
        for b in &high.blocks {
            let start = divisions.len();
            let mut row = Vec::with_capacity(b.stmts.len());
            for s in &b.stmts {
                row.push((start, divisions.len()));
                let roots: Vec<ExprId> = match s {
                    Stmt::Assign { dst, src, .. } if read.contains(dst) => vec![*src],
                    Stmt::Store { addr, val, .. } => vec![*addr, *val],
                    _ => Vec::new(),
                };
                for e in roots {
                    let mut found = Vec::new();
                    if evaluated(high, e, &mut found).is_some() {
                        divisions.extend(found.into_iter().filter(|&d| {
                            let ExprKind::Op { args, .. } = high.expr(d) else { return false };
                            !args.iter().any(|&a| reads_memory(high, a, SAME_DEPTH))
                        }));
                    }
                }
            }
            at.push(row);
        }
        Earlier { divisions, at }
    }

    /// The divisions statement `stmt` of block `block` sees.
    pub(super) fn before(&self, block: usize, stmt: usize) -> &[ExprId] {
        let (start, end) = self.at[block][stmt];
        &self.divisions[start..end]
    }
}

/// `dropped` may disappear from an expression that keeps `kept`: it is
/// [`identities::pure`], or its only effects are divisions whose trap is
/// raised anyway — by a division of `kept` or of `earlier` (an earlier
/// statement's, [`Earlier`]) with the same operands ([`same`]) and the
/// same signedness. The dropped division's operands are then evaluated
/// too, so they are not walked.
pub(super) fn droppable(
    high: &HighFunc,
    dropped: ExprId,
    kept: ExprId,
    earlier: &[ExprId],
) -> bool {
    let mut traps: Vec<ExprId> = Vec::new();
    let mut stack = vec![dropped];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() > MAX_NODES {
            return false;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code, args, size } => {
                if semantic::needs_boundary(high, *code, args, *size) {
                    return false;
                }
                match signed(*code) {
                    Some(_) => traps.push(e),
                    None if matches!(code, OpCode::Intrinsic(_)) => return false,
                    None => stack.extend(args.iter().copied()),
                }
            }
        }
    }
    if traps.is_empty() {
        return true;
    }
    let mut raised = earlier.to_vec();
    if evaluated(high, kept, &mut raised).is_none() {
        return false;
    }
    let key = |e: ExprId| match high.expr(e) {
        ExprKind::Op { code, args, .. } => Some((signed(*code)?, args)),
        _ => None,
    };
    traps.iter().all(|&t| {
        let Some((s, x)) = key(t) else { return false };
        raised.iter().any(|&r| {
            key(r).is_some_and(|(u, y)| {
                s == u
                    && x.len() == y.len()
                    && x.iter().zip(y).all(|(&a, &b)| same(high, a, b, SAME_DEPTH))
            })
        })
    })
}
