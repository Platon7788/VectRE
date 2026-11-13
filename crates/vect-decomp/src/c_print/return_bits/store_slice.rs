//! A narrow store of a value computed just for it.
//!
//! `mov al, [esi+68h]; mov [edi+68h], al` lifts as
//! `v = (old_eax & 0xFFFFFF00) | zext(load8); *(uint8_t *)p = (uint8_t)v;`:
//! the register write keeps the upper bytes of EAX, the store reads only
//! the low one. The store takes the slice of the value it writes
//! (`*(uint8_t *)p = load8`): directly when the value is an expression, and
//! through the definition when it is a variable assigned by the statement
//! right before and read nowhere else. An assignment left unread by this —
//! and only such — goes when its value is pure. Nothing is evaluated out of
//! order: the slice keeps every operand with an effect, and a definition is
//! folded only into the adjacent store.
use super::*;

/// After out-of-SSA: every use is explicit (statements, regions, returns).
pub(in crate::c_print) fn fold(
    high: &mut HighFunc,
    st: &Structured,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    prologue: &[Stmt],
) {
    let Some((reads, defs)) = uses(high, st, returns, prologue) else { return };
    let mut budget = 1u32 << 14;
    // Variables whose last reader a slice may have dropped.
    let mut orphans: HashSet<VarId> = HashSet::new();
    for bi in 0..high.blocks.len() {
        for si in 0..high.blocks[bi].stmts.len() {
            let Stmt::Store { val, size, .. } = high.blocks[bi].stmts[si] else { continue };
            let source = low_bytes_source(high, val).unwrap_or(val);
            if !(1..=8).contains(&size)
                || expr_size(high, source) <= size
                || matches!(high.expr(source), ExprKind::Var(_))
            {
                continue;
            }
            let Some(low) = byte_slice(high, source, 0, size, 0, &mut budget) else { continue };
            vars_of(high, source, &mut orphans);
            if let Stmt::Store { val, .. } = &mut high.blocks[bi].stmts[si] {
                *val = low;
            }
        }
    }
    for bi in 0..high.blocks.len() {
        let mut i = 1;
        while i < high.blocks[bi].stmts.len() {
            let (Stmt::Assign { dst, src, .. }, Stmt::Store { val, size, .. }) =
                (&high.blocks[bi].stmts[i - 1], &high.blocks[bi].stmts[i])
            else {
                i += 1;
                continue;
            };
            let (dst, src, val, size) = (*dst, *src, *val, *size);
            let single = reads.get(&dst) == Some(&1) && defs.get(&dst) == Some(&1);
            let read = matches!(high.expr(val), ExprKind::Var(x) if *x == dst)
                || low_bytes_source(high, val)
                    .is_some_and(|s| matches!(high.expr(s), ExprKind::Var(x) if *x == dst));
            if !single || !read || !(1..=8).contains(&size) || expr_size(high, src) <= size {
                i += 1;
                continue;
            }
            let Some(low) = byte_slice(high, src, 0, size, 0, &mut budget) else {
                i += 1;
                continue;
            };
            vars_of(high, src, &mut orphans);
            if let Stmt::Store { val, .. } = &mut high.blocks[bi].stmts[i] {
                *val = low;
            }
            high.blocks[bi].stmts.remove(i - 1);
        }
    }
    if orphans.is_empty() {
        return;
    }
    let Some((reads, defs)) = uses(high, st, returns, prologue) else { return };
    let dead: HashSet<VarId> = orphans
        .into_iter()
        .filter(|v| {
            !reads.contains_key(v)
                && defs.get(v) == Some(&1)
                && matches!(
                    high.vars[v.index()].origin,
                    VarOrigin::Scratch | VarOrigin::LiveOut { .. }
                )
        })
        .collect();
    let pure: HashSet<VarId> = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match s {
            Stmt::Assign { dst, src, .. } if dead.contains(dst) && identities::pure(high, *src) => {
                Some(*dst)
            }
            _ => None,
        })
        .collect();
    for b in &mut high.blocks {
        b.stmts.retain(|s| !matches!(s, Stmt::Assign { dst, .. } if pure.contains(dst)));
    }
}

/// The expression under a low-bytes `SubPiece(x, 0)`.
fn low_bytes_source(high: &HighFunc, val: ExprId) -> Option<ExprId> {
    match high.expr(val) {
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2
                && matches!(high.expr(args[1]), ExprKind::Const { value: 0, .. }) =>
        {
            Some(args[0])
        }
        _ => None,
    }
}

fn vars_of(high: &HighFunc, root: ExprId, out: &mut HashSet<VarId>) {
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() >= 1 << 12 || !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                out.insert(*v);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } => {}
        }
    }
}

pub(in crate::c_print) type Counts = HashMap<VarId, u32>;

/// Reads (per root, each variable once — `1` means one root names it; a
/// returned variable counts twice) and definitions. `None` past the budget.
pub(in crate::c_print) fn uses(
    high: &HighFunc,
    st: &Structured,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    prologue: &[Stmt],
) -> Option<(Counts, Counts)> {
    let mut reads = Counts::new();
    let mut defs = Counts::new();
    let mut roots: Vec<ExprId> = Vec::new();
    for r in &st.regions {
        match *r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                roots.push(cond);
            }
            Region::For { init, cond, step, .. } => {
                roots.extend(init);
                roots.push(cond);
                roots.extend(step);
            }
            Region::Switch { val, .. } => roots.push(val),
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => roots.push(e),
            _ => {}
        }
    }
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                *defs.entry(*dst).or_default() += 1;
                roots.push(*src);
            }
            Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
            Stmt::Call { target, args, ret, .. } => {
                if let Some(v) = ret {
                    *defs.entry(*v).or_default() += 1;
                }
                if let CallTarget::Indirect(e) = target {
                    roots.push(*e);
                }
                roots.extend(args.iter().copied());
            }
            Stmt::Branch { cond, .. } => roots.extend(*cond),
            Stmt::Return { val, .. } => roots.extend(*val),
            Stmt::JumpInd { target, .. } => roots.push(*target),
        }
    }
    for v in returns.values() {
        *reads.entry(*v).or_default() += 2;
    }
    let mut budget = 1u32 << 16;
    for root in roots {
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        while let Some(e) = stack.pop() {
            budget = budget.checked_sub(1)?;
            if !seen.insert(e) {
                continue;
            }
            match high.expr(e) {
                ExprKind::Var(v) => *reads.entry(*v).or_default() += 1,
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Load { addr, .. } => stack.push(*addr),
                ExprKind::Const { .. } => {}
            }
        }
    }
    Some((reads, defs))
}
