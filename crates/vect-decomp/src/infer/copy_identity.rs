//! Conservative dominance evidence for non-SSA, lowered variable copies.
use super::*;

/// Entry assignment before every entry read dominates reads in all reachable
/// blocks. Nonentry definitions need a stronger proof and retain raw addresses.
pub(super) fn entry_definitions(high: &HighFunc) -> HashSet<VarId> {
    const BUDGET: usize = 200_000;
    let Some(entry) = high.entry.and_then(|id| high.block(id)) else {
        return HashSet::new();
    };
    if !entry.preds.is_empty() || !frame_identity::reachable_from_entry(high, entry.id) {
        return HashSet::new();
    }
    let mut definitions = HashMap::new();
    let mut first_read = HashMap::new();
    let mut remaining = BUDGET;
    for (si, stmt) in entry.stmts.iter().enumerate() {
        if let Stmt::Assign { dst, .. } = stmt {
            definitions.entry(*dst).or_insert(si);
        }
        let mut work: Vec<_> = match stmt {
            Stmt::Assign { src, .. } => vec![*src],
            Stmt::Store { addr, val, .. } => vec![*addr, *val],
            Stmt::Call { target, args, .. } => {
                let mut roots = args.clone();
                if let crate::high::CallTarget::Indirect(target) = target {
                    roots.push(*target);
                }
                roots
            }
            Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
            Stmt::Return { val, .. } => val.iter().copied().collect(),
            Stmt::JumpInd { target, .. } => vec![*target],
        };
        let mut seen = HashSet::new();
        while let Some(e) = work.pop() {
            if remaining == 0 {
                return HashSet::new();
            }
            remaining -= 1;
            if !seen.insert(e) {
                continue;
            }
            match high.exprs.get(e.index()) {
                Some(ExprKind::Var(v)) => {
                    first_read.entry(*v).or_insert(si);
                }
                Some(ExprKind::Load { addr, .. }) => work.push(*addr),
                Some(ExprKind::Op { args, .. }) => work.extend(args.iter().copied()),
                Some(ExprKind::Const { .. }) => {}
                None => return HashSet::new(),
            }
        }
    }
    definitions
        .into_iter()
        .filter_map(|(var, at)| first_read.get(&var).is_none_or(|&read| read > at).then_some(var))
        .collect()
}
