//! A variable that only names an import call's target.
//!
//! `call dword [slot]` lifts as `v = *(uint32_t *)slot; call v`. The printer
//! already names that call by its import (`Printer::import_name`), so the
//! variable is read by nobody in the text: printed, it is a dead
//! `v = *(uint32_t *)0x3C0E0E0;` line and a declaration. A variable whose
//! single definition is the read of a named IAT slot and whose only reader
//! is such a call target is neither declared nor assigned. The slot read
//! itself is not lost: the named call is that read.
use super::*;

/// The variables to leave out (empty without an import map).
pub(super) fn find(
    p: &Printer,
    high: &HighFunc,
    st: &Structured,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    prologue: &[Stmt],
) -> HashSet<VarId> {
    let mut out = HashSet::new();
    if p.imports.is_none() {
        return out;
    }
    let mut targets: HashMap<VarId, u32> = HashMap::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        if let Stmt::Call { target: CallTarget::Indirect(e), .. } = s
            && let ExprKind::Var(v) = high.expr(*e)
            && p.import_name(high, *e).is_some()
        {
            *targets.entry(*v).or_default() += 1;
        }
    }
    if targets.is_empty() {
        return out;
    }
    let Some((reads, _)) = return_bits::store_slice::uses(high, st, returns, prologue) else {
        return out;
    };
    // `reads` counts one per root naming the variable: every root naming it
    // must be one of these call targets.
    for (v, n) in targets {
        if reads.get(&v).copied().unwrap_or(0) == n {
            out.insert(v);
        }
    }
    out
}

/// Call results nobody reads: the call prints as a statement, without
/// `v = `; a result defined only by its call is not declared either.
/// `(unassigned, undeclared)`.
pub(super) fn unread_call_results(
    high: &HighFunc,
    st: &Structured,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    prologue: &[Stmt],
) -> (HashSet<VarId>, HashSet<VarId>) {
    let (mut unassigned, mut undeclared) = (HashSet::new(), HashSet::new());
    let Some((reads, defs)) = return_bits::store_slice::uses(high, st, returns, prologue) else {
        return (unassigned, undeclared);
    };
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        if let Stmt::Call { ret: Some(v), .. } = s
            && !reads.contains_key(v)
        {
            unassigned.insert(*v);
            if defs.get(v) == Some(&1) {
                undeclared.insert(*v);
            }
        }
    }
    (unassigned, undeclared)
}
