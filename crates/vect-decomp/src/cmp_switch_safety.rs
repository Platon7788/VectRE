//! A comparison chain is a switch only when its arms do not resume dispatch.
use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::BlockId;

/// Search backwards from later comparisons, stopping at the next iteration's
/// dispatch head. This proves the same arm-to-dispatch reachability without
/// walking unrelated, potentially very long continuations of every arm.
pub(crate) fn is_disjoint(
    preds: &FxHashMap<BlockId, Vec<BlockId>>,
    chain: &[BlockId],
    arms: &[(u64, BlockId, usize)],
) -> bool {
    if arms.len() < 2 {
        return false;
    }
    let targets: FxHashSet<_> = arms.iter().map(|p| p.1).collect();
    let mut seen = FxHashSet::default();
    let mut queue: Vec<_> = chain.iter().skip(1).copied().collect();
    while let Some(id) = queue.pop() {
        if Some(&id) == chain.first() {
            continue;
        }
        if targets.contains(&id) {
            return false;
        }
        if !seen.insert(id) {
            continue;
        }
        if let Some(incoming) = preds.get(&id) {
            queue.extend(incoming.iter().copied());
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_reentry_but_stops_at_the_next_iteration() {
        let mut cfg = vect_ir::CfgBuilder::new(0);
        let ids: Vec<_> = (0..5).map(|n| cfg.add_block(n, n + 1)).collect();
        let id = |n: usize| ids[n];
        let chain = [id(0), id(1), id(2)];
        let arms = [(0, id(3), 0), (1, id(4), 1)];
        let mut preds = FxHashMap::default();
        preds.insert(id(1), vec![id(0)]);
        preds.insert(id(2), vec![id(1)]);
        preds.insert(id(0), vec![id(3)]);
        assert!(is_disjoint(&preds, &chain, &arms));
        preds.get_mut(&id(2)).unwrap().push(id(4));
        assert!(!is_disjoint(&preds, &chain, &arms));
    }

    #[test]
    fn unrelated_long_continuation_does_not_affect_dispatch_proof() {
        let mut cfg = vect_ir::CfgBuilder::new(0);
        let ids: Vec<_> = (0..20_004).map(|n| cfg.add_block(n, n + 1)).collect();
        let id = |n: usize| ids[n];
        let mut preds = FxHashMap::default();
        preds.insert(id(1), vec![id(0)]);
        for n in 4..20_004 {
            preds.insert(id(n), vec![id(n - 1)]);
        }
        assert!(is_disjoint(&preds, &[id(0), id(1)], &[(0, id(2), 0), (1, id(3), 1)]));
    }
}
