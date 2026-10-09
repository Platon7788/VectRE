//! Local presentation changes with no expression or control-flow rewrite.
use crate::structure::{Region, RegionId, Structured};

fn empty_unlabelled(st: &Structured, id: RegionId) -> bool {
    matches!(st.region(id), Region::Seq(xs) if xs.is_empty())
        && !st.labels.values().any(|&target| target == id)
}

/// Swap an empty then with its else, evaluating the condition once under `!`.
/// A labelled empty region is a goto destination and must remain in place.
pub(crate) fn if_arms(
    st: &Structured,
    then: RegionId,
    els: Option<RegionId>,
) -> (RegionId, Option<RegionId>, bool) {
    if let Some(other) = els {
        if empty_unlabelled(st, then) && !empty_unlabelled(st, other) {
            return (other, None, true);
        }
        if empty_unlabelled(st, other) {
            return (then, None, false);
        }
    }
    (then, els, false)
}
