//! Whether a write can reach a read along the control flow.
//!
//! A load of a stack argument slot reads the parameter's entry value only if
//! no write into the slot runs before it on any path. The High builder asks
//! this over SSA operations ([`crate::high`]) before it names the load `aN`;
//! the printer asks it again over High statements before it drops the load's
//! assignment `aN = <slot>` as a reload of the parameter. Both questions are
//! the same graph search, so it lives here once.

/// Writes placed at `(block, position)` points, and the points they reach.
pub(crate) struct WriteReach {
    /// Block reachable from some write's block along at least one edge: every
    /// position in it may follow a write.
    after: Vec<bool>,
    /// Position of the first write in each block.
    first: Vec<Option<usize>>,
}

impl WriteReach {
    /// `succs[b]` — successor block indices of block `b` (indices out of
    /// range are ignored); `writes` — `(block, position)` of each write.
    pub(crate) fn new(
        succs: &[Vec<usize>],
        writes: impl IntoIterator<Item = (usize, usize)>,
    ) -> Self {
        let n = succs.len();
        let mut first: Vec<Option<usize>> = vec![None; n];
        for (b, at) in writes {
            if let Some(f) = first.get_mut(b) {
                *f = Some(f.map_or(at, |x| x.min(at)));
            }
        }
        let mut after = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        for (b, f) in first.iter().enumerate() {
            if f.is_some() {
                stack.extend(succs[b].iter().copied());
            }
        }
        while let Some(b) = stack.pop() {
            if b >= n || after[b] {
                continue;
            }
            after[b] = true;
            stack.extend(succs[b].iter().copied());
        }
        WriteReach { after, first }
    }

    /// Some write may run before position `at` of block `block`.
    pub(crate) fn reaches(&self, block: usize, at: usize) -> bool {
        self.after.get(block).copied().unwrap_or(true)
            || self.first.get(block).copied().flatten().is_some_and(|w| w < at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0 → 1 → 2 → 1 (loop), 0 → 3. A write at position 5 of block 2.
    #[test]
    fn a_write_reaches_later_positions_and_blocks_after_it() {
        let succs = vec![vec![1, 3], vec![2], vec![1], vec![]];
        let r = WriteReach::new(&succs, [(2, 5)]);
        assert!(!r.reaches(0, 9));
        assert!(!r.reaches(3, 0));
        // Through the back edge the loop head follows the write.
        assert!(r.reaches(1, 0));
        // Block 2 follows its own write through the loop: every position.
        assert!(r.reaches(2, 0));
        assert!(r.reaches(2, 6));
    }

    #[test]
    fn without_a_back_edge_an_earlier_position_is_not_reached() {
        let succs = vec![vec![1], vec![]];
        let r = WriteReach::new(&succs, [(0, 4)]);
        assert!(!r.reaches(0, 4));
        assert!(!r.reaches(0, 2));
        assert!(r.reaches(0, 5));
        assert!(r.reaches(1, 0));
    }
}
