//! Evidence for a register at a call. A φ merges values; it does not write one.

use smallvec::SmallVec;

use super::{Abi, FxHashMap, Origin, SiteCtx, SsaFunc, ValueId, Varnode, passed_on};

pub(super) type PhiIndex = FxHashMap<ValueId, (usize, usize)>;

/// Bound the walk by incoming edges (including roots), not just unique nodes:
/// even a φ with many identical inputs must not enqueue unbounded work.
/// Each φ consumes a visit and therefore fits the grounding bitset below.
const MAX_VISITS: usize = 64;
const _: () = assert!(MAX_VISITS <= u64::BITS as usize);

#[derive(Default)]
pub(crate) struct RegisterEvidence {
    /// An actual write, or the directly preceding return accepted by R18.
    pub(crate) placed: bool,
    pub(crate) entry: bool,
    pub(crate) leftover: bool,
    /// Ungrounded, unresolved, or wider than the bounded walk.
    pub(crate) incomplete: bool,
}

impl SiteCtx {
    pub(crate) fn register_evidence(
        &self,
        ssa: &SsaFunc,
        abi: &Abi,
        slot: Varnode,
        roots: impl IntoIterator<Item = ValueId>,
        previous_call: Option<u64>,
    ) -> RegisterEvidence {
        let mut walk = Walk {
            ctx: self,
            ssa,
            abi,
            slot,
            previous_call,
            remaining: MAX_VISITS,
            phis: FxHashMap::default(),
            nodes: SmallVec::new(),
            seeds: 0,
            cycle: false,
            result: RegisterEvidence::default(),
        };
        for root in roots {
            if !walk.has_budget() {
                break;
            }
            walk.visit(root, None);
        }
        walk.finish()
    }
}

struct Walk<'a> {
    ctx: &'a SiteCtx,
    ssa: &'a SsaFunc,
    abi: &'a Abi,
    slot: Varnode,
    previous_call: Option<u64>,
    remaining: usize,
    phis: FxHashMap<ValueId, usize>,
    nodes: SmallVec<[PhiVisit; 4]>,
    /// φ nodes with a concrete incoming value, rather than only φ edges.
    seeds: u64,
    cycle: bool,
    result: RegisterEvidence,
}

#[derive(Default)]
struct PhiVisit {
    /// On the current DFS path, not merely already expanded.
    active: bool,
    /// φs that read this φ. One bit per node; repeated edges still pay the
    /// forward budget, but need only one bit in the grounding pass.
    readers: u64,
}

impl Walk<'_> {
    fn has_budget(&mut self) -> bool {
        if self.remaining == 0 {
            self.result.incomplete = true;
        }
        self.remaining != 0
    }

    fn visit(&mut self, v: ValueId, parent: Option<usize>) {
        self.remaining -= 1;
        match self.ssa.values.get(v.index()).map(|value| value.origin) {
            Some(Origin::Op) => self.result.placed = true,
            Some(Origin::Entry) => self.result.entry = true,
            Some(Origin::Call { at }) => {
                // Behind a φ, this is a predecessor's call value, not R18.
                if parent.is_none() && passed_on(self.abi, self.slot, at, self.previous_call) {
                    self.result.placed = true;
                } else {
                    self.result.leftover = true;
                }
            }
            Some(Origin::Phi) => return self.visit_phi(v, parent),
            None => {
                self.result.incomplete = true;
                return;
            }
        }
        if let Some(i) = parent {
            self.seeds |= 1 << i;
        }
    }

    fn visit_phi(&mut self, v: ValueId, parent: Option<usize>) {
        let reader = parent.map_or(0, |i| 1 << i);
        if let Some(&i) = self.phis.get(&v) {
            self.nodes[i].readers |= reader;
            self.cycle |= self.nodes[i].active;
            return;
        }
        let ssa = self.ssa;
        let index = self.ctx.register_phis.get_or_init(|| {
            ssa.blocks
                .iter()
                .enumerate()
                .flat_map(|(bi, b)| {
                    b.phis.iter().enumerate().map(move |(pi, p)| (p.output, (bi, pi)))
                })
                .collect()
        });
        let Some(&(bi, pi)) = index.get(&v) else {
            self.result.incomplete = true;
            return;
        };
        let args = &ssa.blocks[bi].phis[pi].args;
        self.result.incomplete |= args.is_empty();
        let i = self.nodes.len();
        self.phis.insert(v, i);
        self.nodes.push(PhiVisit { active: true, readers: reader });
        for &(_, arg) in args {
            if !self.has_budget() {
                break;
            }
            self.visit(arg, Some(i));
        }
        self.nodes[i].active = false;
    }

    fn finish(mut self) -> RegisterEvidence {
        if self.cycle && !self.result.incomplete {
            // A loop forwarding only clobbers still has no write. Ground
            // every reachable φ, not just the root: an independent cycle
            // without a concrete value is still unknown. No source edges
            // are revisited, and each node enters this worklist once.
            let (mut pending, mut grounded) = (self.seeds, self.seeds);
            while pending != 0 {
                let i = pending.trailing_zeros() as usize;
                pending &= pending - 1;
                let fresh = self.nodes[i].readers & !grounded;
                grounded |= fresh;
                pending |= fresh;
            }
            self.result.incomplete = grounded.count_ones() as usize != self.nodes.len();
        }
        self.result
    }
}

#[cfg(test)]
mod tests;
