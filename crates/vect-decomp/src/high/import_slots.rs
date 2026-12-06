//! Constant-cell provenance for indirect import targets, not a direct-call rewrite.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{ImageHashMap, OpCode, Operand, Origin, Phi, SsaFunc, SsaOp, ValueId};

/// A busy Phi or chain never runs an unbounded backwards walk. Charge every
/// visited operand/edge, including repeats served by the per-target memo.
const MAX_VISITS: usize = 64;

/// Values proved to come from a constant cell. A direct load keeps its cell;
/// a register-carried target must trace its entire consumed pointer width to
/// a load of that exact width. The caller still checks which cells are IAT.
pub fn slot_loads(ssa: &SsaFunc) -> ImageHashMap<ValueId, u64> {
    let mut loads = direct_loads(ssa);
    if loads.is_empty() {
        return loads;
    }
    let mut targets = FxHashSet::default();
    for block in &ssa.blocks {
        for op in &block.ops {
            if (op.code == OpCode::CallInd
                || (op.code == OpCode::BranchInd && block.succs.is_empty()))
                && let Some(&Operand::Value(v)) = op.inputs.first()
                && ssa.values.get(v.index()).is_some_and(|d| {
                    matches!(d.size, 4 | 8) && matches!(d.origin, Origin::Op | Origin::Phi)
                })
                && !loads.contains_key(&v)
            {
                targets.insert(v);
            }
        }
    }
    if targets.is_empty() {
        return loads;
    }
    let defs = definitions(ssa);
    let resolved: Vec<_> = targets
        .into_iter()
        .filter_map(|v| {
            // The SSA operand of CallInd/BranchInd already has the width
            // consumed by the instruction (not the lifter's backing slot).
            let width = ssa.values[v.index()].size;
            let mut proof = Proof {
                ssa,
                defs: &defs,
                direct: &loads,
                width,
                visits: MAX_VISITS,
                memo: FxHashMap::default(),
            };
            proof.value(v).map(|addr| (v, addr))
        })
        .collect();
    loads.extend(resolved);
    loads
}

fn direct_loads(ssa: &SsaFunc) -> ImageHashMap<ValueId, u64> {
    let consts: FxHashMap<_, _> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter_map(|op| match (op.code, op.output, op.inputs.first()) {
            (OpCode::Copy, Some(out), Some(Operand::Const { value, .. })) => Some((out, *value)),
            _ => None,
        })
        .collect();
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::Load)
        .filter_map(|op| {
            let addr = match op.inputs.first()? {
                Operand::Const { value, .. } => *value,
                Operand::Value(v) => *consts.get(v)?,
            };
            Some((op.output?, addr))
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Def<'a> {
    Unusable,
    Op(&'a SsaOp),
    Phi(&'a Phi),
}

fn definitions(ssa: &SsaFunc) -> Vec<Option<Def<'_>>> {
    let mut defs = vec![None; ssa.values.len()];
    let mut put = |v: ValueId, def| {
        if let Some(slot) = defs.get_mut(v.index()) {
            *slot = Some(if slot.is_none() { def } else { Def::Unusable });
        }
    };
    for block in &ssa.blocks {
        for phi in &block.phis {
            put(phi.output, Def::Phi(phi));
        }
        for op in &block.ops {
            if let Some(out) = op.output {
                put(out, Def::Op(op));
            }
        }
    }
    defs
}

struct Proof<'a> {
    ssa: &'a SsaFunc,
    defs: &'a [Option<Def<'a>>],
    direct: &'a ImageHashMap<ValueId, u64>,
    width: u16,
    visits: usize,
    /// None means unknown, including a node on the current DFS path.
    memo: FxHashMap<ValueId, Option<u64>>,
}

impl Proof<'_> {
    fn value(&mut self, v: ValueId) -> Option<u64> {
        self.visits = self.visits.checked_sub(1)?;
        let size = self.ssa.values.get(v.index())?.size;
        if size < self.width {
            return None;
        }
        if let Some(&cached) = self.memo.get(&v) {
            return cached;
        }
        let def = self.defs.get(v.index()).copied().flatten()?;
        self.memo.insert(v, None);
        let addr = match def {
            Def::Op(o) if o.code == OpCode::Load && size == self.width => {
                self.direct.get(&v).copied()
            }
            Def::Op(o) => self.transfer(o, size),
            Def::Phi(p) => self.merge(p),
            Def::Unusable => None,
        };
        self.memo.insert(v, addr);
        addr
    }

    fn width_of(&self, op: &Operand) -> Option<u16> {
        match *op {
            Operand::Const { size, .. } => Some(size),
            Operand::Value(v) => Some(self.ssa.values.get(v.index())?.size),
        }
    }

    fn transfer(&mut self, op: &SsaOp, size: u16) -> Option<u64> {
        let input = match (op.code, op.inputs.as_slice()) {
            (OpCode::Copy, [input]) if self.width_of(input)? == size => input,
            // A wide backing register may carry the complete narrow pointer
            // in its low lane. The high lane must never be used as evidence.
            (OpCode::Piece, [high, low])
                if self.width_of(high)?.checked_add(self.width_of(low)?)? == size =>
            {
                low
            }
            (OpCode::SubPiece, [input, Operand::Const { value: 0, .. }])
                if self.width_of(input)? >= size =>
            {
                input
            }
            _ => return None,
        };
        let Operand::Value(v) = *input else { return None };
        self.value(v)
    }

    fn merge(&mut self, phi: &Phi) -> Option<u64> {
        let ((_, first), rest) = phi.args.split_first()?;
        let addr = self.value(*first)?;
        rest.iter().all(|&(_, v)| self.value(v) == Some(addr)).then_some(addr)
    }
}
