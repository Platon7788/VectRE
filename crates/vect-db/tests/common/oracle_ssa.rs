//! The oracles' own reading of SSA: which version of a slot reaches an
//! operation ([`reaching`]) — written here, not taken from the analyses
//! the oracles check.

use std::collections::{HashMap, HashSet};

use vect_ir::{BlockId, Location, OpCode, Operand, Origin, SsaFunc, ValueId, Varnode};

/// The versions of `slot` reaching operation `op` of block `block` (by
/// index; `op == ops.len()`: the block's end): the last write before it in
/// the block — a call's result after the call's own output —, else the
/// block's φ of the slot, else what reaches the end of each predecessor,
/// and at the entry block the entry value.
pub fn reaching(ssa: &SsaFunc, block: usize, op: usize, slot: Varnode) -> Vec<ValueId> {
    let calls = ssa.call_results();
    let at_slot = |v: ValueId| ssa.values[v.index()].location == Location::Slot(slot);
    let index: HashMap<BlockId, usize> =
        ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    // The entry value, by any reference to it (no `ValueId` is built here).
    let is_entry = |v: &ValueId| {
        let d = &ssa.values[v.index()];
        matches!(d.origin, Origin::Entry) && d.location == Location::Slot(slot)
    };
    let entry = ssa.blocks.iter().find_map(|b| {
        let ops = b.ops.iter().flat_map(|o| o.inputs.iter()).filter_map(|i| match *i {
            Operand::Value(v) => Some(v),
            Operand::Const { .. } => None,
        });
        let phis = b.phis.iter().flat_map(|p| p.args.iter().map(|&(_, a)| a));
        let outs = b.live_out_candidates.iter().map(|&(_, v)| v);
        ops.chain(phis).chain(outs).find(is_entry)
    });
    let last = |b: usize, upto: usize| -> Option<ValueId> {
        let ops = &ssa.blocks[b].ops;
        for o in ops[..upto.min(ops.len())].iter().rev() {
            if matches!(o.code, OpCode::Call | OpCode::CallInd)
                && let Some(v) =
                    calls.get(&o.addr).into_iter().flatten().copied().find(|&v| at_slot(v))
            {
                return Some(v);
            }
            if let Some(v) = o.output
                && at_slot(v)
            {
                return Some(v);
            }
        }
        ssa.blocks[b].phis.iter().map(|p| p.output).find(|&v| at_slot(v))
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut work = vec![(block, op)];
    while let Some((b, upto)) = work.pop() {
        match last(b, upto) {
            Some(v) => {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
            None if ssa.blocks[b].preds.is_empty() => {
                out.extend(entry.filter(|e| !out.contains(e)))
            }
            None => {
                for p in &ssa.blocks[b].preds {
                    if let Some(&pi) = index.get(p)
                        && seen.insert(pi)
                    {
                        work.push((pi, ssa.blocks[pi].ops.len()));
                    }
                }
            }
        }
    }
    out
}
