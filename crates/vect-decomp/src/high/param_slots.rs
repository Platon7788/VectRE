//! Stack argument slots a load reads unchanged: only such a load is the
//! parameter `aN`.
//!
//! MSVC reuses a dead argument slot as a spill (`mov [esp+8], eax`) while
//! the parameter itself lives on in a register; a later load of the slot
//! reads the spill. Naming every full-width load of the slot `aN` printed
//! `a0 + a0` where the machine adds the spill and the parameter. A load is
//! the parameter only when no write can reach the slot before it: no store
//! into its bytes on a path to the load (one with a lost offset, or an
//! indexed one starting at or below it, may be one), and no escaped frame
//! address whose object can reach it.
use rustc_hash::FxHashMap;

use super::*;
use crate::write_reach::WriteReach;

/// Each named stack parameter's slot and the writes that may reach it.
pub(super) struct ParamSlots {
    /// `(offset, size, writes)`; `None` — an escaped address may write the
    /// slot at any point.
    slots: Vec<(i64, i64, Option<WriteReach>)>,
}

impl ParamSlots {
    pub(super) fn new(ssa: &SsaFunc, frame: &Frame, abi: &Abi, sig: &Signature) -> Self {
        let stack: Vec<(i64, i64)> = sig
            .params
            .iter()
            .filter(|p| param_named(p.confidence))
            .filter_map(|p| match p.loc {
                ParamLoc::Stack { offset } => Some((offset, i64::from(p.size.max(1)))),
                ParamLoc::Reg(_) => None,
            })
            .collect();
        if stack.is_empty() {
            return ParamSlots { slots: Vec::new() };
        }
        let idx: FxHashMap<BlockId, usize> =
            ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let succs: Vec<Vec<usize>> = ssa
            .blocks
            .iter()
            .map(|b| b.succs.iter().filter_map(|s| idx.get(s).copied()).collect())
            .collect();
        let escapes = crate::frame::frame_escapes(ssa, abi, &frame.rel, &frame.choices);
        // A local's object ends below the return address (or, in a realigned
        // frame, below the entry-counted region): an escaped local address
        // never reaches an incoming argument (`c_print` bounds it the same).
        let local = |j: i64| match &frame.realign {
            None => j < 0,
            Some(r) => j < r.base - r.align,
        };
        let rel_of = |o: Option<&Operand>| match o {
            Some(Operand::Value(v)) => frame.rel.get(v.index()).copied(),
            _ => None,
        };
        let slots = stack
            .into_iter()
            .map(|(k, size)| {
                let reaches = |lo: i64, hi: i64| lo < k + size && k < hi;
                let escaped = escapes.iter().any(|e| match *e {
                    Rel::Known(j) | Rel::Indexed(j) => !local(j) && j < k + size,
                    _ => true,
                });
                if escaped {
                    return (k, size, None);
                }
                let mut writes = Vec::new();
                for (bi, b) in ssa.blocks.iter().enumerate() {
                    for (oi, op) in b.ops.iter().enumerate() {
                        if op.code != OpCode::Store {
                            continue;
                        }
                        let width = match op.inputs.get(1) {
                            Some(Operand::Value(v)) => {
                                ssa.values.get(v.index()).map_or(i64::MAX, |d| i64::from(d.size))
                            }
                            Some(Operand::Const { size, .. }) => i64::from(*size),
                            None => i64::MAX,
                        };
                        let hit = match rel_of(op.inputs.first()) {
                            Some(Rel::Known(j)) => reaches(j, j.saturating_add(width.max(1))),
                            Some(Rel::Indexed(j)) => j < k + size,
                            Some(Rel::Lost) => true,
                            _ => false,
                        };
                        if hit {
                            writes.push((bi, oi));
                        }
                    }
                }
                (k, size, Some(WriteReach::new(&succs, writes)))
            })
            .collect();
        ParamSlots { slots }
    }

    /// The load at operation `op` of block `block` reads the stack
    /// parameter slot at `offset` unchanged since entry.
    pub(super) fn pristine(&self, offset: i64, block: usize, op: usize) -> bool {
        self.slots.iter().any(|(k, _, writes)| {
            *k == offset && writes.as_ref().is_some_and(|w| !w.reaches(block, op))
        })
    }
}
