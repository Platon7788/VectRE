//! A store that only let an x87 instruction load its value: the passes gave the
//! load the value itself ([`SsaFunc::spills`]), and nothing reads the place.
use super::{above_arguments, memory_range};
use crate::frame::{Frame, Rel, SlotKind};
use crate::precision::clobbers_memory;
use crate::{Exhausted, Meter};
use rustc_hash::FxHashMap;
use vect_ir::{ImageHashMap, OpCode, Operand, SsaFunc, SsaOp};

/// Places one function may have.
const PLACES: usize = 64;

/// The stores to the places of [`SsaFunc::spills`] that no path reads before
/// they are written again, by instruction address, ascending. An escaped frame address
/// must not reach it (`floor`, [`super::escape_floor`]).
pub(crate) fn unread_spills(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &crate::Abi,
    floor: Option<i64>,
    meter: &mut Meter,
) -> Result<Vec<u64>, Exhausted> {
    let Some(floor) = floor.filter(|_| frame.balanced && !ssa.spills.is_empty()) else {
        return Ok(Vec::new());
    };
    let rel = |op: &SsaOp| match op.inputs.first() {
        Some(Operand::Value(v)) => frame.rel.get(v.index()).copied(),
        _ => None,
    };
    let lost = |op: &SsaOp| op.code == OpCode::Load && rel(op) == Some(Rel::Lost);
    if ssa.blocks.iter().flat_map(|b| &b.ops).any(lost) {
        return Ok(Vec::new());
    }
    let mut places: ImageHashMap<(i64, i64), Vec<(usize, usize)>> = ImageHashMap::default();
    let mut others: Vec<((i64, i64), (usize, usize))> = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if op.code != OpCode::Store {
                continue;
            }
            let Some((lo, hi)) = memory_range(ssa, frame, op) else { continue };
            if ssa.spills.binary_search(&op.addr).is_err() {
                // The only effect on memory of its instruction.
                let same = |o: &&SsaOp| o.addr == op.addr && clobbers_memory(o);
                let near = &b.ops[oi.saturating_sub(16)..b.ops.len().min(oi + 16)];
                if near.iter().filter(same).count() == 1 {
                    others.push(((lo, hi), (bi, oi)));
                }
            } else if hi <= floor
                && frame.slots.iter().any(|s| {
                    matches!(s.kind, SlotKind::Local | SlotKind::Arg { .. })
                        && !s.opaque()
                        && s.offset < hi
                        && lo < s.offset + i64::from(s.size)
                })
            {
                places.entry((lo, hi)).or_default().push((bi, oi));
            }
        }
    }
    // `push ecx` made room for it.
    for (place, at) in others {
        if let Some(stores) = places.get_mut(&place) {
            stores.push(at);
        }
    }
    let at: FxHashMap<_, _> = ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let mut places: Vec<_> = places.into_iter().collect();
    places.sort_unstable();
    places.truncate(PLACES);
    let mut out = Vec::new();
    for ((lo, hi), stores) in places {
        // Whether the place is read after an operation, given whether it is
        // read after the next.
        let read = |op: &SsaOp, live: bool| match op.code {
            OpCode::Call | OpCode::CallInd => live || !above_arguments(frame, abi, op.addr, lo),
            OpCode::Branch | OpCode::CBranch => {
                live || (lo >= 0 && frame.tails.iter().any(|&(at, _)| at == op.addr))
            }
            OpCode::Store | OpCode::Load => {
                let (a, e) = match rel(op) {
                    Some(Rel::Indexed(from)) if from < hi && op.code == OpCode::Load => (lo, hi),
                    Some(Rel::Known(_)) => memory_range(ssa, frame, op).unwrap_or((lo, lo)),
                    _ => return live,
                };
                match op.code {
                    OpCode::Load => live || (a < hi && lo < e),
                    _ => live && !(a <= lo && hi <= e),
                }
            }
            _ => live,
        };
        let mut live_in = vec![false; ssa.blocks.len()];
        let after = |live_in: &[bool], b: usize| {
            ssa.blocks[b].succs.iter().any(|s| at.get(s).is_some_and(|&s| live_in[s]))
        };
        loop {
            let mut changed = false;
            for (b, block) in ssa.blocks.iter().enumerate().rev() {
                meter.spend_ops(block.ops.len() as u64)?;
                let end = after(&live_in, b);
                let live = block.ops.iter().rev().fold(end, |live, op| read(op, live));
                changed |= live != live_in[b];
                live_in[b] = live;
            }
            if !changed {
                break;
            }
        }
        for (bi, oi) in stores {
            let ops = &ssa.blocks[bi].ops;
            let end = after(&live_in, bi);
            if !ops[oi + 1..].iter().rev().fold(end, |live, op| read(op, live)) {
                out.push(ops[oi].addr);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}
