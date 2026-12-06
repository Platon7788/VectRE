//! Check whether a later call could see an earlier loan's outgoing address word.

use super::memory_range;
use crate::frame::Frame;
use crate::{Exhausted, Meter};
use vect_ir::{ImageHashMap, OpCode, SsaFunc};

/// The caller checks CFG coverage, explicit pointer uses and the first call's
/// contract separately. Here the outgoing word starts live immediately after
/// that call. Only one known store covering its entire byte range ends the
/// walk on a path. Partial/unknown writes and an SP change are not kills.
/// A later call with unknown SP or SP at/below the word's upper boundary is
/// potentially a second consumer; this includes another iteration of the
/// original static call site. A normal return ends the path.
pub(super) fn reused(
    ssa: &SsaFunc,
    frame: &Frame,
    (bi, oi): (usize, usize),
    (lo, hi): (i64, i64),
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let source = ssa.blocks.get(bi).and_then(|b| b.ops.get(oi));
    if lo >= hi || !source.is_some_and(|o| matches!(o.code, OpCode::Call | OpCode::CallInd)) {
        return Ok(true);
    }
    meter.spend_ops(ssa.blocks.len() as u64)?;
    let mut queued = vec![false; ssa.blocks.len()];
    let mut pending = vec![(bi, oi + 1)];
    let mut call_sp = None;
    // The initial suffix is not a full-block visit. A backedge can still
    // enter its block at the beginning with the old word live.
    'paths: while let Some((b, from)) = pending.pop() {
        meter.spend_ops(1)?;
        let block = &ssa.blocks[b];
        for op in &block.ops[from..] {
            meter.spend_ops(1)?;
            match op.code {
                OpCode::Store
                    if memory_range(ssa, frame, op)
                        .is_some_and(|(a, end)| a <= lo && hi <= end) =>
                {
                    continue 'paths;
                }
                OpCode::Call | OpCode::CallInd => {
                    if call_sp.is_none() {
                        call_sp = Some(call_offsets(frame, meter)?);
                    }
                    let sp =
                        call_sp.as_ref().and_then(|calls| calls.get(&op.addr)).copied().flatten();
                    if sp.is_none_or(|sp| sp <= hi) {
                        return Ok(true);
                    }
                }
                OpCode::Return => continue 'paths,
                _ => (),
            }
        }
        for &succ in &block.succs {
            meter.spend_ops(1)?;
            let next = succ.index();
            let Some(seen) = queued.get_mut(next) else { return Ok(true) };
            if !*seen {
                *seen = true;
                pending.push((next, 0));
            }
        }
    }
    Ok(false)
}

/// Use known frame SPs, not cleanup guesses or the existence of a synthetic
/// call result. A conflicting duplicate address has no defensible SP.
fn call_offsets(
    frame: &Frame,
    meter: &mut Meter,
) -> Result<ImageHashMap<u64, Option<i64>>, Exhausted> {
    let mut out: ImageHashMap<u64, Option<i64>> = ImageHashMap::default();
    for c in &frame.calls {
        meter.spend_ops(1)?;
        out.entry(c.at)
            .and_modify(|sp| {
                if *sp != c.sp {
                    *sp = None;
                }
            })
            .or_insert(c.sp);
    }
    Ok(out)
}
