//! Non-observing copies into overwritten stack reservations are not ABI inputs.
use super::*;
use rustc_hash::FxHashSet;

#[derive(Default)]
pub(super) struct Ignored {
    writes: FxHashSet<(usize, usize)>,
    pure: FxHashSet<(usize, usize)>,
}
impl Ignored {
    pub fn input(&self, bi: usize, oi: usize, input: usize) -> bool {
        self.pure.contains(&(bi, oi)) || (input == 1 && self.writes.contains(&(bi, oi)))
    }
}

pub(super) fn collect(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    out_args: crate::frame_dead::OutArgs<'_>,
    meter: &mut Meter,
) -> Result<Ignored, Exhausted> {
    if !frame.balanced {
        return Ok(Ignored::default());
    }
    let rewritten = frame.slots.iter().any(|s| s.kind == SlotKind::Local && s.writes > 1);
    // A local filled by a call through its address (`OutParam`): x86 only.
    let filled =
        abi.bits == 32
            && ssa.blocks.iter().flat_map(|b| &b.ops).any(|o| {
                matches!(o.code, OpCode::Call | OpCode::CallInd) && !out_args(o).is_empty()
            });
    // A reservation popped back unread (`push ecx … pop ecx`): x86 only.
    let reserved = abi.bits == 32 && frame.slots.iter().any(|s| s.kind == SlotKind::Local);
    if !rewritten && !filled && !reserved {
        return Ok(Ignored::default());
    }
    let floor = crate::frame_dead::escape_floor(ssa, frame, abi);
    let mut used = None;
    let mut out = Ignored::default();
    let mut uses = vec![0usize; ssa.values.len()];
    let mut defs = vec![None; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if op.code == OpCode::Store
                && ((rewritten
                    && crate::frame_dead::overwritten(ssa, frame, abi, bi, oi, floor, meter)?)
                    || (filled
                        && crate::frame_dead::dead_before_read(
                            ssa, frame, abi, out_args, bi, oi, meter,
                        )?)
                    || (reserved
                        && crate::frame_dead::never_observed(
                            ssa, frame, abi, bi, oi, floor, &mut used, meter,
                        )?))
            {
                out.writes.insert((bi, oi));
            }
            if let Some(v) = op.output {
                defs[v.index()] = Some((bi, oi));
            }
            for (i, input) in op.inputs.iter().enumerate() {
                if out.input(bi, oi, i) {
                    continue;
                }
                if let Operand::Value(v) = input {
                    if slot_of(ssa, *v).is_some_and(|s| reads_above_the_register(abi, s, op, i)) {
                        continue;
                    }
                    uses[v.index()] += 1;
                }
            }
        }
        for phi in &b.phis {
            meter.spend_ops(1)?;
            for (_, v) in &phi.args {
                uses[v.index()] += 1;
            }
        }
        if b.ops.iter().any(|o| matches!(o.code, OpCode::Return | OpCode::BranchInd)) {
            for (slot, v) in &b.live_out_candidates {
                if slot.offset == abi.ret_int.offset
                    || abi.ret_hi.is_some_and(|r| r.offset == slot.offset)
                    || abi.ret_float.is_some_and(|r| r.offset == slot.offset)
                {
                    uses[v.index()] += 1;
                }
            }
        }
    }
    let mut queue: Vec<_> = out
        .writes
        .iter()
        .filter_map(|&(bi, oi)| {
            let Operand::Value(v) = ssa.blocks[bi].ops[oi].inputs.get(1)? else { return None };
            (uses[v.index()] == 0).then_some(v.index())
        })
        .collect();
    while let Some(v) = queue.pop() {
        meter.spend_ops(1)?;
        let Some((bi, oi)) = defs[v] else { continue };
        let op = &ssa.blocks[bi].ops[oi];
        if !matches!(op.code, OpCode::Copy | OpCode::SubPiece | OpCode::Piece | OpCode::IntZExt)
            || !out.pure.insert((bi, oi))
        {
            continue;
        }
        for (i, input) in op.inputs.iter().enumerate() {
            let Operand::Value(a) = input else { continue };
            if slot_of(ssa, *a).is_some_and(|s| reads_above_the_register(abi, s, op, i)) {
                continue;
            }
            if uses[a.index()] > 0 {
                uses[a.index()] -= 1;
                if uses[a.index()] == 0 {
                    queue.push(a.index());
                }
            }
        }
    }
    Ok(out)
}
