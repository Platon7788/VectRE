//! A private DWORD can be lent without becoming an ABI input. The loan
//! and the bytes written back are independent facts.

use super::{
    OutArgs, confined, loan_words, memory_range, read_later, status_path, used_loads_with_calls,
};
use crate::frame::{Frame, Rel};
use crate::signature::{SiteCtx, reaching_in};
use crate::{Abi, Exhausted, Meter};
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp};

pub(super) fn unobserved(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    out_args: OutArgs<'_>,
    (bi, oi): (usize, usize),
    (lo, hi): (i64, i64),
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    if hi.checked_sub(lo) != Some(4) {
        return Ok(false);
    }
    let mut pushes = Vec::new();
    let mut words = Vec::new();
    let mut writes = Vec::new();
    for (b, block) in ssa.blocks.iter().enumerate() {
        for (c, call) in block.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if !matches!(call.code, OpCode::Call | OpCode::CallInd) {
                continue;
            }
            if !super::super::above_arguments(frame, abi, call.addr, lo) {
                // Passing the reservation's bytes directly is not a loan.
                return Ok(false);
            }
            if call.code != OpCode::Call {
                continue;
            }
            let effects = out_args(call);
            if effects.loans.is_empty() {
                continue;
            }
            let Some(sp) = frame.calls.iter().find(|f| f.at == call.addr).and_then(|f| f.sp) else {
                return Ok(false);
            };
            let mut recognized = false;
            for (offset, incomplete) in effects.loans {
                meter.spend_ops(1)?;
                let Some(at) = sp.checked_add(offset).and_then(|s| s.checked_sub(4)) else {
                    return Ok(false);
                };
                let Some(end) = at.checked_add(4) else { return Ok(false) };
                let Some(si) = pushed(ssa, frame, &block.ops[..c], (at, end), lo, meter)? else {
                    continue;
                };
                if recognized || loan_words::reused(ssa, frame, (b, c), (at, end), meter)? {
                    return Ok(false);
                }
                recognized = true;
                pushes.push((b, si));
                words.push((at, end));
                if let Some(incomplete) = incomplete {
                    writes.push((b, c, incomplete));
                }
            }
        }
    }
    if pushes.is_empty()
        || !confined(ssa, frame, abi, hi, &pushes, meter)?
        || !private_uses(ssa, frame, abi, out_args, hi, &words, meter)?
    {
        return Ok(false);
    }
    let used = used_loads_with_calls(ssa, abi, true, meter)?;
    let kills =
        |b, o| writes.iter().any(|(wb, wo, excluded)| *wb == b && *wo == o && excluded.is_empty());
    if !read_later(ssa, frame, bi, oi, (lo, hi), &kills, &used, meter)? {
        return Ok(true);
    }
    if writes.iter().all(|(_, _, excluded)| excluded.is_empty()) {
        return Ok(false);
    }
    Ok(!status_path::read_later(ssa, frame, bi, oi, (lo, hi), &writes, &used, meter)?)
}

/// A full, unique outgoing slot write reaches this call. Unlike the older
/// OutParam heuristic, a later partial overlap or read also breaks the loan.
fn pushed(
    ssa: &SsaFunc,
    frame: &Frame,
    before: &[SsaOp],
    (lo, hi): (i64, i64),
    local: i64,
    meter: &mut Meter,
) -> Result<Option<usize>, Exhausted> {
    for (oi, op) in before.iter().enumerate().rev() {
        meter.spend_ops(1)?;
        match op.code {
            OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_) => return Ok(None),
            OpCode::Store if memory_range(ssa, frame, op) == Some((lo, hi)) => {
                let correct = matches!(op.inputs.get(1), Some(Operand::Value(v))
                    if frame.rel.get(v.index()) == Some(&Rel::Known(local)));
                return Ok(correct.then_some(oi));
            }
            OpCode::Load | OpCode::Store if touches(ssa, frame, op, lo, hi) => return Ok(None),
            _ => (),
        }
    }
    Ok(None)
}

fn touches(ssa: &SsaFunc, frame: &Frame, o: &SsaOp, lo: i64, hi: i64) -> bool {
    if let Some((a, b)) = memory_range(ssa, frame, o) {
        return a < hi && lo < b;
    }
    let Some(Operand::Value(v)) = o.inputs.first() else { return false };
    matches!(frame.rel.get(v.index()), Some(Rel::Known(_) | Rel::Indexed(_) | Rel::Lost))
}

fn private_uses(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    out_args: OutArgs<'_>,
    hi: i64,
    words: &[(i64, i64)],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let points_at_local = |v: vect_ir::ValueId| match frame.rel.get(v.index()) {
        Some(Rel::Known(k) | Rel::Indexed(k)) => *k < hi,
        Some(Rel::Lost) => true,
        _ => false,
    };
    let sites = SiteCtx::new(ssa);
    for b in &ssa.blocks {
        meter.spend_ops(1)?;
        let edge_to = |addr| {
            addr != ssa.end
                && b.succs
                    .iter()
                    .any(|&id| ssa.blocks.get(id.index()).is_some_and(|next| next.start == addr))
        };
        if let Some(tail) = b.ops.last() {
            match tail.code {
                OpCode::Return
                    if matches!(tail.inputs.as_slice(), [Operand::Value(_)])
                        && b.succs.is_empty() =>
                {
                    if b.live_out_candidates.iter().any(|&(slot, v)| {
                        (slot == abi.ret_int
                            || abi.ret_hi == Some(slot)
                            || abi.nonvolatile.contains(&slot))
                            && points_at_local(v)
                    }) {
                        return Ok(false);
                    }
                }
                OpCode::Return => return Ok(false),
                OpCode::Branch | OpCode::CBranch => {
                    let Some(Operand::Const { value: target, .. }) = tail.inputs.first() else {
                        return Ok(false);
                    };
                    let conditional = tail.code == OpCode::CBranch;
                    let edges = if conditional && *target != b.end { 2 } else { 1 };
                    if b.succs.len() != edges
                        || !edge_to(*target)
                        || (conditional && !edge_to(b.end))
                    {
                        return Ok(false);
                    }
                }
                // A recovered prefix of successors is not an exhaustive
                // account of every way the caller might use the local.
                OpCode::BranchInd => {
                    if !ssa.indirect_targets_complete(b) {
                        return Ok(false);
                    }
                }
                _ if b.succs.len() != 1 || !edge_to(b.end) => return Ok(false),
                _ => (),
            }
        } else if b.succs.len() != 1 || !edge_to(b.end) {
            // A NOP-only block at the analyzed extent still has an
            // unobserved machine continuation, not a proved return.
            return Ok(false);
        }
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if op.code == OpCode::Load {
                for &(lo, end) in words {
                    meter.spend_ops(1)?;
                    if touches(ssa, frame, op, lo, end) {
                        // This would recover the pointer from the outgoing
                        // stack cell and escape the register-carrier model.
                        return Ok(false);
                    }
                }
            }
            if matches!(op.code, OpCode::Call | OpCode::CallInd)
                && reaching_in(&sites, ssa, b.id, oi, abi.ret_int).into_iter().any(points_at_local)
                && (op.code != OpCode::Call || !out_args(op).eax_not_input)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
