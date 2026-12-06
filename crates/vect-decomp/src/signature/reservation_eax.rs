//! Prove that forwarding a stack pointer in the physical x86 EAX slot is
//! harmless, including at a nested call that has no proven signature.
//!
//! Two separate proofs are needed: initial EAX bytes must not feed any
//! explicit operation other than internal byte assembly, and a complete
//! low-dword write must precede every implicit consumer on every path.

use super::{Abi, BlockId, Exhausted, Location, Meter, OpCode, Operand, Origin, SsaFunc, SsaOp};
use super::{ValueId, Varnode};
use smallvec::SmallVec;
use vect_ir::Space;

const WORD: u16 = 4;
const LOW: u16 = (1 << WORD) - 1;

type Defs<'a> = [Option<&'a SsaOp>];
type Uses = [SmallVec<[Use; 2]>];

#[derive(Clone, Copy)]
enum Use {
    Op { block: usize, op: usize, input: usize },
    Phi(ValueId),
}

fn width(ssa: &SsaFunc, value: Operand) -> Option<u16> {
    match value {
        Operand::Const { size, .. } => Some(size),
        Operand::Value(v) => Some(ssa.values.get(v.index())?.size),
    }
}

fn mask(size: u16) -> Option<u16> {
    match size {
        1..16 => Some((1 << size) - 1),
        16 => Some(u16::MAX),
        _ => None,
    }
}

/// Only these two SSA-only projections may carry incoming bytes. An ordinary
/// copy, arithmetic use, memory access, branch condition or call operand
/// observes them. A zero result means this projection uses other bytes.
fn project(ssa: &SsaFunc, op: &SsaOp, input: usize, taint: u16) -> Option<(ValueId, u16)> {
    let out = op.output?;
    let size = ssa.values.get(out.index())?.size;
    let output_mask = mask(size)?;
    match (op.code, op.inputs.as_slice(), input) {
        (OpCode::SubPiece, &[from, Operand::Const { value: offset, .. }], 0) => {
            let offset = u16::try_from(offset).ok()?;
            if offset >= 16 || offset.checked_add(size)? > width(ssa, from)? {
                return None;
            }
            Some((out, (taint >> offset) & output_mask))
        }
        (OpCode::Piece, &[hi, lo], 0 | 1) => {
            let low = width(ssa, lo)?;
            let high = width(ssa, hi)?;
            if mask(low).is_none() || mask(high).is_none() || low.checked_add(high)? != size {
                return None;
            }
            Some((out, if input == 0 { taint << low } else { taint }))
        }
        _ => None,
    }
}

fn receives_taint(location: Location, eax: Varnode) -> bool {
    match location {
        Location::Scratch => true,
        Location::Slot(slot) => slot == eax || slot.space == Space::Temp,
    }
}

fn carry_taint(
    ssa: &SsaFunc,
    eax: Varnode,
    uses: &Uses,
    meter: &mut Meter,
) -> Result<Option<Vec<u16>>, Exhausted> {
    let mut taint = vec![0u16; ssa.values.len()];
    let mut pending = Vec::new();
    // ValueId has no public integer constructor; seed by both its actual
    // definition and the dense SSA operand index instead.
    for (index, def) in ssa.values.iter().enumerate() {
        meter.spend_ops(1)?;
        if def.origin == Origin::Entry && def.location == Location::Slot(eax) {
            if def.size != eax.size || def.size < WORD {
                return Ok(None);
            }
            taint[index] = LOW;
            pending.push(index);
        }
    }
    while let Some(index) = pending.pop() {
        meter.spend_ops(1)?;
        let incoming = taint[index];
        for &usage in &uses[index] {
            meter.spend_ops(1)?;
            let (out, bits) = match usage {
                Use::Op { block, op, input } => {
                    let Some(part) = project(ssa, &ssa.blocks[block].ops[op], input, incoming)
                    else {
                        return Ok(None);
                    };
                    part
                }
                Use::Phi(out) => {
                    let from = ssa.values[index];
                    let Some(to) = ssa.values.get(out.index()) else { return Ok(None) };
                    // Merging two partial slot versions can carry old bytes
                    // exclusively into a later high-preservation projection;
                    // e.g. Lua's initial write of AL. A phi taking the original
                    // entry directly or moving it to any other slot is unknown.
                    if from.location != Location::Slot(eax)
                        || from.origin == Origin::Entry
                        || to.location != Location::Slot(eax)
                        || to.origin != Origin::Phi
                        || from.size != eax.size
                        || to.size != eax.size
                    {
                        return Ok(None);
                    }
                    (out, incoming)
                }
            };
            if bits == 0 {
                continue;
            }
            let def = ssa.values[out.index()];
            if !receives_taint(def.location, eax) {
                return Ok(None);
            }
            let prior = &mut taint[out.index()];
            if *prior | bits != *prior {
                *prior |= bits;
                pending.push(out.index());
            }
        }
    }
    Ok(Some(taint))
}

/// x86's eight-byte SSA register has the unchanged high dword assembled
/// around a new full low dword. A partial write or the opposite assembly
/// (new high bytes over an old low dword) does not kill the physical input.
fn full_low_write(ssa: &SsaFunc, defs: &Defs<'_>, eax: Varnode, op: &SsaOp) -> bool {
    let Some(out) = op.output.and_then(|out| ssa.values.get(out.index())) else { return false };
    if out.location != Location::Slot(eax) || out.size != eax.size {
        return false;
    }
    if out.size == WORD {
        return true;
    }
    let (OpCode::Piece, &[Operand::Value(hi), lo]) = (op.code, op.inputs.as_slice()) else {
        return false;
    };
    if out.size != 2 * WORD || width(ssa, lo) != Some(WORD) || ssa.values[hi.index()].size != WORD {
        return false;
    }
    let Some(high) = defs[hi.index()] else { return false };
    high.code == OpCode::SubPiece
        && high.addr == op.addr
        && matches!(high.inputs.as_slice(), [Operand::Value(old), Operand::Const { value: 4, .. }]
            if ssa.values[old.index()].location == Location::Slot(eax))
}

/// True only if neither an explicit value use nor an implicit nested
/// call/opaque operation/normal return can see any incoming low EAX byte.
/// The caller has already checked that the x86 CFG covers every exit.
pub(super) fn ignores_entry_eax(
    ssa: &SsaFunc,
    abi: &Abi,
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let eax = abi.ret_int;
    if abi.bits != 32 || ssa.blocks.get(ssa.entry.index()).is_none() {
        return Ok(false);
    }
    meter.spend_ops(ssa.values.len() as u64)?;
    meter.spend_ops(ssa.blocks.len() as u64)?;
    let mut uses = vec![SmallVec::<[Use; 2]>::new(); ssa.values.len()];
    let mut defs = vec![None; ssa.values.len()];
    let mut reachable = vec![false; ssa.blocks.len()];
    let mut todo = vec![ssa.entry];
    while let Some(id) = todo.pop() {
        meter.spend_ops(1)?;
        let bi = id.index();
        let Some(seen) = reachable.get_mut(bi) else { return Ok(false) };
        if std::mem::replace(seen, true) {
            continue;
        }
        let b = &ssa.blocks[bi];
        for phi in &b.phis {
            for &(_, v) in &phi.args {
                meter.spend_ops(1)?;
                let Some(u) = uses.get_mut(v.index()) else { return Ok(false) };
                u.push(Use::Phi(phi.output));
            }
        }
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if let Some(out) = op.output {
                let Some(def) = defs.get_mut(out.index()) else { return Ok(false) };
                *def = Some(op);
            }
            for (input, value) in op.inputs.iter().enumerate() {
                meter.spend_ops(1)?;
                if let Operand::Value(v) = value {
                    let Some(u) = uses.get_mut(v.index()) else { return Ok(false) };
                    u.push(Use::Op { block: bi, op: oi, input });
                }
            }
        }
        for &next in &b.succs {
            meter.spend_ops(1)?;
            todo.push(next);
        }
    }
    let Some(taint) = carry_taint(ssa, eax, &uses, meter)? else { return Ok(false) };

    let mut seen = vec![0u8; ssa.blocks.len()];
    let mut states: Vec<(BlockId, bool)> = vec![(ssa.entry, true)];
    while let Some((id, mut live)) = states.pop() {
        meter.spend_ops(1)?;
        let bi = id.index();
        let bit = if live { 2 } else { 1 };
        if seen[bi] & bit != 0 {
            continue;
        }
        seen[bi] |= bit;
        let b = &ssa.blocks[bi];
        for op in &b.ops {
            meter.spend_ops(1)?;
            if live
                && matches!(
                    op.code,
                    OpCode::Call
                        | OpCode::CallInd
                        | OpCode::Intrinsic(_)
                        | OpCode::Return
                        | OpCode::BranchInd
                )
            {
                return Ok(false);
            }
            if let Some(out) = op.output
                && ssa.values[out.index()].location == Location::Slot(eax)
            {
                if taint[out.index()] & LOW != 0 {
                    // A kept fragment cannot reintroduce the old pointer
                    // into the physical register once that path killed it.
                    if !live {
                        return Ok(false);
                    }
                } else if live && full_low_write(ssa, &defs, eax, op) {
                    live = false;
                }
            }
        }
        for &next in &b.succs {
            meter.spend_ops(1)?;
            states.push((next, live));
        }
    }
    Ok(true)
}
