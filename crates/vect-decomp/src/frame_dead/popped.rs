//! A reservation nobody observes: MSVC x86 reserves a local with `push ecx`
//! and pops it back (`pop ecx` before `ret`). Where the local is read for
//! real, a store covering it came first on every path (lua-x86-O2 sub_410C80
//! writes it on one branch and uses it after); elsewhere its only loads go
//! into `ecx` at a return — volatile, no result. The caller's `ecx` is then
//! never observed and is no input of the function (luaV_finishget was a
//! false `thiscall`). High keeps the store and the pop: the machine does
//! restore `ecx`.
use super::{above_arguments, memory_range};
use crate::frame::{Frame, Rel, SlotKind};
use crate::{Exhausted, Meter};
use vect_ir::{OpCode, Operand, SsaFunc};

/// Whether the store `ops[oi]` of block `bi` — an entry register's value
/// into a balanced private local — is never observed: no escaped frame
/// address reaches the local (`floor`, [`super::escape_floor`]), it lies
/// above every call's arguments, and no path from the store reaches a load
/// of it yielding a demanded value (`used`, [`super::out_calls::used_loads`])
/// before a store covering it. x86 only.
#[allow(clippy::too_many_arguments)]
pub(crate) fn never_observed(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &crate::Abi,
    bi: usize,
    oi: usize,
    floor: Option<i64>,
    used: &mut Option<Vec<bool>>,
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let op = &ssa.blocks[bi].ops[oi];
    if abi.bits != 32 || !frame.balanced || op.code != OpCode::Store {
        return Ok(false);
    }
    let Some(Operand::Value(stored)) = op.inputs.get(1) else { return Ok(false) };
    if !super::out_calls::entry_value(ssa, &ssa.blocks[bi].ops[..oi], op.addr, *stored) {
        return Ok(false);
    }
    let Some((lo, hi)) = memory_range(ssa, frame, op) else { return Ok(false) };
    if !floor.is_some_and(|f| hi <= f) {
        return Ok(false);
    }
    let local = frame.slots.iter().any(|s| {
        s.kind == SlotKind::Local
            && !s.opaque()
            && s.offset <= lo
            && s.offset.checked_add(i64::from(s.size)).is_some_and(|end| hi <= end)
    });
    if !local {
        return Ok(false);
    }
    if used.is_none() {
        *used = Some(super::out_calls::used_loads(ssa, abi, meter)?);
    }
    let Some(used) = used.as_deref() else { return Ok(false) };
    // A callee may read the local only within its arguments; a load through
    // a lost frame address may read anything.
    for block in &ssa.blocks {
        for o in &block.ops {
            meter.spend_ops(1)?;
            let lost = o.code == OpCode::Load
                && matches!(o.inputs.first(), Some(Operand::Value(a))
                    if frame.rel.get(a.index()) == Some(&Rel::Lost));
            let reaching_call = matches!(o.code, OpCode::Call | OpCode::CallInd)
                && !above_arguments(frame, abi, o.addr, lo);
            if lost || reaching_call {
                return Ok(false);
            }
        }
    }
    let read =
        super::out_calls::read_later(ssa, frame, bi, oi, (lo, hi), &|_, _| false, used, meter)?;
    Ok(!read)
}
