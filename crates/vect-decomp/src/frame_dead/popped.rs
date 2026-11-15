//! A reservation nobody observes: MSVC x86 reserves a local with `push ecx`
//! and, never writing it, pops it back (`pop ecx` before `ret`). The local's
//! only loads go into `ecx` at a return — volatile, no result — so the
//! caller's `ecx` is never observed and is no input of the function
//! (lua-x86-O2 luaV_finishget was a false `thiscall`). High keeps the store
//! and the pop: the machine does restore `ecx`.
use super::{above_arguments, memory_range};
use crate::frame::{Frame, Rel, SlotKind};
use crate::{Exhausted, Meter};
use vect_ir::{OpCode, Operand, SsaFunc};

/// Whether the store `ops[oi]` of block `bi` — an entry register's value
/// into a balanced private local — is never observed: no escaped frame
/// address reaches the local (`floor`, [`super::escape_floor`]), it lies
/// above every call's arguments, and every load of it yields a value nobody
/// demands (`used`, [`super::out_calls::used_loads`]). x86 only.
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
            && !s.indexed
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
    let unused = |o: &vect_ir::SsaOp| o.output.is_some_and(|v| !used[v.index()]);
    for block in &ssa.blocks {
        for o in &block.ops {
            meter.spend_ops(1)?;
            match o.code {
                OpCode::Call | OpCode::CallInd => {
                    if !above_arguments(frame, abi, o.addr, lo) {
                        return Ok(false);
                    }
                }
                OpCode::Load => {
                    let rel = match o.inputs.first() {
                        Some(Operand::Value(a)) => frame.rel.get(a.index()).copied(),
                        _ => None,
                    };
                    let reads = match rel {
                        Some(Rel::Known(_)) => match memory_range(ssa, frame, o) {
                            Some((a, e)) => a < hi && lo < e,
                            None => true,
                        },
                        Some(Rel::Indexed(k)) => k < hi,
                        Some(Rel::Lost) => true,
                        _ => false,
                    };
                    if reads && !unused(o) {
                        return Ok(false);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(true)
}
