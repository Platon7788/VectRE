//! Conservative local overwrite proof shared by ABI evidence and High.
use crate::frame::{Frame, Rel, SlotKind};
use crate::{Exhausted, Meter};
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp};

mod out_calls;
mod popped;
mod spills;
pub(crate) use out_calls::{CallEffects, OutArgs, dead_before_read, no_out_args};
pub(crate) use popped::never_observed;
pub(crate) use spills::unread_spills;

/// Machine instructions [`overwritten`] looks ahead for the overwrite.
const OVERWRITE_WINDOW: usize = 32;

/// At most [`OVERWRITE_WINDOW`] following instructions, in this block only. Unknown aliases,
/// intrinsics and control flow stop the proof. A partial overwrite does not
/// suffice. The written slot must be a balanced private local.
///
/// A call passes when the slot lies above its argument window
/// ([`above_arguments`]) and no escaped frame address reaches it (`floor`,
/// [`escape_floor`], is at or above its end): a callee reaches a caller's
/// private local only through such an address. MSVC x86 reserves a local
/// with `push ecx` and first writes it after a call (`push ecx; …; call f;
/// mov [esp+N], eax`) — `ecx` is no input of the function there; but `push
/// ecx; call f` hands `ecx` to `f` as its first stack argument.
pub(crate) fn overwritten(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &crate::Abi,
    bi: usize,
    oi: usize,
    floor: Option<i64>,
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    if !frame.balanced {
        return Ok(false);
    }
    let block = &ssa.blocks[bi];
    let op = &block.ops[oi];
    if op.code != OpCode::Store {
        return Ok(false);
    }
    let Some((lo, hi)) = memory_range(ssa, frame, op) else { return Ok(false) };
    // Frame slots are sorted, non-overlapping ranges; don't scan all locals
    // for each store in a large function.
    let slot = frame
        .slots
        .partition_point(|s| s.offset <= lo)
        .checked_sub(1)
        .and_then(|i| frame.slots.get(i));
    if !slot.is_some_and(|s| {
        s.kind == SlotKind::Local
            && !s.opaque()
            && s.offset.checked_add(i64::from(s.size)).is_some_and(|end| hi <= end)
    }) {
        return Ok(false);
    }
    // The window counts machine instructions, not SSA ops: an x86 `push` is
    // six ops (the SP slices and the store) and a call adds a result per
    // volatile register, so 64 ops ended before `push ecx; push a; push b;
    // call f; add esp, 8; mov [esp+N], eax` reached its overwrite.
    let mut insns = 0usize;
    let mut at = op.addr;
    for next in &block.ops[oi + 1..] {
        meter.spend_ops(1)?;
        if next.addr != at {
            at = next.addr;
            insns += 1;
            if insns > OVERWRITE_WINDOW {
                return Ok(false);
            }
        }
        match next.code {
            OpCode::Load | OpCode::Store => {
                let Some((a, b)) = memory_range(ssa, frame, next) else { return Ok(false) };
                if next.code == OpCode::Store && a <= lo && hi <= b {
                    return Ok(true);
                }
                if a < hi && lo < b {
                    return Ok(false);
                }
            }
            OpCode::Call | OpCode::CallInd
                if floor.is_some_and(|f| hi <= f) && above_arguments(frame, abi, next.addr, lo) => {
            }
            OpCode::Intrinsic(_) if crate::precision::computes_float(op.code) => {}
            OpCode::Call
            | OpCode::CallInd
            | OpCode::Intrinsic(_)
            | OpCode::Branch
            | OpCode::CBranch
            | OpCode::BranchInd
            | OpCode::Return => return Ok(false),
            _ => {}
        }
    }
    Ok(false)
}

/// Whether frame offset `lo` lies above every argument the call at `at`
/// may read or write ([`arguments_window`]). A call without a known SP may
/// reach anything.
pub(crate) fn above_arguments(frame: &Frame, abi: &crate::Abi, at: u64, lo: i64) -> bool {
    let Some(call) = frame.calls.iter().find(|c| c.at == at) else { return false };
    let Some(sp) = call.sp else { return false };
    lo >= sp + arguments_window(call, abi)
}

/// Bytes above the call's SP its arguments occupy — the callee owns them and
/// may write them. On x86 the bytes removed right after the call hold its
/// arguments: the callee's `ret N`, or else the part of the caller's cleanup
/// that may be the call's own ([`crate::frame::CallSite::cleanup_args`]: an
/// `add esp, N`, or a run of `pop`s — `pop ecx; pop ecx`). A slot pushed
/// beyond is a later call's early push, which the compiler may not hand to
/// this callee. Neither window may be widened by what the caller frees
/// after: too wide, it keeps a store `popped::never_observed` would prove
/// unobserved, and the stored register becomes an input — `push ecx; …;
/// push eax; call f; add esp, 4; pop ecx` (`add esp, 4` the argument, `pop
/// ecx` the reservation) was a false `thiscall`, as was a `pop ecx` after a
/// `ret 4` callee. Otherwise every stack argument the frame saw at this call
/// (`[sp + shadow + ptr*i]`), and no less than either count.
pub(crate) fn arguments_window(call: &crate::frame::CallSite, abi: &crate::Abi) -> i64 {
    let removed = i64::from(if call.purge > 0 { call.purge } else { call.cleanup_args });
    if abi.bits == 32 && removed > 0 {
        return removed;
    }
    let ptr = i64::from(abi.ptr);
    let args = call.stack_args.iter().map(|a| a.index as i64 + 1).max().unwrap_or(0);
    (abi.shadow + ptr * args).max(removed)
}

/// Lowest frame offset an escaped frame address points at (an address
/// derived from SP stored to memory, handed to a call or an intrinsic, or
/// left in a register but SP and the frame pointer): a callee holding it
/// may reach that slot and everything above, and below it no pointer
/// reaches the frame (arithmetic below an object's start is undefined in
/// C). `Some(i64::MAX)` — nothing escapes; `None` — an address with a lost
/// offset escapes and may point anywhere in the frame.
pub(crate) fn escape_floor(ssa: &SsaFunc, frame: &Frame, abi: &crate::Abi) -> Option<i64> {
    let mut floor = i64::MAX;
    for e in crate::frame::frame_escapes(ssa, abi, &frame.rel, &frame.choices) {
        match e {
            Rel::Known(k) | Rel::Indexed(k) => floor = floor.min(k),
            Rel::Lost => return None,
            _ => {}
        }
    }
    Some(floor)
}

/// A store High drops as dead (`ops[oi]` of one block):
///
/// - to an outgoing argument slot (`SlotKind::Outgoing`: the function never
///   loads it, it lies in a call's argument window) — the call takes the
///   stored value as its argument directly;
/// - the return address a `call` pushes (a store of the same instruction as
///   the `Call`/`CallInd`) into a slot the function never loads.
///
/// Either way nothing else reads the slot, unless a frame address at or
/// below it escapes (`floor`, [`escape_floor`]).
pub(crate) fn store_dead(
    ssa: &SsaFunc,
    frame: &Frame,
    ops: &[SsaOp],
    oi: usize,
    floor: Option<i64>,
) -> bool {
    let op = &ops[oi];
    if !frame.balanced || op.code != OpCode::Store {
        return false;
    }
    let (Some((lo, hi)), Some(floor)) = (memory_range(ssa, frame, op), floor) else {
        return false;
    };
    if hi > floor {
        return false;
    }
    let pushes_return = ops[oi + 1..]
        .iter()
        .take_while(|o| o.addr == op.addr)
        .any(|o| matches!(o.code, OpCode::Call | OpCode::CallInd));
    if pushes_return {
        // Слота может не быть вовсе: туда пишет только сам `call`.
        return frame.slots.iter().all(|s| {
            let end = s.offset.saturating_add(i64::from(s.size));
            !(s.offset < hi && lo < end) || (s.reads == 0 && s.kind != SlotKind::ReturnAddress)
        });
    }
    frame
        .slots
        .partition_point(|s| s.offset <= lo)
        .checked_sub(1)
        .and_then(|i| frame.slots.get(i))
        .is_some_and(|s| {
            s.kind == SlotKind::Outgoing
                && !s.opaque()
                && s.offset.checked_add(i64::from(s.size)).is_some_and(|e| hi <= e)
        })
}

/// Stores among `ops[..oi]` of one block (the jump at `oi` renders as a tail
/// call) that only hand the call an argument: each the single write of an
/// incoming-argument slot (`SlotKind::Arg`) exactly at one of `places`
/// (offset and size at the jump), a slot the function never loads, with no
/// frame address at or below it escaping (`floor`). After the jump nothing of
/// this function runs, so the call's argument — the stored value — is the
/// slot's only use. The store's instruction addresses.
pub(crate) fn tail_arg_stores(
    ssa: &SsaFunc,
    frame: &Frame,
    ops: &[SsaOp],
    oi: usize,
    places: &[(i64, u16)],
    floor: Option<i64>,
) -> Vec<u64> {
    if !frame.balanced {
        return Vec::new();
    }
    let Some(floor) = floor else { return Vec::new() };
    let only_use = |lo: i64, hi: i64| {
        hi <= floor
            && places.iter().any(|&(o, n)| o == lo && o.checked_add(i64::from(n)) == Some(hi))
            && frame.slots.iter().any(|s| {
                matches!(s.kind, SlotKind::Arg { .. })
                    && s.offset == lo
                    && s.offset.checked_add(i64::from(s.size)) == Some(hi)
                    && s.reads == 0
                    && s.writes == 1
                    && !s.opaque()
            })
    };
    ops[..oi.min(ops.len())]
        .iter()
        .filter(|op| op.code == OpCode::Store)
        .filter(|op| memory_range(ssa, frame, op).is_some_and(|(lo, hi)| only_use(lo, hi)))
        .map(|op| op.addr)
        .collect()
}

fn memory_range(ssa: &SsaFunc, frame: &Frame, op: &SsaOp) -> Option<(i64, i64)> {
    let Operand::Value(addr) = op.inputs.first()? else { return None };
    let Rel::Known(lo) = *frame.rel.get(addr.index())? else { return None };
    let size = if op.code == OpCode::Store {
        match op.inputs.get(1)? {
            Operand::Value(v) => ssa.values.get(v.index())?.size,
            Operand::Const { size, .. } => *size,
        }
    } else {
        ssa.values.get(op.output?.index())?.size
    };
    (size != 0).then_some((lo, lo.checked_add(i64::from(size))?))
}
