//! Stack words a function provably never reads: a caller's placement there
//! is no parameter.
//!
//! A caller "places" a stack word when it writes a slot in the outgoing
//! area of a call and never reads it back ([`crate::frame`], `stack_args`).
//! A slot the caller keeps for someone else looks the same: MSVC stores
//! `this` at `[ebp-10h]` for the C++ EH funclet, just above the call of a
//! base constructor. `AGameInfo::AGameInfo` gave its base constructor
//! `0x20055D10`, which takes only `this` in `ecx` and ends in `ret`, six
//! stack words that way, and every caller then passed saved registers and
//! an unwritten slot as arguments.
//!
//! The callee settles it when every way it could read the word is seen:
//! - its frame is balanced and not realigned, so every access below names
//!   its offset from the SP at entry;
//! - it is not variadic, it has no tail jump (the target would read the
//!   word as its own argument) and no unresolved indirect jump;
//! - no access goes through a frame address whose offset is lost (a choice
//!   between known places counts each of them as an access instead);
//! - no address at or above the return address leaves the function
//!   ([`crate::frame::frame_escapes`]: stored, handed to a call or an
//!   intrinsic, or kept in a register) — `va_list`, an argument array. An
//!   escaped local below it is an object of its own size; reading the
//!   caller's words through it would be reading past the object.
//!
//! Then a word no slot overlaps with a read (or an access not named by its
//! exact address, [`Slot::opaque`]) is no parameter. Only stack words:
//! register positions are the business of the convention (x86) and of
//! `unread_registers` (Win64). The words a callee frees itself (`ret N`)
//! stay parameters by the purge, whatever is read.

use super::*;

/// The stack words (their offsets at entry) the function provably never
/// reads, as a test; `None` when that cannot be proven.
pub(super) fn unread_stack_words<'f>(
    ssa: &SsaFunc,
    frame: &'f Frame,
    abi: &Abi,
    va: Option<i64>,
) -> Option<impl Fn(i64) -> bool + 'f> {
    if va.is_some() || !frame.balanced || frame.realign.is_some() || !frame.tails.is_empty() {
        return None;
    }
    let value_rel = |o: Option<&Operand>| match o {
        Some(Operand::Value(v)) => frame.rel.get(v.index()).copied(),
        _ => None,
    };
    for b in &ssa.blocks {
        for op in &b.ops {
            match op.code {
                OpCode::BranchInd if b.succs.is_empty() => return None,
                OpCode::Load | OpCode::Store => {
                    let lost = value_rel(op.inputs.first()) == Some(Rel::Lost);
                    let chosen = matches!(op.inputs.first(),
                        Some(Operand::Value(v)) if frame.choice(v.index()).is_some());
                    if lost && !chosen {
                        return None;
                    }
                }
                _ => {}
            }
        }
    }
    let escapes = crate::frame::frame_escapes(ssa, abi, &frame.rel, &frame.choices);
    if !escapes.iter().all(|e| matches!(*e, Rel::Known(k) if k < 0)) {
        return None;
    }
    let ptr = i64::from(abi.ptr);
    Some(move |offset: i64| {
        let end = offset.saturating_add(ptr);
        !frame.slots.iter().any(|s| {
            let s_end = s.offset.saturating_add(i64::from(s.size));
            s.offset < end && offset < s_end && (s.reads > 0 || s.opaque())
        })
    })
}
