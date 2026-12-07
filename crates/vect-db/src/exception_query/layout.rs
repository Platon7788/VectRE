//! Where an x86 C++ EH frame keeps its registration record.
//!
//! The one place of this knowledge. rdex will report the displacements of
//! the record (`state_disp`, `handler_disp`, `next_disp`) with the frame
//! facts; then [`FrameLayout`] is read from there and [`FrameLayout::MSVC_X86`]
//! goes away.

/// The registration record of an x86 C++ EH frame, by displacement from the
/// frame pointer that the unwind funclets receive. The x86 C++ EH runtime
/// enters a funclet with `EBP` = record + 12, so a frame of any form (inline
/// prologue, `__EH_prolog`, `__EH_prolog3`, frame pointer omitted) keeps the
/// record at the same place relative to that pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLayout {
    /// The saved head of the thread's exception list (the record's `next`).
    pub next: i32,
    /// The frame's exception handler.
    pub handler: i32,
    /// The frame's current EH state.
    pub state: i32,
}

/// One of the three words of the registration record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Slot {
    /// The saved exception-list head.
    Next,
    /// The exception handler.
    Handler,
    /// The EH state.
    State,
}

impl FrameLayout {
    /// The record of MSVC x86 (`EHRegistrationNode`): `next`, `handler`,
    /// `state` from `EBP - 12` up. Derived here until rdex reports it.
    pub const MSVC_X86: Self = Self { next: -12, handler: -8, state: -4 };

    /// The record's size in bytes.
    pub const SIZE: i32 = 12;

    /// The word of the record at `offset` from its start, if any.
    pub fn slot(&self, offset: i32) -> Option<Slot> {
        let at = offset.checked_add(self.next)?;
        [(self.next, Slot::Next), (self.handler, Slot::Handler), (self.state, Slot::State)]
            .into_iter()
            .find_map(|(disp, slot)| (disp..disp + 4).contains(&at).then_some(slot))
    }

    /// The state word's offset from the record's start.
    pub fn state_in_record(&self) -> i32 {
        self.state - self.next
    }

    /// The handler word's offset from the record's start.
    pub fn handler_in_record(&self) -> i32 {
        self.handler - self.next
    }
}
