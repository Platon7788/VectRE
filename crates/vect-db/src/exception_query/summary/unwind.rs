//! EH-FLOW E3.1: what unwinding out of each state runs.
//!
//! The x86 runtime enters an unwind funclet with `EBP` = the record + 12
//! (`_CallSettingFrame`), so `[ebp+d]` in the funclet is the record's
//! address + 12 + d. The function's own `[ebp+d]` names the same place only
//! when its `EBP` is the record + 12: the record's place is measured from
//! `EBP` (rdex `RecordBase::Ebp`, which E2 checks at the registration) and
//! starts 12 below it. A record placed from `ESP` at entry has no such `EBP`,
//! and is refused.
//!
//! The place must lie in the frame: among the locals, between the lowest
//! `ESP` known while the record is registered and the record, or among the
//! incoming arguments (above the return address; /O2 reuses a dead
//! argument's slot for an object). The saved `EBP`, the
//! return address and the record itself are no object's.

use rdex::facts::{RecordBase, UnwindAction, UnwindFuncletKind, X86CxxFrame};
use vect_image::Image;

use crate::exception_query::EhStates;
use crate::exception_query::states::RECORD_SIZE;

/// What unwinding out of one state does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindStep {
    /// The state.
    pub state: i32,
    /// The state unwinding leaves the frame in (`-1`: none).
    pub to_state: i32,
    /// What runs, or why it is not known.
    pub action: Result<OnUnwind, UnwindRefusal>,
}

/// A proven unwind action. Places are `[ebp+disp]` of the function (and of
/// the funclet) and, as `frame`, relative to `ESP` at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OnUnwind {
    /// The state runs no funclet.
    Nothing,
    /// On unwind: destroy the object at `[ebp+disp]` with `dtor`.
    Destroy {
        /// The object's displacement from `EBP`.
        disp: i32,
        /// The object relative to `ESP` at entry.
        frame: i32,
        /// The destructor's address.
        dtor: u64,
    },
    /// On unwind: destroy the object the pointer at `[ebp+disp]` points at
    /// with `dtor` (`ecx` = the pointer).
    DestroyThrough {
        /// The pointer's displacement from `EBP`.
        disp: i32,
        /// The pointer relative to `ESP` at entry.
        frame: i32,
        /// The destructor's address.
        dtor: u64,
    },
}

/// Why an unwind step is not proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnwindRefusal {
    /// The funclet is code other than a destructor tail call (rdex `Body`):
    /// what it does is not claimed.
    UnwindBody { funclet: u64 },
    /// The state names a funclet that rdex did not read.
    MissingFunclet { funclet: u64 },
    /// An action that x86 metadata does not have (v4 `DtorWithObj`, …).
    NotX86 { state: i32 },
    /// The state proof refused the function: the record's place, and with it
    /// the frame, is not proven.
    StatesUnproven,
    /// The record is placed from `ESP` at entry: the function has no `EBP`
    /// the funclet's displacement is relative to.
    NoFramePointer,
    /// The record is not 12 below the function's `EBP`: the funclet's `EBP`
    /// (the record + 12) is not the function's.
    FramePointerOffset { next_disp: i32 },
    /// `ESP` was known at no registered instruction: the frame's lowest
    /// address is not.
    StackUnknown,
    /// The place is not in the frame (saved `EBP`, return address, the
    /// record, below the frame, or out of range).
    OutsideFrame { disp: i32 },
    /// The destructor is not in the image's code.
    DtorNotCode { dtor_rva: u32 },
}

impl UnwindRefusal {
    /// The variant's name, for counts.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::UnwindBody { .. } => "UnwindBody",
            Self::MissingFunclet { .. } => "MissingFunclet",
            Self::NotX86 { .. } => "NotX86",
            Self::StatesUnproven => "StatesUnproven",
            Self::NoFramePointer => "NoFramePointer",
            Self::FramePointerOffset { .. } => "FramePointerOffset",
            Self::StackUnknown => "StackUnknown",
            Self::OutsideFrame { .. } => "OutsideFrame",
            Self::DtorNotCode { .. } => "DtorNotCode",
        }
    }
}

type R = UnwindRefusal;

/// The unwind step of every state of `frame`. `states` is E2's proof, when
/// it holds.
pub(super) fn steps(
    image: &Image,
    frame: &X86CxxFrame,
    states: Option<&EhStates>,
) -> Vec<UnwindStep> {
    frame
        .unwind_map
        .iter()
        .enumerate()
        .map(|(state, entry)| {
            let state = i32::try_from(state).unwrap_or(i32::MAX);
            UnwindStep {
                state,
                to_state: entry.to_state,
                action: action(image, frame, states, state, &entry.action),
            }
        })
        .collect()
}

fn action(
    image: &Image,
    frame: &X86CxxFrame,
    states: Option<&EhStates>,
    state: i32,
    entry: &UnwindAction,
) -> Result<OnUnwind, UnwindRefusal> {
    let action_rva = match entry {
        UnwindAction::None => return Ok(OnUnwind::Nothing),
        UnwindAction::Funclet { action_rva } => *action_rva,
        _ => return Err(R::NotX86 { state }),
    };
    let funclet = image.base() + u64::from(action_rva);
    let read = usize::try_from(state)
        .ok()
        .and_then(|s| frame.unwind_funclets.get(s))
        .and_then(Option::as_ref)
        .filter(|f| f.action_rva == action_rva)
        .ok_or(R::MissingFunclet { funclet })?;
    let (disp, dtor_rva, through) = match read.kind {
        UnwindFuncletKind::TailToDtor { object_disp, dtor_rva, .. } => {
            (object_disp, dtor_rva, false)
        }
        UnwindFuncletKind::TailToDtorByPointer { pointer_disp, dtor_rva, .. } => {
            (pointer_disp, dtor_rva, true)
        }
        _ => return Err(R::UnwindBody { funclet }),
    };
    if !image.pe().is_some_and(|pe| pe.is_code_rva(dtor_rva)) {
        return Err(R::DtorNotCode { dtor_rva });
    }
    let at = place(states.ok_or(R::StatesUnproven)?, disp)?;
    let dtor = image.base() + u64::from(dtor_rva);
    Ok(if through {
        OnUnwind::DestroyThrough { disp, frame: at, dtor }
    } else {
        OnUnwind::Destroy { disp, frame: at, dtor }
    })
}

/// `[ebp+disp]` of the funclet, relative to `ESP` at entry, if the function's
/// `EBP` is the funclet's and the word lies in the frame.
fn place(states: &EhStates, disp: i32) -> Result<i32, UnwindRefusal> {
    if states.place.base != RecordBase::Ebp {
        return Err(R::NoFramePointer);
    }
    if states.place.next_disp != -RECORD_SIZE {
        return Err(R::FramePointerOffset { next_disp: states.place.next_disp });
    }
    let low = states.stack_low.ok_or(R::StackUnknown)?;
    let at = states
        .record
        .checked_add(RECORD_SIZE)
        .and_then(|ebp| ebp.checked_add(disp))
        .ok_or(R::OutsideFrame { disp })?;
    let local = at >= low && at.checked_add(4).is_some_and(|end| end <= states.record);
    // Above the return address (at 0..4): the incoming arguments.
    let argument = at >= 4;
    if local || argument { Ok(at) } else { Err(R::OutsideFrame { disp }) }
}
