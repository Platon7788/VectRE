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
//!
//! rdex E.10 (FACTS 51): a funclet that tail-calls with `ecx` from the
//! frame, hands a pointer to one function (`Delete`), does either only when
//! a flag's bits are set, or makes one call and returns, is an exact action
//! too. Its target is named by address (and, outside the image, by the
//! neighbour export at it); what the target is (a destructor, `operator
//! delete`) is not claimed.

use rdex::facts::{
    CallEnd, FrameThis, FuncletArg, FuncletTarget, FuncletThis, RecordBase, UnwindAction,
    UnwindFuncletKind, X86CxxFrame,
};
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// A tail call with `ecx` = `this` (rdex `TailCall`).
    Call { this: UnwindThis, target: UnwindTarget },
    /// The pointer at `[ebp+disp]` (and `size`, pushed first) handed to
    /// `target`, the arguments popped by the funclet (rdex `Delete`).
    Delete { disp: i32, frame: i32, size: Option<u32>, target: UnwindTarget },
    /// When the bits `mask` of the word at `[ebp+flag_disp]` are set: clear
    /// them, then the tail call (rdex `ConditionalTailCall`).
    ConditionalCall {
        flag_disp: i32,
        flag_frame: i32,
        mask: u32,
        this: UnwindThis,
        target: UnwindTarget,
    },
    /// One call, then `ret` (rdex `CallThenReturn`).
    CallThenReturn { target: UnwindTarget },
    /// A call with its arguments (C order: the first is the last pushed)
    /// and `ecx`, the arguments popped by the funclet after it, or a jump
    /// with none (rdex E.11 `Call`).
    CallWith { this: Option<UnwindCallThis>, args: Vec<UnwindArg>, target: UnwindTarget },
}

/// What an unwind call passes in `ecx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnwindCallThis {
    /// From the frame.
    Frame(UnwindThis),
    /// A constant (not claimed to be an address).
    Imm(u32),
}

/// An argument an unwind funclet pushes; frame words are `[ebp+disp]`, and
/// `frame` the word relative to `ESP` at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnwindArg {
    /// A constant (not claimed to be an address).
    Imm(u32),
    /// The word at `[ebp+disp]`.
    FrameWord { disp: i32, frame: i32 },
    /// The address `ebp+disp`.
    FrameAddress { disp: i32, frame: i32 },
    /// The word at `[ebp+disp]` plus `offset`.
    FrameWordPlus { disp: i32, frame: i32, offset: i32 },
    /// The word at this address.
    GlobalWord(u64),
}

impl OnUnwind {
    /// The variant's name, for counts.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Nothing => "Nothing",
            Self::Destroy { .. } => "Destroy",
            Self::DestroyThrough { .. } => "DestroyThrough",
            Self::Call { .. } => "Call",
            Self::Delete { .. } => "Delete",
            Self::ConditionalCall { .. } => "ConditionalCall",
            Self::CallThenReturn { .. } => "CallThenReturn",
            Self::CallWith { .. } => "CallWith",
        }
    }
}

/// What a funclet passes in `ecx`; `frame` is the word relative to `ESP` at
/// entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnwindThis {
    /// `lea ecx, [ebp+disp]`: the object there.
    At { disp: i32, frame: i32 },
    /// `mov ecx, [ebp+disp]`: the pointer there.
    ByPointer { disp: i32, frame: i32 },
    /// `mov ecx, [ebp+disp]; add ecx, offset`: a member of what it points at.
    Member { disp: i32, frame: i32, offset: i32 },
}

/// Where a funclet's call or jump leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindTarget {
    /// The address.
    pub va: u64,
    /// Outside the image: `module!export` when a neighbour module of the
    /// dump exports the address (or a stub there lands on such an export).
    pub name: Option<String>,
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
    /// A call's or jump's target in the image is not in its code.
    TargetNotCode { target_rva: u32 },
    /// The funclet pops another number of words after its call than it
    /// pushed: whether the callee pops is not seen (rdex `CallEnd`).
    PopMismatch { popped: u8, args: usize },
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
            Self::TargetNotCode { .. } => "TargetNotCode",
            Self::PopMismatch { .. } => "PopMismatch",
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
        ref other => return called(image, states, funclet, other),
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

/// The E.10 kinds: a call or jump to a target, with what it is handed.
fn called(
    image: &Image,
    states: Option<&EhStates>,
    funclet: u64,
    kind: &UnwindFuncletKind,
) -> Result<OnUnwind, UnwindRefusal> {
    let states = || states.ok_or(R::StatesUnproven);
    Ok(match *kind {
        UnwindFuncletKind::TailCall { this, target, .. } => {
            let target = callee(image, target)?;
            OnUnwind::Call { this: this_of(states()?, this, funclet)?, target }
        }
        UnwindFuncletKind::Delete { pointer_disp, size, target, .. } => {
            let target = callee(image, target)?;
            let frame = place(states()?, pointer_disp)?;
            OnUnwind::Delete { disp: pointer_disp, frame, size, target }
        }
        UnwindFuncletKind::ConditionalTailCall { flag_disp, mask, this, target, .. } => {
            let target = callee(image, target)?;
            let flag_frame = place(states()?, flag_disp)?;
            let this = this_of(states()?, this, funclet)?;
            OnUnwind::ConditionalCall { flag_disp, flag_frame, mask, this, target }
        }
        UnwindFuncletKind::CallThenReturn { target, .. } => {
            OnUnwind::CallThenReturn { target: callee(image, target)? }
        }
        UnwindFuncletKind::Call { this, ref args, target, ends, .. } => {
            match ends {
                CallEnd::TailJump if args.is_empty() => {}
                CallEnd::Return { popped, .. } if usize::from(popped) == args.len() => {}
                CallEnd::Return { popped, .. } => {
                    return Err(R::PopMismatch { popped, args: args.len() });
                }
                _ => return Err(R::UnwindBody { funclet }),
            }
            let target = callee(image, target)?;
            let this = match this {
                None => None,
                Some(FuncletThis::Frame(t)) => {
                    Some(UnwindCallThis::Frame(this_of(states()?, t, funclet)?))
                }
                Some(FuncletThis::Imm(k)) => Some(UnwindCallThis::Imm(k)),
                Some(_) => return Err(R::UnwindBody { funclet }),
            };
            let at = |disp| place(states()?, disp);
            let args =
                args.iter().map(|&a| arg_of(a, &at, funclet)).collect::<Result<Vec<_>, _>>()?;
            OnUnwind::CallWith { this, args, target }
        }
        _ => return Err(R::UnwindBody { funclet }),
    })
}

/// `ecx` of a funclet, its word placed in the frame.
fn this_of(states: &EhStates, this: FrameThis, funclet: u64) -> Result<UnwindThis, UnwindRefusal> {
    Ok(match this {
        FrameThis::At { object_disp: disp, .. } => {
            UnwindThis::At { disp, frame: place(states, disp)? }
        }
        FrameThis::ByPointer { pointer_disp: disp, .. } => {
            UnwindThis::ByPointer { disp, frame: place(states, disp)? }
        }
        FrameThis::Member { pointer_disp: disp, offset, .. } => {
            UnwindThis::Member { disp, frame: place(states, disp)?, offset }
        }
        _ => return Err(R::UnwindBody { funclet }),
    })
}

/// A target in the image's code, or outside the image (named when a
/// neighbour exports it).
fn callee(image: &Image, target: FuncletTarget) -> Result<UnwindTarget, UnwindRefusal> {
    match target {
        FuncletTarget::Rva(rva) => {
            if !image.pe().is_some_and(|pe| pe.is_code_rva(rva)) {
                return Err(R::TargetNotCode { target_rva: rva });
            }
            Ok(UnwindTarget { va: image.base() + u64::from(rva), name: None })
        }
        FuncletTarget::Outside(va) => Ok(UnwindTarget { va, name: export_name(image, va) }),
        _ => Err(R::TargetNotCode { target_rva: u32::MAX }),
    }
}

/// `module!export` at `va` among the image's neighbours, through a stub
/// outside every module when one lands there.
fn export_name(image: &Image, va: u64) -> Option<String> {
    let neighbours = image.neighbours();
    let at = neighbours.export_at(va).or_else(|| neighbours.export_at(neighbours.stub_at(va)?));
    let (module, export) = at?;
    Some(format!("{}!{}", module.name, export.names.first()?))
}

/// One pushed argument, its frame word placed in the frame (`at`).
fn arg_of(
    arg: FuncletArg,
    at: &dyn Fn(i32) -> Result<i32, UnwindRefusal>,
    funclet: u64,
) -> Result<UnwindArg, UnwindRefusal> {
    Ok(match arg {
        FuncletArg::Imm(k) => UnwindArg::Imm(k),
        FuncletArg::FrameWord { disp, .. } => UnwindArg::FrameWord { disp, frame: at(disp)? },
        FuncletArg::FrameAddress { disp, .. } => UnwindArg::FrameAddress { disp, frame: at(disp)? },
        FuncletArg::FrameWordPlus { disp, offset, .. } => {
            UnwindArg::FrameWordPlus { disp, frame: at(disp)?, offset }
        }
        FuncletArg::GlobalWord(va) => UnwindArg::GlobalWord(va),
        _ => return Err(R::UnwindBody { funclet }),
    })
}
