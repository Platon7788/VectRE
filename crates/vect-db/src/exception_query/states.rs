//! EH-FLOW E2: the proven EH state at every potential throw point of an x86
//! C++ EH function.
//!
//! **Level.** Decoded machine instructions over the function's CFG, the
//! level of the inline cleanup certificate. The facts proved are about
//! machine words that the EH runtime reads (the state word, the record, the
//! `FS:[0]` head), and the lifted IRs do not keep them: Low/SSA see the
//! state store as a dead store (no normal path reads it), and High prints
//! the head as `__vect_fs_base`. Every refusal names one instruction.
//!
//! **What is proved.** A forward dataflow over the CFG, in reverse
//! postorder, with an abstract machine ([`machine`]): each 32-bit register
//! is a constant, an exact frame address (relative to `ESP` at entry), a
//! frame address plus an unknown index, some stack address, the old head,
//! the saved `next`, the TEB, the record's address or unknown. On every path
//! from the entry:
//!
//! - the record is registered (`FS:[0]` = its address) before the first call
//!   (an alloca probe apart), by the inline prologue or by a frame helper
//!   (`__EH_prolog`, `__EH_prolog3`, `__EH_prolog3_catch`; rdex
//!   `FrameHelper` effects), with `next` = old head, `handler` = the frame's
//!   handler, `state` = -1;
//! - while registered, the state word is written only with immediates (`mov`
//!   of an immediate or of a register proven to hold one constant, or
//!   `and`/`or` whose result follows from the proven state), never read;
//!   `next` and `handler` are neither read nor written, except one load of
//!   `next` that only restores `FS:[0]`; no address inside the record is
//!   computed or passed on (`push esp` at the record included); string
//!   operations on the stack have a constant count and are checked over
//!   their whole range; no write goes through a stack address of unknown
//!   offset, and explicit `ESP` accesses resolve to known offsets;
//! - `FS` is written only by the registration and the restore, the head is
//!   not read while registered, and nothing is accessed through the TEB's
//!   own address (`fs:[18h]`);
//! - states agree at every join (no widening);
//! - every exit restores `FS:[0]` from the saved `next` (inline, or by a
//!   frame helper's leave effect with `EBP` at this record's frame) or is a
//!   call the noreturn model proves noreturn. A direct branch whose target is
//!   not a CFG successor is an exit; every `ret` after the restore sees `ESP`
//!   exactly at its entry value.
//!
//! **The record's place and the prologue's form** are rdex facts
//! (`X86CxxFrame::prolog`, E.3/E.6, read with the image's measured CRT
//! helpers): the record's words by displacement from `EBP`, or from `ESP` at
//! entry for a frame without a frame pointer, and whether the function's own
//! code or which helper builds it. A place that rdex did not measure is a
//! refusal ([`EhRefusal::RecordPlaceUnknown`]); the registration the proof
//! finds must be of the fact's form, at the fact's place.
//!
//! **Scope.** [`EhStates::state_at`] covers the code reachable from the
//! function's entry. Catch funclets and catch continuations that only the EH
//! runtime enters are not in the CFG and are not covered: a function with
//! try blocks is not complete on this proof alone (E3/E4).
//!
//! **Assumptions, said here once.** A memory access through a pointer that
//! is not a stack address, and an indexed stack access whose constant part
//! lies below the record or among the arguments, stay inside the object
//! their address came from (C++ object bounds). Reads through a stack
//! address of unknown offset are allowed. `push`/`pop`/`call` with an
//! unknown `ESP` touch only the stack below the record. A callee keeps
//! `EBX`, `ESI`, `EDI` and `EBP` unless it is in the image and its summary
//! writes them or is not complete; imports and indirect callees follow the
//! ABI. Callee purges come from the callee's own `ret N` or its import's
//! declared name, never from a neighbour module's export name. A frame
//! helper's enter effect starts at state -1, and its leave effect restores
//! the head from `next`: rdex reports the effect, not those two words.
//!
//! The EH flags are not known yet (rdex E.1), so every instruction is a
//! throw point, as under `/EHa`.

mod bookkeeping;
mod flow;
mod machine;
mod step;

use std::collections::{BTreeMap, BTreeSet};

use rdex::facts::{FrameEffect, PrologForm, RecordGap, TargetGap, X86CxxFrame};
use vect_image::Image;

pub use bookkeeping::{BookkeepingGap, RecordDisjoint};
pub(super) use flow::prove;
pub use rdex::facts::RecordPlace;
use vect_decomp::c_print::CBookkeeping;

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

/// The record's size: `EHRegistrationNode`'s three words. A place whose
/// words are not those three in a row is refused ([`flow::prove`]).
pub(super) const RECORD_SIZE: i32 = 12;

/// The word of the record at `offset` from its start, if any.
pub(super) fn slot(place: &RecordPlace, offset: i32) -> Option<Slot> {
    let at = offset.checked_add(place.next_disp)?;
    [
        (place.next_disp, Slot::Next),
        (place.handler_disp, Slot::Handler),
        (place.state_disp, Slot::State),
    ]
    .into_iter()
    .find_map(|(disp, slot)| (disp..disp + 4).contains(&at).then_some(slot))
}

/// The offset of the word at displacement `disp` from the record's start.
pub(super) fn in_record(place: &RecordPlace, disp: i32) -> i32 {
    disp - place.next_disp
}

/// How a frame is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationForm {
    /// `push -1; push handler; push fs:[0]; mov fs:[0], esp` and its orders.
    Inline,
    /// A call of a frame helper with an enter effect (`__EH_prolog`,
    /// `__EH_prolog3`, `__EH_prolog3_catch`).
    Helper {
        /// The helper's entry.
        helper: u64,
    },
}

/// Which instructions can throw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThrowPoints {
    /// Every instruction (`/EHa`, or flags not known).
    EveryInstruction,
}

/// The proven EH state of an x86 C++ EH function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EhStates {
    /// Where the record lies relative to its base, `EBP` or `ESP` at entry
    /// (the rdex fact).
    pub place: RecordPlace,
    /// The record's address relative to `ESP` at entry.
    pub record: i32,
    /// How the frame is set up.
    pub form: RegistrationForm,
    /// Which instructions [`Self::state_at`] covers.
    pub throw_points: ThrowPoints,
    /// The state before each instruction executed while the record is
    /// registered, for the code reachable from the entry only: catch
    /// funclets and continuations entered by the EH runtime are not here.
    /// Every call site is among them.
    pub state_at: BTreeMap<u64, i32>,
    /// Registered instructions reached by paths that joined with different
    /// states, before a whole store of the state word or the head's restore
    /// (`machine::State::Merged`): no state is claimed for them, and none is
    /// a throw point (a call, or under `/EHa` an instruction that can fault,
    /// is refused there: `StateConflict`). Not in [`Self::state_at`].
    pub merged: BTreeSet<u64>,
    /// The calls made while registered, with their state.
    pub calls: BTreeMap<u64, i32>,
    /// The instructions that register the record (`mov fs:[0], …` or the
    /// helper call).
    pub registrations: BTreeSet<u64>,
    /// The instructions that restore the head (`mov fs:[0], …` or the
    /// helper call).
    pub unregistrations: BTreeSet<u64>,
    /// Calls the noreturn model proves noreturn that end a path while
    /// registered.
    pub noreturn_exits: BTreeSet<u64>,
    /// The lowest `ESP` (relative to `ESP` at entry) known before an
    /// instruction executed while registered: the stack down to it is
    /// allocated while the record can be used (an /O2 prologue allocates its
    /// locals after it registers). `None` when `ESP` is known at none.
    pub stack_low: Option<i32>,
    /// EH-FLOW E4b: every instruction of the frame's bookkeeping, by its
    /// access, for the C to hide: the inline registration (the head read,
    /// the three words written, the publish), each restore of the head with
    /// its load of `next`, and each state store. A gap when one of them is
    /// not a plain access the C can match (it then hides none).
    pub bookkeeping: Result<Vec<CBookkeeping>, BookkeepingGap>,
    /// EH-FLOW E4b: the instructions of the code reachable from the entry
    /// none of whose memory accesses can touch the record, in any phase,
    /// with the ground ([`RecordDisjoint`]); the rest are not claimed.
    pub disjoint: BTreeMap<u64, RecordDisjoint>,
    /// The instructions where a value that may point into the record left
    /// the tracked registers; with any, [`Self::disjoint`] holds no
    /// [`RecordDisjoint::NonStack`].
    pub escapes: BTreeSet<u64>,
}

/// What a registration lacked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationFault {
    /// The published address is not a known frame address.
    NotFrame,
    /// The record's `next` is not the old head.
    Next,
    /// The record's handler is not the frame's.
    Handler,
    /// The record's initial state is not -1.
    InitialState,
    /// `ESP` before the helper call is not known.
    StackUnknown,
    /// A second registration at another place, or after a restore.
    Again,
}

/// Why the state proof refused a function. Each names the instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EhRefusal {
    /// rdex could not read the frame's metadata.
    Unreadable,
    /// The handler's thunk does not go to the C++ frame handler (rdex
    /// `handler_target`, E.4): `gap` says why it is not known, `None` when it
    /// is known to be something else.
    HandlerNotCxx { gap: Option<TargetGap> },
    /// The `FuncInfo` magic is not one of `EH_MAGIC_NUMBER1..3`.
    UnknownMagic { magic: u32 },
    /// An instruction of the CFG cannot be decoded, or lies outside code.
    Undecodable { pc: u64 },
    /// More than the instruction budget.
    TooLarge,
    /// No path registers the record.
    NeverRegistered,
    /// A call before the record is registered.
    CallBeforeRegistration { pc: u64 },
    /// The registration does not publish the expected record.
    BadRegistration { pc: u64, fault: RegistrationFault },
    /// rdex did not measure where the record is (`RecordAt::Unknown`).
    RecordPlaceUnknown { reason: RecordGap },
    /// The registration is not of the prologue form rdex reports, or not at
    /// its place (`pc` is the function's entry when the place itself is not
    /// three words in a row).
    LayoutMismatch { pc: u64 },
    /// A frame helper where its effect does not fit (leave before enter).
    HelperOutOfPlace { pc: u64 },
    /// An access to `FS` other than the registration and the restore.
    HeadAccess { pc: u64 },
    /// The state word is written from a register not proven to hold one
    /// constant.
    StateFromRegister { pc: u64 },
    /// The state word is written with a value that is not a known constant.
    StateNotConstant { pc: u64 },
    /// A state store names a state outside the unwind map.
    StateOutOfRange { pc: u64, state: i32 },
    /// A word of the record is read.
    SlotRead { pc: u64, slot: Slot },
    /// `next` or `handler` is written.
    SlotWrite { pc: u64, slot: Slot },
    /// An address inside the record is computed.
    SlotEscape { pc: u64 },
    /// The old head or the saved `next` reaches ordinary code.
    ChainValueUse { pc: u64 },
    /// A stack access whose address is not a known frame offset.
    UnresolvedStackAccess { pc: u64 },
    /// Paths joined with different states `a` and `b`, and the merged state
    /// reaches `pc`: a throw point (a call; under `/EHa` also an instruction
    /// that can fault), or a touch of the state word other than a whole
    /// 4-byte store.
    StateConflict { pc: u64, a: i32, b: i32 },
    /// A registered path joins one that is not.
    PhaseConflict { pc: u64 },
    /// A path leaves the function (a return, a branch to a target outside the
    /// CFG, a call that may return to code outside it), releases the frame
    /// (`ESP` above the record) or calls the leave helper with another
    /// frame, while the record is registered.
    MissingRestore { pc: u64 },
    /// A `rep` string operation on the stack without a constant `ECX`.
    UnboundedStringOp { pc: u64 },
    /// `std`: string operations would run downwards.
    DirectionFlag { pc: u64 },
    /// A `ret` after the restore where `ESP` is not exactly its entry value.
    StackMismatch { pc: u64 },
    /// A path ends in something other than a return, a jump out or a
    /// noreturn call while registered (unresolved jump, trap).
    UnknownExit { pc: u64 },
}

impl EhRefusal {
    /// The reason's name, without its address.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Unreadable => "Unreadable",
            Self::HandlerNotCxx { .. } => "HandlerNotCxx",
            Self::UnknownMagic { .. } => "UnknownMagic",
            Self::Undecodable { .. } => "Undecodable",
            Self::TooLarge => "TooLarge",
            Self::NeverRegistered => "NeverRegistered",
            Self::CallBeforeRegistration { .. } => "CallBeforeRegistration",
            Self::BadRegistration { .. } => "BadRegistration",
            Self::RecordPlaceUnknown { .. } => "RecordPlaceUnknown",
            Self::LayoutMismatch { .. } => "LayoutMismatch",
            Self::HelperOutOfPlace { .. } => "HelperOutOfPlace",
            Self::HeadAccess { .. } => "HeadAccess",
            Self::StateFromRegister { .. } => "StateFromRegister",
            Self::StateNotConstant { .. } => "StateNotConstant",
            Self::StateOutOfRange { .. } => "StateOutOfRange",
            Self::SlotRead { .. } => "SlotRead",
            Self::SlotWrite { .. } => "SlotWrite",
            Self::SlotEscape { .. } => "SlotEscape",
            Self::ChainValueUse { .. } => "ChainValueUse",
            Self::UnresolvedStackAccess { .. } => "UnresolvedStackAccess",
            Self::StateConflict { .. } => "StateConflict",
            Self::PhaseConflict { .. } => "PhaseConflict",
            Self::MissingRestore { .. } => "MissingRestore",
            Self::UnboundedStringOp { .. } => "UnboundedStringOp",
            Self::DirectionFlag { .. } => "DirectionFlag",
            Self::StackMismatch { .. } => "StackMismatch",
            Self::UnknownExit { .. } => "UnknownExit",
        }
    }
}

/// What the proof asks of the rest of the image.
pub(super) struct Env<'a> {
    /// The frame helper effect of a call target, if it is one.
    pub helper: &'a dyn Fn(u64) -> Option<FrameEffect>,
    /// The bytes a call's callee takes off the stack, when known.
    pub purge: &'a dyn Fn(u64) -> Option<u32>,
    /// How a call target shifts `ESP`, if it is an alloca probe rdex
    /// certified (`CrtHelperKind::AllocaProbe`: down by exactly the
    /// register; `AllocaProbeAligned`: then down to the alignment).
    pub probe: &'a dyn Fn(u64) -> Option<vect_analysis::SpShift>,
    /// Whether the call at this address is proven noreturn.
    pub noreturn: &'a dyn Fn(u64) -> bool,
    /// The non-volatile registers (bit = encoding number) a callee may
    /// change against the ABI; the argument is the direct target, if any.
    pub clobbers: &'a dyn Fn(Option<u64>) -> u8,
}

/// Facts of the function every step reads.
pub(super) struct Ctx<'a> {
    pub image: &'a Image,
    pub frame: &'a X86CxxFrame,
    pub env: &'a Env<'a>,
    pub place: RecordPlace,
    /// The prologue's form, from the fact.
    pub form: PrologForm,
    pub handler_va: u64,
}

/// What the steps found out about the function as a whole.
#[derive(Default)]
pub(super) struct Found {
    pub record: Option<i32>,
    pub form: Option<RegistrationForm>,
    pub registrations: BTreeSet<u64>,
    pub unregistrations: BTreeSet<u64>,
    /// Where the bookkeeping is; read from the final pass only, never a
    /// reason to refuse.
    pub trace: bookkeeping::Trace,
}

pub(super) type Proof<T> = Result<T, EhRefusal>;
