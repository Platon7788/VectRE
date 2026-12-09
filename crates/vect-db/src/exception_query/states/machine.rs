//! The abstract machine of the state proof: what each register holds, the
//! record's phase and, before registration, the stack words written.

use std::collections::BTreeMap;

use iced_x86::Register;

use super::{EhRefusal, Proof};

/// What a 32-bit register holds.
///
/// Stack addresses keep what is known of them: an exact offset
/// ([`Val::Frame`]), a constant part plus an unknown index
/// ([`Val::FrameIndexed`]) or nothing ([`Val::StackAny`]). A value never
/// silently stops being a stack address: losing the offset gives
/// `StackAny`, not `Unknown`. Values that must not reach ordinary code are
/// tainted the same way at joins (`ChainAny`, `Teb`, `RecordPtr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Val {
    /// Not a stack address, the head, the TEB or a chain value.
    Unknown,
    Const(u32),
    /// `ESP` at entry plus this.
    Frame(i32),
    /// `ESP` at entry plus this, plus an unknown index (`lea eax,
    /// [ebp+ecx*4-50h]`).
    FrameIndexed(i32),
    /// Some stack address, offset unknown.
    StackAny,
    /// The thread's exception-list head read before registration.
    OldHead,
    /// The record's `next`, loaded by the instruction at this address.
    Next(u64),
    /// A chain value of more than one origin (a join).
    ChainAny,
    /// The TEB's own address (`fs:[18h]`) or something derived from it.
    Teb,
    /// An address inside the registered record, left in a register by the
    /// registration (`lea eax, [ebp-0Ch]; mov fs:[0], eax`).
    RecordPtr,
}

impl Val {
    pub(super) fn frame(self) -> Option<i32> {
        match self {
            Self::Frame(o) => Some(o),
            _ => None,
        }
    }

    pub(super) fn chain(self) -> bool {
        matches!(self, Self::OldHead | Self::Next(_) | Self::ChainAny)
    }

    /// Any stack address, exact or not.
    pub(super) fn stack(self) -> bool {
        matches!(self, Self::Frame(_) | Self::FrameIndexed(_) | Self::StackAny)
    }

    /// The value of an operation on `self` whose result is not tracked: it
    /// keeps the taint of its inputs.
    pub(super) fn derived(self) -> Self {
        match self {
            v if v.chain() => Self::ChainAny,
            v if v.stack() => Self::StackAny,
            Self::Teb => Self::Teb,
            Self::RecordPtr => Self::RecordPtr,
            _ => Self::Unknown,
        }
    }

    /// Both paths in one value, keeping every taint.
    pub(super) fn join(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        let any = |f: fn(Self) -> bool| f(self) || f(other);
        if any(Self::chain) {
            Self::ChainAny
        } else if any(|v| v == Self::RecordPtr) {
            Self::RecordPtr
        } else if any(|v| v == Self::Teb) {
            Self::Teb
        } else if any(Self::stack) {
            Self::StackAny
        } else {
            Self::Unknown
        }
    }
}

/// The EH state while registered: one value, or two paths that joined with
/// different values (a lattice of height two: a merged state stays merged
/// until a whole 4-byte store of the state word).
///
/// A merged state is sound only because the runtime reads the state word
/// only when an exception passes through the frame, at a throw point: with
/// synchronous EH (`/EHs`, the frame's `FuncInfo` flags) only a call, else
/// any instruction that can fault (`step::may_raise`). So a merged state
/// refuses at such an instruction, at any read of the state word and at any
/// write of it but a whole 4-byte store ([`super::EhRefusal::StateConflict`]
/// at that instruction), and nowhere else: restoring the head ends it, a
/// return while registered is refused anyway, and it flows on through the
/// fixpoint like any value (a jump into a loop that later calls refuses at
/// that call).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Known(i32),
    /// The first two states that met (kept for the refusal).
    Merged {
        a: i32,
        b: i32,
    },
}

impl State {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (a, b) if a == b => a,
            (Self::Known(a), Self::Known(b)) => Self::Merged { a: a.min(b), b: a.max(b) },
            (m @ Self::Merged { .. }, _) | (_, m @ Self::Merged { .. }) => m,
        }
    }
}

/// Where the record stands on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Not registered yet.
    Pre,
    /// Registered, with the current state.
    Registered(State),
    /// The head is restored.
    Unregistered,
}

/// The machine before one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Machine {
    pub phase: Phase,
    regs: [Val; 8],
    /// Before registration: stack words by offset from `ESP` at entry.
    pub words: BTreeMap<i32, Val>,
}

pub(super) const ECX: usize = 1;
pub(super) const ESP: usize = 4;
pub(super) const EBP: usize = 5;
pub(super) const ESI: usize = 6;
pub(super) const EDI: usize = 7;

/// The index of a general register in encoding order, by its full form.
pub(super) fn gpr(r: Register) -> Option<usize> {
    match r.full_register32() {
        Register::EAX => Some(0),
        Register::ECX => Some(1),
        Register::EDX => Some(2),
        Register::EBX => Some(3),
        Register::ESP => Some(4),
        Register::EBP => Some(5),
        Register::ESI => Some(6),
        Register::EDI => Some(7),
        _ => None,
    }
}

impl Machine {
    pub(super) fn entry() -> Self {
        let mut regs = [Val::Unknown; 8];
        regs[ESP] = Val::Frame(0);
        Self { phase: Phase::Pre, regs, words: BTreeMap::new() }
    }

    pub(super) fn get(&self, n: usize) -> Val {
        self.regs[n]
    }

    /// Set a register. `ESP` is always a stack address.
    pub(super) fn set(&mut self, n: usize, v: Val) {
        self.regs[n] = if n == ESP && !v.stack() { Val::StackAny } else { v };
    }

    /// The value of a register operand. A partial register of a value
    /// keeps its taint.
    pub(super) fn reg(&self, r: Register) -> Val {
        match gpr(r) {
            Some(n) if r.size() == 4 => self.regs[n],
            Some(n) => self.regs[n].derived(),
            None => Val::Unknown,
        }
    }

    pub(super) fn esp(&self) -> Option<i32> {
        self.regs[ESP].frame()
    }

    /// Move `ESP` by `delta` when it is known.
    pub(super) fn bump_esp(&mut self, delta: i32) {
        self.regs[ESP] = match self.regs[ESP] {
            Val::Frame(o) => o.checked_add(delta).map_or(Val::StackAny, Val::Frame),
            _ => Val::StackAny,
        };
    }

    /// Replace every register value that `f` picks (not `ESP`).
    pub(super) fn retag(&mut self, f: impl Fn(Val) -> Option<Val>) {
        for n in (0..8).filter(|&n| n != ESP) {
            if let Some(v) = f(self.regs[n]) {
                self.regs[n] = v;
            }
        }
    }

    /// Both paths in one machine. States must agree.
    pub(super) fn join(&self, other: &Self, pc: u64) -> Proof<Self> {
        let phase = match (self.phase, other.phase) {
            (a, b) if a == b => a,
            (Phase::Registered(a), Phase::Registered(b)) => Phase::Registered(a.join(b)),
            _ => return Err(EhRefusal::PhaseConflict { pc }),
        };
        let mut regs = self.regs;
        for (r, o) in regs.iter_mut().zip(other.regs) {
            *r = r.join(o);
        }
        let words = self
            .words
            .iter()
            .filter(|&(k, v)| other.words.get(k) == Some(v))
            .map(|(&k, &v)| (k, v))
            .collect();
        Ok(Self { phase, regs, words })
    }
}
