//! `FS` operands. Allowed: `mov r32, fs:[0]` and `push fs:[0]` before
//! registration, `mov fs:[0], r32` once as the registration and once as the
//! restore, `mov r32, fs:[18h]` (the TEB, tainted from then on), and reads of
//! other fixed TEB fields. Every other `FS` write, any `FS` operand with a
//! register in its address, and any read of the head while registered is
//! refused, in every phase.

use iced_x86::{Instruction, Mnemonic, OpAccess, OpKind, Register, UsedMemory};

use super::super::machine::{Machine, Phase, Val, gpr};
use super::{Ctx, Found, Proof, R};

/// The TEB's pointer to itself.
const TEB_SELF: u64 = 0x18;

/// What an instruction's `FS` operand does, applied after its other effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fs {
    None,
    /// `mov r32, fs:[0]` before registration.
    HeadLoad(usize),
    /// `push fs:[0]` before registration.
    HeadPush,
    /// `mov fs:[0], r32` before registration.
    Register(usize),
    /// `mov fs:[0], r32` with the saved `next`, while registered.
    Restore(usize),
    /// `mov r32, fs:[18h]`.
    TebLoad(usize),
    /// A read of another fixed TEB field: an ordinary value.
    Other,
}

impl Fs {
    /// The register the restore reads (a chain value it may use).
    pub(super) fn restore_source(self) -> Option<usize> {
        match self {
            Self::Restore(n) => Some(n),
            _ => None,
        }
    }
}

fn reg32(i: &Instruction, k: u32) -> Option<usize> {
    (i.op_kind(k) == OpKind::Register && i.op_register(k).size() == 4)
        .then(|| gpr(i.op_register(k)))
        .flatten()
}

pub(super) fn classify(m: &Machine, i: &Instruction, used: &[UsedMemory]) -> Proof<Fs> {
    let pc = i.ip();
    let mut fs = used.iter().filter(|u| u.segment() == Register::FS);
    let Some(u) = fs.next() else { return Ok(Fs::None) };
    if fs.next().is_some() || u.base() != Register::None || u.index() != Register::None {
        return Err(R::HeadAccess { pc });
    }
    let head = u.displacement() == 0 && u.memory_size().size() == 4;
    let mov = i.mnemonic() == Mnemonic::Mov && i.op_count() == 2;
    let write = !matches!(u.access(), OpAccess::Read | OpAccess::CondRead);
    if write {
        let src = (head && mov && i.op0_kind() == OpKind::Memory).then(|| reg32(i, 1)).flatten();
        return match (m.phase, src) {
            (Phase::Pre, Some(n)) => Ok(Fs::Register(n)),
            (Phase::Registered(_), Some(n)) if matches!(m.get(n), Val::Next(_)) => {
                Ok(Fs::Restore(n))
            }
            _ => Err(R::HeadAccess { pc }),
        };
    }
    let load = (mov && i.op1_kind() == OpKind::Memory).then(|| reg32(i, 0)).flatten();
    let push = i.mnemonic() == Mnemonic::Push && i.op0_kind() == OpKind::Memory;
    if head {
        return match (m.phase, load) {
            (Phase::Pre, Some(n)) => Ok(Fs::HeadLoad(n)),
            (Phase::Pre, None) if push => Ok(Fs::HeadPush),
            (Phase::Unregistered, _) => Ok(Fs::Other),
            _ => Err(R::HeadAccess { pc }),
        };
    }
    if u.displacement() == TEB_SELF {
        return load.map(Fs::TebLoad).ok_or(R::HeadAccess { pc });
    }
    Ok(Fs::Other)
}

/// Apply the `FS` effect after the instruction's other effects.
pub(super) fn apply(
    ctx: &Ctx<'_>,
    found: &mut Found,
    m: &mut Machine,
    before: &Machine,
    i: &Instruction,
    fs: Fs,
) -> Proof<()> {
    let pc = i.ip();
    match fs {
        Fs::None | Fs::Other => {}
        Fs::HeadLoad(n) => {
            m.set(n, Val::OldHead);
            found.trace.head_loads.insert(pc);
        }
        Fs::TebLoad(n) => m.set(n, Val::Teb),
        Fs::HeadPush => {
            found.trace.head_pushes.insert(pc);
            if let Some(sp) = before.esp() {
                m.words.insert(sp - 4, Val::OldHead);
            }
        }
        Fs::Register(n) => super::register(ctx, found, m, pc, before.get(n))?,
        Fs::Restore(_) => {
            m.phase = Phase::Unregistered;
            found.unregistrations.insert(pc);
            found.trace.restores.insert(pc);
        }
    }
    Ok(())
}
