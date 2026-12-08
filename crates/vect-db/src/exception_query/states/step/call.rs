//! Calls: a frame helper (rdex `FrameHelper` effects), an alloca probe, or an
//! ordinary callee.
//!
//! An ordinary callee clobbers `EAX`, `ECX`, `EDX` and, when the image
//! shows it (`Env::clobbers`: an in-image callee whose summary writes them or
//! is not complete, as `__aulldvrm` returning in `EBX:ECX`), the
//! non-volatile registers too. Its stack purge is applied only when known
//! from its own `ret N` or its import's declared name.

use iced_x86::{Instruction, OpKind};
use rdex::facts::{FrameEffect, FrameEntry, FrameHandler, RecordBase};

use super::super::machine::{EBP, ESP, Machine, Phase, Val};
use super::{Ctx, Found, Proof, R, RegistrationFault, RegistrationForm, registered};

pub(super) fn call(
    ctx: &Ctx<'_>,
    found: &mut Found,
    m: &mut Machine,
    i: &Instruction,
) -> Proof<()> {
    let pc = i.ip();
    let target = (i.op0_kind() == OpKind::NearBranch32).then(|| i.near_branch_target());
    match target.and_then(|t| (ctx.env.helper)(t).map(|e| (t, e))) {
        Some((t, FrameEffect::Enter(e))) => {
            if m.phase != Phase::Pre {
                return Err(R::HelperOutOfPlace { pc });
            }
            return enter(ctx, found, m, pc, t, &e);
        }
        Some((_, FrameEffect::Leave { restored, clobbered, .. })) => {
            let Phase::Registered(_) = m.phase else {
                return Err(R::HelperOutOfPlace { pc });
            };
            // The helper reads the record through `EBP`: it must be the
            // frame pointer of this record.
            // A helper's place is from `EBP`; from entry `ESP` it is no helper's.
            let vfp = found
                .record
                .filter(|_| ctx.place.base == RecordBase::Ebp)
                .map(|rec| rec - ctx.place.next_disp);
            if m.get(EBP).frame().is_none() || m.get(EBP).frame() != vfp {
                return Err(R::MissingRestore { pc });
            }
            m.phase = Phase::Unregistered;
            found.unregistrations.insert(pc);
            let esp = m.get(EBP).frame().map_or(Val::StackAny, |e| Val::Frame(e + 4));
            m.set(ESP, esp);
            m.set(EBP, Val::Unknown);
            for (n, _) in restored {
                m.set(usize::from(n & 7), Val::Unknown);
            }
            clobber(m, clobbered.0);
            return Ok(());
        }
        _ => {}
    }
    if target.is_some_and(|t| (ctx.env.probe)(t)) {
        // `_chkstk`, `_alloca_probe_16`: ESP moves by EAX (aligned); the
        // scratch registers are not kept.
        m.set(ESP, Val::StackAny);
        clobber(m, 0b111);
        return Ok(());
    }
    if m.phase == Phase::Pre {
        return Err(R::CallBeforeRegistration { pc });
    }
    match (ctx.env.purge)(pc) {
        Some(p) => m.bump_esp(i32::try_from(p).unwrap_or(i32::MAX)),
        None => m.set(ESP, Val::StackAny),
    }
    clobber(m, 0b111 | u16::from((ctx.env.clobbers)(target)));
    Ok(())
}

/// Forget the registers of `set` (bit = encoding number), not `ESP`.
fn clobber(m: &mut Machine, set: u16) {
    for n in 0..8 {
        if set & (1 << n) != 0 && n != ESP {
            m.set(n, Val::Unknown);
        }
    }
}

/// A frame helper sets the frame up (`__EH_prolog3`): its rdex effect.
fn enter(
    ctx: &Ctx<'_>,
    found: &mut Found,
    m: &mut Machine,
    pc: u64,
    helper: u64,
    e: &FrameEntry,
) -> Proof<()> {
    let fault = |fault| R::BadRegistration { pc, fault };
    let s = m.esp().ok_or(fault(RegistrationFault::StackUnknown))?;
    if ctx.place.base != RecordBase::Ebp || e.record != ctx.place.next_disp {
        return Err(R::LayoutMismatch { pc });
    }
    let arg = |k: u8| m.words.get(&(s + 4 * i32::from(k))).copied();
    let want = Val::Const(ctx.handler_va as u32);
    let handler = match e.handler {
        FrameHandler::Register(n) => m.get(usize::from(n & 7)),
        FrameHandler::Argument(k) => arg(k).unwrap_or(Val::Unknown),
        FrameHandler::Function { rva } => Val::Const((ctx.image.base() + u64::from(rva)) as u32),
        _ => Val::Unknown,
    };
    if handler != want {
        return Err(fault(RegistrationFault::Handler));
    }
    let ebp = s + e.ebp;
    let esp = match e.locals {
        None => Val::Frame(s + e.esp),
        Some(k) => match arg(k) {
            Some(Val::Const(n)) => {
                i32::try_from(n).ok().map_or(Val::StackAny, |n| Val::Frame(s + e.esp - n))
            }
            _ => Val::StackAny,
        },
    };
    clobber(m, e.clobbered.0);
    m.set(EBP, Val::Frame(ebp));
    m.set(ESP, esp);
    registered(ctx, found, m, pc, ebp + e.record, RegistrationForm::Helper { helper })
}
