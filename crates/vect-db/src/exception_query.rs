//! C++ EH facts for the common C view. No independent metadata decoder.

use std::ops::RangeInclusive;

use rdex::facts::{CatchHandler, Continuations, FrameEffect, HandlerTargetKind, X86CxxFrame};
use vect_decomp::c_print::{CCatch, CExceptionNotes, CResume, CTryBlock};

use crate::queries::{Function, cfg};
use crate::{Db, ImageInput};

mod inline_cleanup;
mod states;
mod summary;

pub use inline_cleanup::CleanupRefusal;
pub use states::{
    BookkeepingGap, EhRefusal, EhStates, RecordDisjoint, RecordPlace, RegistrationFault,
    RegistrationForm, Slot, ThrowPoints,
};
pub use summary::{
    CatchPartial, CatchVerdict, EhSummary, ExitKind, OnUnwind, UnwindArg, UnwindCallThis,
    UnwindRefusal, UnwindStep, UnwindTarget, UnwindThis, eh_summary,
};

const SHOW_TRY: usize = 8;
const SHOW_CATCH: usize = 8;
const SHOW_CONTINUATION: usize = 4;

/// `EH_MAGIC_NUMBER1..=EH_MAGIC_NUMBER3` (`ehdata.h`): the `FuncInfo`
/// versions whose fields are known.
const KNOWN_MAGIC: RangeInclusive<u32> = 0x1993_0520..=0x1993_0522;

/// rdex's x86 C++ EH frame of `f`, read in the image's context
/// ([`crate::crt_query::cxx_context`]): the record of a helper-built frame
/// placed by the measured CRT helpers (E.3), the handler's target named
/// through the imports (E.4), the catch clauses walked (E.5). `None` when
/// there is none to show: x64, a patched or reconstructed image, no frame.
/// `Some(Err(()))` when its metadata is unreadable.
fn frame_of(db: &dyn Db, img: ImageInput, f: Function<'_>) -> Option<Result<X86CxxFrame, ()>> {
    let image = img.parsed(db);
    let pe = image.pe()?;
    // Dump reconstruction and code-page edits do not describe the same PE
    // that rdex would scan here. Do not retain facts from an old observation.
    if pe.is_64_bit() || img.code_patched(db) {
        return None;
    }
    let rva = u32::try_from(f.entry(db).checked_sub(image.base())?).ok()?;
    if !pe.is_code_rva(rva) {
        return None;
    }
    let context = crate::crt_query::cxx_context(db, img).as_ref()?;
    let frame =
        context.with_dependent(|_, context| rdex::facts::x86_cxx_frame_in(pe, rva, context));
    let _ = crate::cancel::poll(db);
    match frame {
        Ok(Some(frame)) => Some(Ok(frame)),
        Ok(None) => None,
        Err(_) => Some(Err(())),
    }
}

/// EH-FLOW E2: the proven EH state at every throw point of the x86 C++ EH
/// function `f` ([`EhStates`]), or the reason it is not proven
/// ([`EhRefusal`]). `None` when `f` has no x86 C++ EH frame (as for the
/// C view's notes). Does not change the C view.
pub fn eh_states(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
) -> Option<Result<EhStates, EhRefusal>> {
    let frame = match frame_of(db, img, f)? {
        Ok(frame) => frame,
        Err(()) => return Some(Err(EhRefusal::Unreadable)),
    };
    Some(prove_states(db, img, f, &frame))
}

/// [`eh_states`] of `f`, whose frame rdex read as `frame`.
fn prove_states(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
    frame: &X86CxxFrame,
) -> Result<EhStates, EhRefusal> {
    cxx_handler(frame)?;
    let image = img.parsed(db);
    let g = cfg(db, img, f);
    let base = image.base();
    let helpers = std::cell::OnceCell::new();
    let helper = |va: u64| -> Option<FrameEffect> {
        let all = helpers.get_or_init(|| crate::crt_query::crt_helpers(db, img).clone());
        let rva = u32::try_from(va.checked_sub(base)?).ok()?;
        all.as_ref()?.frames.iter().find(|h| h.rva == rva).map(|h| h.effect.clone())
    };
    let probe = |va: u64| crate::crt_query::call_sp_effects(db, img).direct.get(&va).copied();
    let stops = crate::queries::noreturn_calls(db, img, f);
    let noreturn = |pc: u64| stops.binary_search(&pc).is_ok();
    let clobbers = |target: Option<u64>| callee_clobbers(db, img, target);
    let unknown = |_: u64| None;
    let env = states::Env {
        helper: &helper,
        purge: &unknown,
        probe: &probe,
        noreturn: &noreturn,
        clobbers: &clobbers,
    };
    let first = states::prove(image, g, frame, &env);
    if !matches!(
        first,
        Err(EhRefusal::UnresolvedStackAccess { .. } | EhRefusal::StackMismatch { .. })
    ) {
        return first;
    }
    // Only stack offsets after a call need the callees' purges: Low of `f`
    // is built for that alone (transient, MEM-1a). A purge known only from
    // a neighbour module's export name is not used.
    let low = crate::queries::lift_of(db, img, f);
    let sites = crate::queries::purge_sites(db, img, &low);
    let purge = |pc: u64| sites.by_body.get(&pc).or_else(|| sites.by_name.get(&pc)).copied();
    let env = states::Env { purge: &purge, ..env };
    states::prove(image, g, frame, &env)
}

/// The non-volatile registers (`EBX`, `EBP`, `ESI`, `EDI`; bit = encoding
/// number) a direct in-image callee may change: those its complete summary
/// writes, all but `EBP` when its summary is not complete (`__aulldvrm`
/// returns in `EBX:ECX`). Imports and indirect callees follow the ABI.
fn callee_clobbers(db: &dyn Db, img: ImageInput, target: Option<u64>) -> u8 {
    const NONVOLATILE: [u8; 4] = [3, 5, 6, 7];
    let Some(t) = target else { return 0 };
    if crate::queries::functions(db, img).binary_search(&t).is_err() {
        return 0;
    }
    let s = crate::summary(db, img, Function::new(db, t));
    if !s.done {
        return (1 << 3) | (1 << 6) | (1 << 7);
    }
    NONVOLATILE
        .into_iter()
        .filter(|&n| s.value.writes(vect_ir::Varnode::reg(u64::from(n) * 8, 8)))
        .fold(0, |set, n| set | (1 << n))
}

/// The inline cleanup certificate of `f` (the one that hides the frame's
/// bookkeeping in C): `None` without an x86 cleanup-only frame, else its
/// answer.
pub fn cleanup_certificate(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
) -> Option<Result<(), CleanupRefusal>> {
    let frame = frame_of(db, img, f)?.ok()?;
    frame.try_blocks.is_empty().then_some(())?;
    Some(inline_cleanup::prove(img.parsed(db), cfg(db, img, f), &frame).map(|_| ()))
}

pub(crate) fn c_exception_notes(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
) -> Option<CExceptionNotes> {
    let image = img.parsed(db);
    let pe = image.pe()?;
    let base = image.base();
    let frame = match frame_of(db, img, f)? {
        Ok(frame) => frame,
        Err(()) => return Some(CExceptionNotes::Unreadable),
    };
    if frame.try_blocks.is_empty() {
        const SHOW_CLEANUP: usize = 16;
        let actions = || frame.unwind_map.iter().filter_map(|entry| entry.action.action_rva());
        if actions().any(|action| action == 0 || !pe.is_code_rva(action)) {
            return Some(CExceptionNotes::Unreadable);
        }
        let total = actions().count();
        if total == 0 {
            return None;
        }
        let summary = summary::of_frame(db, img, f, &frame);
        if let Some(proven) = summary::proven_note(&summary, &frame) {
            return Some(CExceptionNotes::Proven(proven));
        }
        let bookkeeping = inline_cleanup::prove(image, cfg(db, img, f), &frame).unwrap_or_default();
        return Some(CExceptionNotes::Cleanup {
            entries: actions().take(SHOW_CLEANUP).map(|rva| base + u64::from(rva)).collect(),
            omitted: total.saturating_sub(SHOW_CLEANUP),
            bookkeeping,
        });
    }
    // The v3 reader validates pointer representation; it does not require the
    // raw catch field to name code. Never present a null/data pointer as a catch.
    if frame
        .try_blocks
        .iter()
        .flat_map(|b| &b.handlers)
        .any(|h| h.handler_rva == 0 || !pe.is_code_rva(h.handler_rva))
    {
        return Some(CExceptionNotes::Unreadable);
    }
    let summary = summary::of_frame(db, img, f, &frame);
    if let Some(proven) = summary::proven_note(&summary, &frame) {
        return Some(CExceptionNotes::Proven(proven));
    }
    Some(CExceptionNotes::Try {
        omitted: frame.try_blocks.len().saturating_sub(SHOW_TRY),
        blocks: frame
            .try_blocks
            .iter()
            .take(SHOW_TRY)
            .map(|block| CTryBlock {
                states: (block.try_low, block.try_high),
                catch_high: block.catch_high,
                catches: block
                    .handlers
                    .iter()
                    .take(SHOW_CATCH)
                    .map(|handler| {
                        let (resume, addresses) = resume(handler);
                        CCatch {
                            entry: base + u64::from(handler.handler_rva),
                            catch_all: handler.is_catch_all(),
                            resume,
                            continuations: addresses
                                .iter()
                                .take(SHOW_CONTINUATION)
                                .map(|&rva| base + u64::from(rva))
                                .collect(),
                            omitted: addresses.len().saturating_sub(SHOW_CONTINUATION),
                            unreached: handler
                                .funclet
                                .iter()
                                .flat_map(|f| &f.unreached)
                                .map(|&rva| base + u64::from(rva))
                                .collect(),
                        }
                    })
                    .collect(),
                omitted: block.handlers.len().saturating_sub(SHOW_CATCH),
            })
            .collect(),
    })
}

/// Whether the `catch` clause is proven never to resume normal flow: E3's
/// verdict ([`CatchVerdict`]): rdex's continuations are `NeverReturns` (the
/// one answer that can prove it; an `Exact` list is an upper bound) and every
/// path of its walk ends at a call that does not return or a trap.
pub fn catch_never_returns(handler: &CatchHandler) -> bool {
    summary::clause_verdict(0, handler).is_ok()
}

/// What the C view says of a clause's resumption, and its addresses (RVAs).
/// For a clause that never resumes, the places its paths end (rdex's walk of
/// the clause, E.5; clauses may share code, so these may lie in another's).
fn resume(handler: &CatchHandler) -> (CResume, Vec<u32>) {
    if catch_never_returns(handler) {
        let ends = handler.funclet.iter().flat_map(|f| &f.exits).map(|e| e.at()).collect();
        return (CResume::Never, ends);
    }
    match &handler.continuations {
        // rdex says it does not return, but a path of the walk ends otherwise.
        Continuations::NeverReturns => {
            let why = summary::clause_verdict(0, handler).err();
            let reason = why.as_ref().map_or("not proven", |p| p.reason()).to_owned();
            let at = match why {
                Some(CatchPartial::Exit { at, .. }) => u32::try_from(at).ok().into_iter().collect(),
                _ => Vec::new(),
            };
            (CResume::Unknown { reason }, at)
        }
        Continuations::Exact(addresses) => (CResume::UpperBound, addresses.clone()),
        Continuations::Unknown { reason, found, .. } => {
            (CResume::Unknown { reason: format!("{reason:?}") }, found.clone())
        }
        // A kind this reader does not know is not complete.
        _ => (CResume::Unknown { reason: "unknown kind".to_owned() }, Vec::new()),
    }
}

/// EH-FLOW E.4: whether `frame` is a C++ EH frame — its handler's thunk goes
/// to the C++ frame handler (rdex `handler_target`) and its `FuncInfo` magic
/// is a known one. The proofs take no other frame; the C view's note stays.
pub(super) fn cxx_handler(frame: &X86CxxFrame) -> Result<(), EhRefusal> {
    if !frame.handler_target.is_cxx_frame_handler() {
        let gap = match &frame.handler_target.via {
            HandlerTargetKind::Unknown { reason, .. } => Some(*reason),
            _ => None,
        };
        return Err(EhRefusal::HandlerNotCxx { gap });
    }
    if !KNOWN_MAGIC.contains(&frame.magic) {
        return Err(EhRefusal::UnknownMagic { magic: frame.magic });
    }
    Ok(())
}
