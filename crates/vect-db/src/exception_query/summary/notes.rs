//! EH-FLOW E4: a proven [`EhSummary`] as the C view's note
//! ([`CEhProven`]), printed as a table with no diagnostic.

use rdex::facts::{CatchHandler, CaughtType, FuncletExit, NoReturnBasis, X86CxxFrame};
use vect_decomp::c_print::{
    CArg, CCallThis, CEhProven, CProvenCatch, CTarget, CThis, CUnwindAction, CUnwindStep,
};

use super::{EhSummary, OnUnwind, UnwindArg, UnwindCallThis, UnwindTarget, UnwindThis};

/// The note of `summary` when every part of it is proven, else `None` (the
/// C view keeps its observed note and `ExceptionFlow`). `frame` is the frame
/// the summary was proven for. The accesses the C may hide are E2's
/// bookkeeping (E4b), none when E2 names a gap.
pub(in crate::exception_query) fn proven_note(
    summary: &EhSummary,
    frame: &X86CxxFrame,
) -> Option<CEhProven> {
    if !summary.proven() {
        return None;
    }
    let states = summary.states.as_ref().ok()?;
    let unwind = summary
        .unwind
        .iter()
        .map(|step| {
            let action = action(step.action.as_ref().ok()?);
            Some(CUnwindStep { state: step.state, to_state: step.to_state, action })
        })
        .collect::<Option<Vec<_>>>()?;
    // The verdicts are in the frame's order: try block, then clause.
    let handlers = frame.try_blocks.iter().flat_map(|b| &b.handlers);
    let catches = summary
        .catches
        .iter()
        .zip(handlers)
        .map(|(verdict, handler)| CProvenCatch {
            entry: verdict.entry,
            caught: caught(handler.caught.as_ref()),
            try_states: verdict.try_states,
            ends: ends(handler),
        })
        .collect();
    Some(CEhProven {
        calls: states.calls.iter().map(|(&pc, &state)| (pc, state)).collect(),
        unwind,
        catches,
        bookkeeping: states.bookkeeping.clone().unwrap_or_default(),
        record: Some((
            i64::from(states.record),
            i64::from(states.record) + i64::from(crate::exception_query::states::RECORD_SIZE),
        )),
        // Both grounds (E4b): an exact offset that misses the record, and a
        // pointer the proof holds to be no stack address — the object-bounds
        // assumption the proven state table already rests on.
        disjoint: states.disjoint.keys().copied().collect(),
    })
}

/// What a clause catches, as C++: its demangled name, else the descriptor's
/// raw name; `...` for a catch-all, `?` when the descriptor is not read.
fn caught(caught: Option<&CaughtType>) -> String {
    match caught {
        Some(CaughtType::Any) => "...".to_owned(),
        Some(CaughtType::Type { name: Some(name), .. }) => name.clone(),
        Some(CaughtType::Type { raw_name, .. }) => raw_name.clone(),
        _ => "?".to_owned(),
    }
}

/// How the paths of a clause that never resumes end, each kind once, in
/// rdex's walk order: a call that does not return, by why (E.9's basis), or
/// a trap.
fn ends(handler: &CatchHandler) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for exit in handler.funclet.iter().flat_map(|f| &f.exits) {
        let end = match exit {
            FuncletExit::NoReturnCall { basis, .. } => match basis {
                NoReturnBasis::ImportedThrow => "throws (imported _CxxThrowException)",
                NoReturnBasis::RaisesCxx => "throws (static _CxxThrowException, proven)",
                NoReturnBasis::RaisesCxxAssumingEspBelowFrame => {
                    "throws (static _CxxThrowException, assumes ESP below frame)"
                }
                _ => "calls a function that does not return",
            },
            FuncletExit::Trap { .. } => "traps",
            _ => continue,
        };
        if !out.iter().any(|e| e == end) {
            out.push(end.to_owned());
        }
    }
    out
}

/// One proven unwind action, as the table prints it.
fn action(on: &OnUnwind) -> CUnwindAction {
    let target = |t: &UnwindTarget| CTarget { va: t.va, name: t.name.clone() };
    match on {
        OnUnwind::Nothing => CUnwindAction::Nothing,
        &OnUnwind::Destroy { disp, dtor, .. } => CUnwindAction::Destroy { disp, dtor },
        &OnUnwind::DestroyThrough { disp, dtor, .. } => {
            CUnwindAction::DestroyThrough { disp, dtor }
        }
        OnUnwind::Call { this, target: t } => {
            CUnwindAction::Call { this: this_of(*this), target: target(t) }
        }
        OnUnwind::Delete { disp, size, target: t, .. } => {
            CUnwindAction::Delete { disp: *disp, size: *size, target: target(t) }
        }
        OnUnwind::ConditionalCall { flag_disp, mask, this, target: t, .. } => {
            CUnwindAction::ConditionalCall {
                flag_disp: *flag_disp,
                mask: *mask,
                this: this_of(*this),
                target: target(t),
            }
        }
        OnUnwind::CallWith { this, args, target: t } => CUnwindAction::CallWith {
            this: this.map(|t| match t {
                UnwindCallThis::Frame(f) => CCallThis::Frame(this_of(f)),
                UnwindCallThis::Imm(k) => CCallThis::Imm(k),
            }),
            args: args.iter().map(|&a| arg(a)).collect(),
            target: target(t),
        },
        OnUnwind::CallThenReturn { target: t } => {
            CUnwindAction::CallThenReturn { target: target(t) }
        }
    }
}

fn arg(a: UnwindArg) -> CArg {
    match a {
        UnwindArg::Imm(k) => CArg::Imm(k),
        UnwindArg::FrameWord { disp, .. } => CArg::FrameWord(disp),
        UnwindArg::FrameAddress { disp, .. } => CArg::FrameAddress(disp),
        UnwindArg::FrameWordPlus { disp, offset, .. } => CArg::FrameWordPlus { disp, offset },
        UnwindArg::GlobalWord(va) => CArg::GlobalWord(va),
    }
}

fn this_of(this: UnwindThis) -> CThis {
    match this {
        UnwindThis::At { disp, .. } => CThis::At(disp),
        UnwindThis::ByPointer { disp, .. } => CThis::ByPointer(disp),
        UnwindThis::Member { disp, offset, .. } => CThis::Member { disp, offset },
    }
}
