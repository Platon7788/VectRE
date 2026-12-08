//! EH-FLOW E4: a proven [`EhSummary`] as the C view's note
//! ([`CEhProven`]), printed as a table with no diagnostic.

use rdex::facts::{CaughtType, X86CxxFrame};
use vect_decomp::c_print::{CBookkeeping, CEhProven, CProvenCatch, CUnwindAction, CUnwindStep};

use super::{EhSummary, OnUnwind};

/// The note of `summary` when every part of it is proven, else `None` (the
/// C view keeps its observed note and `ExceptionFlow`). `frame` is the frame
/// the summary was proven for; `bookkeeping` the accesses the C may hide.
pub(in crate::exception_query) fn proven_note(
    summary: &EhSummary,
    frame: &X86CxxFrame,
    bookkeeping: Vec<CBookkeeping>,
) -> Option<CEhProven> {
    if !summary.proven() {
        return None;
    }
    let states = summary.states.as_ref().ok()?;
    let unwind = summary
        .unwind
        .iter()
        .map(|step| {
            let action = match step.action.as_ref().ok()? {
                OnUnwind::Nothing => CUnwindAction::Nothing,
                &OnUnwind::Destroy { disp, dtor, .. } => CUnwindAction::Destroy { disp, dtor },
                &OnUnwind::DestroyThrough { disp, dtor, .. } => {
                    CUnwindAction::DestroyThrough { disp, dtor }
                }
            };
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
        })
        .collect();
    Some(CEhProven {
        calls: states.calls.iter().map(|(&pc, &state)| (pc, state)).collect(),
        unwind,
        catches,
        bookkeeping,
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
