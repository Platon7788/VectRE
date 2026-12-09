//! EH-FLOW E3: what the exception path of an x86 C++ EH function does, as
//! far as it is proven.
//!
//! [`EhSummary`] joins three answers about one function:
//!
//! - **states** (E2, [`EhStates`]): the state at every call site, or why it
//!   is not proven;
//! - **unwind** (E3.1, [`UnwindStep`]): per state, what unwinding out of it
//!   runs, from rdex's reading of the state's funclet
//!   (`X86CxxFrame::unwind_funclets`): nothing, or a destructor tail-called on
//!   an object of the frame (`lea ecx, [ebp+d]; jmp dtor`) or on the object a
//!   pointer of the frame holds (`mov ecx, [ebp+d]; jmp dtor`). Any other
//!   funclet body is a refusal: what it does is not claimed;
//! - **catches** (E3.2, [`CatchVerdict`]): per `catch` clause, whether it is
//!   proven never to resume the function: rdex's continuations say
//!   `NeverReturns` and every exit of its walk is a call that does not return
//!   or a trap. Anything else keeps the function PARTIAL (owner decision b+:
//!   a catch with a continuation stays PARTIAL).
//!
//! Nothing is printed here (E4 prints the summary and decides `done`).
//! Clauses may share code: the walk's extents can overlap, and nothing here
//! reads them as disjoint (only each clause's own exits are used).

mod catches;
mod notes;
mod unwind;

use crate::queries::Function;
use crate::{Db, ImageInput};

use rdex::facts::{CatchHandler, X86CxxFrame};

use super::{EhRefusal, EhStates, frame_of, prove_states};

pub(super) use notes::proven_note;

pub use catches::{CatchPartial, CatchVerdict, ExitKind};
pub use unwind::{
    OnUnwind, UnwindArg, UnwindCallThis, UnwindRefusal, UnwindStep, UnwindTarget, UnwindThis,
};

/// The proven exception path of one x86 C++ EH function, with the typed
/// reason for each part that is not proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EhSummary {
    /// The state at each call site (E2), or why it is not proven.
    pub states: Result<EhStates, EhRefusal>,
    /// What unwinding out of each state runs, by state (`unwind[s].state == s`).
    pub unwind: Vec<UnwindStep>,
    /// Each `catch` clause, by try block in metadata order, then by clause.
    pub catches: Vec<CatchVerdict>,
}

impl EhSummary {
    /// Whether every part is proven: the states, every unwind step and every
    /// clause as never resuming.
    pub fn proven(&self) -> bool {
        self.states.is_ok()
            && self.unwind.iter().all(|u| u.action.is_ok())
            && self.catches.iter().all(|c| c.verdict.is_ok())
    }
}

/// EH-FLOW E3: the [`EhSummary`] of `f`. `None` when `f` has no x86 C++ EH
/// frame (as for [`super::eh_states`]). Does not change the C view.
pub fn eh_summary(db: &dyn Db, img: ImageInput, f: Function<'_>) -> Option<EhSummary> {
    let frame = match frame_of(db, img, f)? {
        Ok(frame) => frame,
        Err(()) => {
            return Some(EhSummary {
                states: Err(EhRefusal::Unreadable),
                unwind: Vec::new(),
                catches: Vec::new(),
            });
        }
    };
    Some(of_frame(db, img, f, &frame))
}

/// The [`EhSummary`] of `f`, whose frame rdex read as `frame`.
pub(super) fn of_frame(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
    frame: &X86CxxFrame,
) -> EhSummary {
    let image = img.parsed(db);
    let states = prove_states(db, img, f, frame);
    let unwind = unwind::steps(image, frame, states.as_ref().ok());
    let catches = catches::verdicts(image.base(), frame);
    EhSummary { states, unwind, catches }
}

/// E3.2's verdict on one clause, its addresses `base` + RVA.
pub(super) fn clause_verdict(base: u64, handler: &CatchHandler) -> Result<(), CatchPartial> {
    catches::verdict(base, handler)
}
