//! EH-FLOW E3.2: whether each `catch` clause is proven never to resume the
//! function.
//!
//! The rule (owner decision b+): proven only when rdex's continuations are
//! `NeverReturns` and its walk of the clause (`CatchHandler::funclet`) ends
//! every path at a call known not to return or at a trap. `Exact` (an upper
//! bound of where it resumes) and `Unknown` keep the clause PARTIAL, and so
//! does any other exit: a `ret`, a path that runs into another clause or out
//! of the clause's bytes, or one the walk could not follow.

use rdex::facts::{CatchHandler, ContinuationGap, Continuations, FuncletExit, X86CxxFrame};

/// One `catch` clause and whether it never resumes the function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchVerdict {
    /// The try block's index in the metadata.
    pub try_index: usize,
    /// The try block's states, inclusive.
    pub try_states: (i32, i32),
    /// The clause's entry (its funclet).
    pub entry: u64,
    /// Whether it is `catch (...)`.
    pub catch_all: bool,
    /// `Ok` when proven never to resume normal flow, else why not.
    pub verdict: Result<(), CatchPartial>,
}

/// Why a clause is not proven never to resume: it stays PARTIAL.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CatchPartial {
    /// It may resume at these addresses (rdex `Exact`, an upper bound).
    Resumes { at: Vec<u64> },
    /// Where it resumes is not known (rdex `Unknown`).
    ContinuationsUnknown { reason: ContinuationGap },
    /// A kind of continuations this reader does not know.
    UnknownKind,
    /// rdex says it never returns, but did not give its walk.
    NotWalked,
    /// The walk has no exit to check.
    NoExits,
    /// A path of the walk ends otherwise than at a call that does not
    /// return or a trap.
    Exit { at: u64, exit: ExitKind },
}

impl CatchPartial {
    /// The variant's name, for counts.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Resumes { .. } => "Resumes",
            Self::ContinuationsUnknown { .. } => "ContinuationsUnknown",
            Self::UnknownKind => "UnknownKind",
            Self::NotWalked => "NotWalked",
            Self::NoExits => "NoExits",
            Self::Exit { exit, .. } => exit.reason(),
        }
    }
}

/// A clause exit that does not prove the clause ends the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExitKind {
    /// A `ret`: normal flow goes on.
    Return,
    /// It runs on past a call into another clause.
    IntoClause,
    /// It runs on past a call out of the clause's bytes.
    PastEnd,
    /// The walk could not follow it.
    Unknown,
    /// An exit kind this reader does not know.
    Other,
}

impl ExitKind {
    /// The name, for counts.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Return => "ExitReturn",
            Self::IntoClause => "ExitIntoClause",
            Self::PastEnd => "ExitPastEnd",
            Self::Unknown => "ExitUnknown",
            Self::Other => "ExitOther",
        }
    }
}

/// The verdict of every clause of `frame`, by try block then clause.
pub(super) fn verdicts(base: u64, frame: &X86CxxFrame) -> Vec<CatchVerdict> {
    let mut out = Vec::new();
    for (try_index, block) in frame.try_blocks.iter().enumerate() {
        for handler in &block.handlers {
            out.push(CatchVerdict {
                try_index,
                try_states: (block.try_low, block.try_high),
                entry: base + u64::from(handler.handler_rva),
                catch_all: handler.is_catch_all(),
                verdict: verdict(base, handler),
            });
        }
    }
    out
}

/// The verdict of one clause; its addresses are `base` + RVA.
pub(super) fn verdict(base: u64, handler: &CatchHandler) -> Result<(), CatchPartial> {
    let va = |rva: u32| base + u64::from(rva);
    match &handler.continuations {
        Continuations::NeverReturns => {}
        Continuations::Exact(at) => {
            return Err(CatchPartial::Resumes { at: at.iter().map(|&a| va(a)).collect() });
        }
        Continuations::Unknown { reason, .. } => {
            return Err(CatchPartial::ContinuationsUnknown { reason: *reason });
        }
        _ => return Err(CatchPartial::UnknownKind),
    }
    let walk = handler.funclet.as_ref().ok_or(CatchPartial::NotWalked)?;
    if walk.exits.is_empty() {
        return Err(CatchPartial::NoExits);
    }
    for exit in &walk.exits {
        let kind = match exit {
            FuncletExit::NoReturnCall { .. } | FuncletExit::Trap { .. } => continue,
            FuncletExit::Return { .. } => ExitKind::Return,
            FuncletExit::IntoClause { .. } => ExitKind::IntoClause,
            FuncletExit::PastEnd { .. } => ExitKind::PastEnd,
            FuncletExit::Unknown { .. } => ExitKind::Unknown,
            _ => ExitKind::Other,
        };
        return Err(CatchPartial::Exit { at: va(exit.at()), exit: kind });
    }
    Ok(())
}
