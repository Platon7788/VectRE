//! Observed exception metadata is a C comment, not a reconstructed edge.

use super::{Diagnostic, DiagnosticKind, Printer};

pub(super) mod projection;
mod proven;

pub use proven::{
    CArg, CCallThis, CEhProven, CProvenCatch, CTarget, CThis, CUnwindAction, CUnwindStep,
};

/// One memory operation of an independently proved x86 EH registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CBookkeeping {
    /// Originating machine instruction.
    pub pc: u64,
    /// Expected access: of width four, except [`CBookkeepingAccess::FrameStoreByte`].
    pub access: CBookkeepingAccess,
}

/// Kind of an exact proved bookkeeping access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CBookkeepingAccess {
    /// A frame-relative store.
    FrameStore(i64),
    /// A frame-relative store of one byte (an /O2 state store,
    /// `mov byte ptr [ebp-4], 1`).
    FrameStoreByte(i64),
    /// A store to the x86 exception head.
    HeadStore,
    /// A frame-relative load.
    FrameLoad(i64),
    /// A load from the x86 exception head.
    HeadLoad,
}

/// Observed C++ exception metadata for the C view of one function.
#[derive(Debug)]
pub enum CExceptionNotes {
    /// Catch edges are not part of the structured normal flow.
    Try {
        /// Observed state intervals in metadata order.
        blocks: Vec<CTryBlock>,
        /// Intervals not shown in this view.
        omitted: usize,
    },
    /// No catches: the metadata only describes unwind actions.
    Cleanup {
        /// Observed cleanup action entry addresses.
        entries: Vec<u64>,
        /// Action entries not shown in this view.
        omitted: usize,
        /// Exact accesses, empty unless the normal-path proof succeeded.
        bookkeeping: Vec<CBookkeeping>,
    },
    /// An identified metadata table could not be read.
    Unreadable,
    /// EH-FLOW E4: the exception path is proven; printed as a table, with
    /// no diagnostic.
    Proven(CEhProven),
}

/// One v3 try interval. These are state numbers, not code ranges.
#[derive(Debug)]
pub struct CTryBlock {
    /// First and last try states (inclusive).
    pub states: (i32, i32),
    /// Last catch state.
    pub catch_high: i32,
    /// Observed clauses in metadata order.
    pub catches: Vec<CCatch>,
    /// Clauses not shown in this view.
    pub omitted: usize,
}

/// One reported catch entry.
#[derive(Debug)]
pub struct CCatch {
    /// Absolute entry address of the catch funclet.
    pub entry: u64,
    /// Whether this is a catch-all.
    pub catch_all: bool,
    /// What is known of where normal flow resumes after the clause.
    pub resume: CResume,
    /// The addresses: every one for [`CResume::UpperBound`], those seen for
    /// [`CResume::Unknown`], where its paths end for [`CResume::Never`].
    pub continuations: Vec<u64>,
    /// Addresses not shown in this view.
    pub omitted: usize,
    /// Continuations the metadata records that no path of the clause
    /// reaches (rdex `CatchFunclet::unreached`): a diagnostic, never among
    /// the places it resumes.
    pub unreached: Vec<u64>,
}

/// Where a catch clause resumes normal flow (rdex `Continuations`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CResume {
    /// Every place it can resume is listed; one may never be reached (an
    /// upper bound, not a proof that the clause returns).
    UpperBound,
    /// No path of the clause resumes.
    Never,
    /// Not known; the listed addresses were seen, not all of them.
    Unknown {
        /// Why (rdex `ContinuationGap`).
        reason: String,
    },
}

/// `shown`: why the projection kept the bookkeeping visible, if it did.
pub(super) fn emit(
    p: &mut Printer<'_>,
    notes: &CExceptionNotes,
    addr: u64,
    shown: Option<projection::Cancel>,
) {
    let message = match notes {
        CExceptionNotes::Proven(proven) => {
            proven::emit(p, proven, shown);
            return;
        }
        CExceptionNotes::Try { blocks, omitted } => {
            p.write(
                "/* C++ EH: try/catch is not reconstructed; the C below follows normal flow. */\n",
            );
            for block in blocks.iter().take(8) {
                let (low, high) = block.states;
                let last = block.catch_high;
                p.write(&format!(
                    "/* C++ EH: try states {low}..={high}; last catch state {last}. */\n"
                ));
                for clause in block.catches.iter().take(8) {
                    emit_catch(p, clause);
                }
                let more = block.omitted.saturating_add(block.catches.len().saturating_sub(8));
                if more > 0 {
                    p.write(&format!("/* C++ EH: {more} more catch entries. */\n"));
                }
            }
            let more = omitted.saturating_add(blocks.len().saturating_sub(8));
            if more > 0 {
                p.write(&format!("/* C++ EH: {more} more try intervals. */\n"));
            }
            "x86 C++ EH: try/catch не восстановлен; показан обычный поток."
        }
        CExceptionNotes::Cleanup { entries, omitted, .. } => {
            p.write("/* C++ EH: on exception, cleanup entries below; unwinding is not reconstructed. */\n");
            for entry in entries.iter().take(16) {
                p.write(&format!("/* C++ EH: cleanup funclet {entry:#x}. */\n"));
            }
            let omitted = omitted.saturating_add(entries.len().saturating_sub(16));
            if omitted > 0 {
                p.write(&format!("/* C++ EH: {omitted} more cleanup entries. */\n"));
            }
            "x86 C++ EH: действия раскрутки известны, исключительный поток не восстановлен."
        }
        CExceptionNotes::Unreadable => {
            p.write("/* C++ EH: exception metadata unreadable; no exceptional flow is shown. */\n");
            "x86 C++ EH: метаданные исключений не прочитаны."
        }
    };
    p.diagnostics.push(Diagnostic {
        kind: DiagnosticKind::ExceptionFlow,
        addr,
        message: message.to_owned(),
    });
}

fn emit_catch(p: &mut Printer<'_>, clause: &CCatch) {
    p.write(&catch_line(clause));
}

/// The comment line of one catch clause.
fn catch_line(clause: &CCatch) -> String {
    use std::fmt::Write as _;
    let kind = if clause.catch_all { "catch-all" } else { "typed catch" };
    let entry = clause.entry;
    let mut line = format!("/* C++ EH: {kind} entry {entry:#x}");
    match &clause.resume {
        CResume::Never => {
            line.push_str("; never resumes normal flow");
            if !clause.continuations.is_empty() {
                line.push_str(", paths end at");
            }
        }
        CResume::UpperBound => line.push_str("; may resume at"),
        CResume::Unknown { reason } => {
            let _ = write!(line, "; resumption not complete ({reason})");
            if !clause.continuations.is_empty() {
                line.push_str(", seen at");
            }
        }
    }
    for next in clause.continuations.iter().take(4) {
        let _ = write!(line, " {next:#x}");
    }
    let more = clause.omitted.saturating_add(clause.continuations.len().saturating_sub(4));
    if more > 0 {
        let _ = write!(line, " and {more} more");
    }
    if !clause.unreached.is_empty() {
        line.push_str("; recorded but not reached");
        for next in clause.unreached.iter().take(4) {
            let _ = write!(line, " {next:#x}");
        }
        if clause.unreached.len() > 4 {
            let _ = write!(line, " and {} more", clause.unreached.len() - 4);
        }
    }
    line.push_str(". */\n");
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The continuations no path reaches are shown apart from the places
    /// the clause resumes, and only when there are some.
    #[test]
    fn catch_line_shows_recorded_but_unreached_continuations() {
        let clause = |unreached: Vec<u64>| CCatch {
            entry: 0x1000,
            catch_all: false,
            resume: CResume::UpperBound,
            continuations: vec![0x2000],
            omitted: 0,
            unreached,
        };
        assert_eq!(
            catch_line(&clause(Vec::new())),
            "/* C++ EH: typed catch entry 0x1000; may resume at 0x2000. */\n"
        );
        assert_eq!(
            catch_line(&clause(vec![0x3000, 0x3010])),
            "/* C++ EH: typed catch entry 0x1000; may resume at 0x2000; \
             recorded but not reached 0x3000 0x3010. */\n"
        );
        let many = catch_line(&clause((0..6).map(|n| 0x3000 + n).collect()));
        let tail = "recorded but not reached 0x3000 0x3001 0x3002 0x3003 and 2 more. */\n";
        assert!(many.ends_with(tail), "{many}");
    }
}
