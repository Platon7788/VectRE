//! EH-FLOW E4: a proven x86 C++ exception path, printed as a comment table
//! above the normal-flow C. It carries no diagnostic: with it the function's
//! exceptional path is complete (owner decision b+).

use std::fmt::Write as _;

use super::{CBookkeeping, Printer};

/// The proven exception path of one function: what the caller proved, ready
/// to print. Every part is proven; anything unproven is not this note.
#[derive(Debug)]
pub struct CEhProven {
    /// Each call made while the record is registered, with its state.
    pub calls: Vec<(u64, i32)>,
    /// What unwinding out of each state runs, by state.
    pub unwind: Vec<CUnwindStep>,
    /// Each `catch` clause: all proven never to resume the function.
    pub catches: Vec<CProvenCatch>,
    /// The accesses the state proof (E2) found to be the frame's
    /// bookkeeping: the inline registration, the restores of the head and
    /// the state stores. The C hides them all or none (E4b); empty when E2
    /// does not name them all.
    pub bookkeeping: Vec<CBookkeeping>,
}

/// Unwinding out of one state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CUnwindStep {
    /// The state.
    pub state: i32,
    /// The state it leaves the frame in (`-1`: none).
    pub to_state: i32,
    /// What runs.
    pub action: CUnwindAction,
}

/// A proven unwind action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CUnwindAction {
    /// Nothing runs.
    Nothing,
    /// The destructor at `dtor` runs on the object at `[ebp+disp]`.
    Destroy {
        /// The object's displacement from `EBP`.
        disp: i32,
        /// The destructor.
        dtor: u64,
    },
    /// The destructor at `dtor` runs on the object the pointer at
    /// `[ebp+disp]` points at.
    DestroyThrough {
        /// The pointer's displacement from `EBP`.
        disp: i32,
        /// The destructor.
        dtor: u64,
    },
}

/// A `catch` clause proven never to resume the function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CProvenCatch {
    /// The clause's entry.
    pub entry: u64,
    /// What it catches, as C++ (`...` for a catch-all, `?` when unknown).
    pub caught: String,
    /// The try block's states, inclusive.
    pub try_states: (i32, i32),
    /// How its paths end, each kind once: `throws (imported
    /// _CxxThrowException)`, `throws (static _CxxThrowException, proven)`,
    /// `traps`, …
    pub ends: Vec<String>,
}

/// `[ebp-0x14]`, `[ebp+0x8]`.
fn ebp(disp: i32) -> String {
    let sign = if disp < 0 { '-' } else { '+' };
    format!("[ebp{sign}{:#x}]", disp.unsigned_abs())
}

pub(super) fn emit(p: &mut Printer<'_>, proven: &CEhProven) {
    p.write("/* C++ EH: exception path proven; the C below is the normal flow. */\n");
    for &(pc, state) in &proven.calls {
        p.write(&format!("/* C++ EH: call {pc:#x} in state {state}. */\n"));
    }
    for step in &proven.unwind {
        let mut line = format!("/* C++ EH: unwind state {} -> {}: ", step.state, step.to_state);
        let _ = match step.action {
            CUnwindAction::Nothing => write!(line, "nothing"),
            CUnwindAction::Destroy { disp, dtor } => {
                write!(line, "destroy {} with {dtor:#x}", ebp(disp))
            }
            CUnwindAction::DestroyThrough { disp, dtor } => {
                write!(line, "destroy *{} with {dtor:#x}", ebp(disp))
            }
        };
        line.push_str(". */\n");
        p.write(&line);
    }
    for clause in &proven.catches {
        let (low, high) = clause.try_states;
        let how = if clause.ends.is_empty() {
            String::new()
        } else {
            format!(": {}", clause.ends.join("; "))
        };
        p.write(&format!(
            "/* C++ EH: catch ({}) at {:#x}, try states {low}..={high}: never resumes{how}. */\n",
            clause.caught, clause.entry
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ebp_displacements_print_with_their_sign() {
        assert_eq!(ebp(-0x14), "[ebp-0x14]");
        assert_eq!(ebp(8), "[ebp+0x8]");
        assert_eq!(ebp(i32::MIN), "[ebp-0x80000000]");
    }
}
