//! EH-FLOW E4: a proven x86 C++ exception path, printed as a comment table
//! above the normal-flow C. It carries no diagnostic: with it the function's
//! exceptional path is complete (owner decision b+).

use super::projection::Cancel;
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
    /// The record's bytes, from `ESP` at entry (start, end): every frame
    /// access of [`Self::bookkeeping`] lies in them.
    pub record: Option<(i64, i64)>,
    /// The instructions E2 found unable to touch the record (its per-pc
    /// "record-disjoint" fact), ascending: an access of the C through a
    /// pointer that is not a frame offset or a literal is taken to miss the
    /// hidden bookkeeping only when it comes from one of these.
    pub disjoint: Vec<u64>,
}

/// Unwinding out of one state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CUnwindStep {
    /// The state.
    pub state: i32,
    /// The state it leaves the frame in (`-1`: none).
    pub to_state: i32,
    /// What runs.
    pub action: CUnwindAction,
}

/// A proven unwind action. Only a destructor rdex names as the tail of a
/// `TailToDtor` funclet is printed as "destroy"; the rest say what the
/// funclet does (call, delete), not what the callee is.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// A tail call with `ecx` = `this` (rdex `TailCall`).
    Call { this: CThis, target: CTarget },
    /// The pointer at `[ebp+disp]` (and a size) handed to `target` (rdex
    /// `Delete`).
    Delete { disp: i32, size: Option<u32>, target: CTarget },
    /// When the bits `mask` of `[ebp+flag_disp]` are set: clear them, then
    /// the tail call (rdex `ConditionalTailCall`).
    ConditionalCall { flag_disp: i32, mask: u32, this: CThis, target: CTarget },
    /// One call, then back (rdex `CallThenReturn`).
    CallThenReturn { target: CTarget },
    /// A call with its arguments in C order, and `ecx` (rdex `Call`).
    CallWith { this: Option<CCallThis>, args: Vec<CArg>, target: CTarget },
}

/// What a funclet's call passes in `ecx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CCallThis {
    Frame(CThis),
    /// A constant; printed as a number, not claimed to be an address.
    Imm(u32),
}

/// An argument a funclet pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CArg {
    /// A constant; printed as a number, not claimed to be an address.
    Imm(u32),
    /// `[ebp+disp]`.
    FrameWord(i32),
    /// `&[ebp+disp]`.
    FrameAddress(i32),
    /// `[ebp+disp]+offset`.
    FrameWordPlus { disp: i32, offset: i32 },
    /// `[va]`.
    GlobalWord(u64),
}

impl std::fmt::Display for CArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Imm(k) => write!(f, "{k:#x}"),
            Self::FrameWord(disp) => f.write_str(&ebp(disp)),
            Self::FrameAddress(disp) => write!(f, "&{}", ebp(disp)),
            Self::FrameWordPlus { disp, offset } => CThis::Member { disp, offset }.fmt(f),
            Self::GlobalWord(va) => write!(f, "[{va:#x}]"),
        }
    }
}

/// What a funclet passes in `ecx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CThis {
    /// `&[ebp+disp]`: an object in the frame.
    At(i32),
    /// `[ebp+disp]`: a pointer in the frame.
    ByPointer(i32),
    /// `[ebp+disp]+offset`: a member of the object it points at.
    Member { disp: i32, offset: i32 },
}

/// Where a funclet's call or jump leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CTarget {
    /// The address.
    pub va: u64,
    /// `module!export`, for a target outside the image a neighbour module
    /// exports.
    pub name: Option<String>,
}

impl std::fmt::Display for CTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.va)?;
        match &self.name {
            Some(name) => write!(f, " ({name})"),
            None => Ok(()),
        }
    }
}

impl std::fmt::Display for CThis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::At(disp) => write!(f, "&{}", ebp(disp)),
            Self::ByPointer(disp) => f.write_str(&ebp(disp)),
            Self::Member { disp, offset } => {
                let sign = if offset < 0 { '-' } else { '+' };
                write!(f, "{}{sign}{:#x}", ebp(disp), offset.unsigned_abs())
            }
        }
    }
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

pub(super) fn emit(p: &mut Printer<'_>, proven: &CEhProven, shown: Option<Cancel>) {
    p.write("/* C++ EH: exception path proven; the C below is the normal flow. */\n");
    // E4b: why the named bookkeeping stays in the C (none named: E2's gap).
    if let Some(why) = shown.filter(|&w| w != Cancel::NoKeys) {
        p.write(&format!("/* C++ EH: bookkeeping shown: {}. */\n", why.text()));
    }
    for &(pc, state) in &proven.calls {
        p.write(&format!("/* C++ EH: call {pc:#x} in state {state}. */\n"));
    }
    for step in &proven.unwind {
        let mut line = format!("/* C++ EH: unwind state {} -> {}: ", step.state, step.to_state);
        line.push_str(&action(&step.action));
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

/// What one unwind action does, as the table says it.
fn action(action: &CUnwindAction) -> String {
    match action {
        CUnwindAction::Nothing => "nothing".to_owned(),
        CUnwindAction::Destroy { disp, dtor } => format!("destroy {} with {dtor:#x}", ebp(*disp)),
        CUnwindAction::DestroyThrough { disp, dtor } => {
            format!("destroy *{} with {dtor:#x}", ebp(*disp))
        }
        CUnwindAction::Call { this, target } => format!("call {target}({this})"),
        CUnwindAction::Delete { disp, size: Some(size), target } => {
            format!("delete {} (size {size:#x}) via {target}", ebp(*disp))
        }
        CUnwindAction::Delete { disp, size: None, target } => {
            format!("delete {} via {target}", ebp(*disp))
        }
        CUnwindAction::ConditionalCall { flag_disp, mask, this, target } => {
            format!("if ({} & {mask:#x}) {{ clear it; call {target}({this}) }}", ebp(*flag_disp))
        }
        CUnwindAction::CallThenReturn { target } => format!("call {target}"),
        CUnwindAction::CallWith { this, args, target } => {
            let mut parts: Vec<String> = Vec::new();
            match this {
                Some(CCallThis::Frame(t)) => parts.push(format!("this={t}")),
                Some(CCallThis::Imm(k)) => parts.push(format!("this={k:#x}")),
                None => {}
            }
            parts.extend(args.iter().map(ToString::to_string));
            format!("call {target}({})", parts.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_unwind_action_says_what_the_funclet_does() {
        let at = |va| CTarget { va, name: None };
        let named = CTarget { va: 0x7700_1000, name: Some("msvcp140.dll!f".to_owned()) };
        let member = CThis::Member { disp: -0x10, offset: 0x84 };
        let cases = [
            (
                CUnwindAction::Call { this: CThis::At(-0x1c), target: at(0x1500_f1b0) },
                "call 0x1500f1b0(&[ebp-0x1c])",
            ),
            (
                CUnwindAction::Call { this: CThis::ByPointer(-0x10), target: named },
                "call 0x77001000 (msvcp140.dll!f)([ebp-0x10])",
            ),
            (
                CUnwindAction::Call { this: member, target: at(0x1500_f1b0) },
                "call 0x1500f1b0([ebp-0x10]+0x84)",
            ),
            (
                CUnwindAction::Delete { disp: -0x1c, size: Some(0x10), target: at(0x2067_9110) },
                "delete [ebp-0x1c] (size 0x10) via 0x20679110",
            ),
            (
                CUnwindAction::Delete { disp: -0x1c, size: None, target: at(0x2067_9110) },
                "delete [ebp-0x1c] via 0x20679110",
            ),
            (
                CUnwindAction::ConditionalCall {
                    flag_disp: -0x18,
                    mask: 0x80,
                    this: CThis::At(-0x88),
                    target: at(0x1000),
                },
                "if ([ebp-0x18] & 0x80) { clear it; call 0x1000(&[ebp-0x88]) }",
            ),
            (CUnwindAction::CallThenReturn { target: at(0x1000) }, "call 0x1000"),
            (
                CUnwindAction::CallWith {
                    this: Some(CCallThis::Frame(CThis::At(-0x1c))),
                    args: vec![CArg::Imm(0x10), CArg::FrameWord(8), CArg::FrameAddress(-0x1c)],
                    target: at(0x2000_1000),
                },
                "call 0x20001000(this=&[ebp-0x1c], 0x10, [ebp+0x8], &[ebp-0x1c])",
            ),
            (
                CUnwindAction::CallWith {
                    this: Some(CCallThis::Imm(0x2115_18c0)),
                    args: vec![
                        CArg::FrameWordPlus { disp: -0x10, offset: 0x84 },
                        CArg::GlobalWord(0x2115_18c4),
                    ],
                    target: at(0x1000),
                },
                "call 0x1000(this=0x211518c0, [ebp-0x10]+0x84, [0x211518c4])",
            ),
            (
                CUnwindAction::CallWith { this: None, args: vec![], target: at(0x1000) },
                "call 0x1000()",
            ),
        ];
        for (a, want) in cases {
            assert_eq!(action(&a), want);
        }
    }

    #[test]
    fn ebp_displacements_print_with_their_sign() {
        assert_eq!(ebp(-0x14), "[ebp-0x14]");
        assert_eq!(ebp(8), "[ebp+0x8]");
        assert_eq!(ebp(i32::MIN), "[ebp-0x80000000]");
    }
}
