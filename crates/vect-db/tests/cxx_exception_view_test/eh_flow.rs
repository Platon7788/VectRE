//! EH-FLOW E1: MSVC fixtures for the C++ exception-path proof.
//!
//! `tests/fixtures/eh_flow.cpp` holds one exported function per shape. Each
//! build below compiles it once, then pins two things per function:
//!
//! - the rdex `x86_cxx_frame_in` facts (states with their `to_state`, try
//!   intervals, the continuations of each catch from the walk of its clause,
//!   the prologue's form, the record's place and the handler's target). These are ground truth for the state dataflow of E2
//!   and do not depend on the decompiler;
//! - today's C view: the function decompiles and its EH note has the
//!   expected kind. An observed note (`Cleanup`, `Try`) reports
//!   `ExceptionFlow` and the function is not `done`; a proven one (E4) reports
//!   none, and `done` is then the normal path's alone.
//!
//! Since E4 every cleanup shape is proven (cleanup, branch, loop, prolog
//! helper, noexcept under /EHa). Since rdex E.9 knows the static
//! `_CxxThrowException` of /MT by what it does, `eh_guard` is proven at /O2;
//! at /Od its `eh_fatal` clause keeps a laid-out continuation (the
//! rethrowing ones never return); `eh_catch_returns` (6) and `eh_catch_select`
//! (7) continue into the function and must stay PARTIAL. x64 carries no EH
//! note today (a false complete that E6 fixes); its twins pin that.

use std::collections::BTreeMap;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use rdex::facts::{Continuations, PrologForm, RecordAt, RecordBase, RecordPlace, X86CxxFrame};
use vect_db::queries::Function;
use vect_decomp::DiagnosticKind;

use super::{build, entry};
use Note::{Absent, Proven, Try};

const FIXTURE: &str = "eh_flow";

/// EH note kind of the C view, read from its stable comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Note {
    Cleanup,
    Try,
    Unreadable,
    /// E4: the exception path is proven and printed as a table.
    Proven,
    Absent,
}

fn note(text: &str) -> Note {
    if text.contains("C++ EH: exception path proven") {
        Note::Proven
    } else if text.contains("C++ EH: try/catch is not reconstructed") {
        Note::Try
    } else if text.contains("C++ EH: on exception, cleanup") {
        Note::Cleanup
    } else if text.contains("C++ EH: exception metadata unreadable") {
        Note::Unreadable
    } else {
        Note::Absent
    }
}

/// A catch's continuations: `N` never returns, `E<n>` exact (an upper
/// bound) with `n` addresses, `U<reason>/<n>` unknown after `n` seen.
fn continuations(c: &Continuations) -> String {
    match c {
        Continuations::NeverReturns => "N".to_owned(),
        Continuations::Exact(addresses) => format!("E{}", addresses.len()),
        Continuations::Unknown { reason, found, .. } => format!("U{reason:?}/{}", found.len()),
        other => format!("{other:?}"),
    }
}

/// The rdex frame as one line: `to_state` per state, then each try interval
/// `low..=high/catch_high` with the continuations of each catch.
fn facts(frame: &X86CxxFrame) -> String {
    let to: Vec<String> = frame.unwind_map.iter().map(|u| u.to_state.to_string()).collect();
    let mut line = format!("states {} [{}]", frame.unwind_map.len(), to.join(" "));
    for block in &frame.try_blocks {
        let conts: Vec<String> =
            block.handlers.iter().map(|h| continuations(&h.continuations)).collect();
        line.push_str(&format!(
            "; try {}..={}/{} [{}]",
            block.try_low,
            block.try_high,
            block.catch_high,
            conts.join(" ")
        ));
    }
    line
}

/// One function of a build: expected note and rdex facts (`None` for x64).
#[derive(Clone, Copy)]
struct Case {
    func: &'static str,
    note: Note,
    facts: Option<&'static str>,
}

const fn case(func: &'static str, note: Note, facts: &'static str) -> Case {
    Case { func, note, facts: Some(facts) }
}

const fn x64(func: &'static str) -> Case {
    Case { func, note: Note::Absent, facts: None }
}

type Built = (Vec<u8>, BTreeMap<String, u64>);

fn check_build(bits: u32, flags: &[&str], cases: &[Case]) -> Option<Built> {
    let (bytes, symbols) = build(FIXTURE, bits, flags)?;
    let (db, img) = vect_db::open(&bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    assert_eq!(image.bits(), bits);
    let mut wrong = Vec::new();
    for c in cases {
        let va = entry(&symbols, c.func);
        let printed = vect_db::decompile(&db, img, Function::new(&db, va));
        let text = &printed.value.text;
        assert!(!text.is_empty(), "{flags:?} {}: no C", c.func);
        let seen = note(text);
        let flow = printed.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExceptionFlow);
        let got_facts = if bits == 32 {
            let rva = u32::try_from(va - image.base()).unwrap();
            let helpers = vect_db::crt_helpers(&db, img);
            let pe = image.pe().unwrap();
            let context = rdex::facts::CxxContext::new(pe, helpers.as_deref());
            let frame = rdex::facts::x86_cxx_frame_in(pe, rva, &context)
                .unwrap_or_else(|e| panic!("{flags:?} {}: FuncInfo {e:?}", c.func));
            if let Some(frame) = &frame {
                // E.3: MSVC's record is at EBP-12; the helper builds it at /O1
                // (but for `noexcept`, which sets no frame up through it).
                let helper = flags.contains(&"/O1") && c.func != "eh_noexcept";
                let form = match frame.prolog.form {
                    PrologForm::Inline => !helper,
                    PrologForm::Helper { rva, .. } => {
                        helper && symbols.values().any(|&s| s == image.base() + u64::from(rva))
                    }
                    _ => false,
                };
                let ebp = RecordPlace::starting_at(RecordBase::Ebp, -12);
                let place = frame.prolog.record == RecordAt::Known(ebp);
                // E.4: the thunk goes to the C++ frame handler.
                let cxx = frame.handler_target.is_cxx_frame_handler();
                if !form || !place || !cxx {
                    wrong.push(format!(
                        "{}: prolog {:?}, handler {:?}",
                        c.func, frame.prolog, frame.handler_target
                    ));
                }
            }
            Some(frame.as_ref().map_or_else(|| "none".to_owned(), facts))
        } else {
            None
        };
        // An observed note carries ExceptionFlow and blocks `done`; a proven
        // one (E4) carries none. x64 has no note at all, and these twins
        // come out `done` (E6).
        let flagged = !matches!(seen, Note::Absent | Note::Proven);
        let today = flagged == flow && (!flow || !printed.done) && (bits == 32 || printed.done);
        if seen != c.note || got_facts.as_deref() != c.facts || !today {
            wrong.push(format!(
                "{}: note {seen:?} (want {:?}), flow {flow}, done {}, facts {got_facts:?} (want {:?})",
                c.func, c.note, printed.done, c.facts
            ));
        }
    }
    assert!(wrong.is_empty(), "x{bits} {flags:?}:\n{}", wrong.join("\n"));
    Some((bytes, symbols))
}

/// The first call of the prologue at `va` goes to `target`.
fn prologue_calls(image: &vect_image::Image, va: u64, target: u64) -> bool {
    let mut at = va;
    for _ in 0..8 {
        let Some(raw) = image.bytes_at(at, 15) else { return false };
        let i = Decoder::with_ip(32, &raw, at, DecoderOptions::NONE).decode();
        if i.flow_control() == FlowControl::Call {
            return i.near_branch_target() == target;
        }
        if i.flow_control() != FlowControl::Next {
            return false;
        }
        at = i.next_ip();
    }
    false
}

// Facts shared by the /O2 builds (and /O1 /GS). At /O2 the guard's three
// catches end in `throw;` or the noreturn call: rdex says they never return,
// and E3 proves each (the static throw since rdex E.9).
const O2: [Case; 7] = [
    case("eh_multi_cleanup", Proven, "states 3 [-1 0 1]"),
    case("eh_branch_state", Proven, "states 1 [-1]"),
    case("eh_loop", Proven, "states 1 [-1]"),
    case("eh_prolog_helper", Proven, "states 2 [-1 0]"),
    case("eh_guard", Proven, "states 3 [-1 0 -1]; try 0..=1/2 [N N N]"),
    // Must stay PARTIAL after E4: the catch continues in the function.
    case("eh_catch_returns", Try, "states 2 [-1 -1]; try 0..=0/1 [E1]"),
    // Must stay PARTIAL after E4: two continuations, chosen by the value.
    case("eh_catch_select", Try, "states 2 [-1 -1]; try 0..=0/1 [E2]"),
];

// At /Od the code after the noreturn call is still laid out, so rdex reports
// one (unreachable) continuation for that guard catch as `Exact`: an upper
// bound, not "returns". The rethrowing ones end at the static throw (E.9).
const OD: [Case; 7] = [
    case("eh_multi_cleanup", Proven, "states 3 [-1 0 1]"),
    case("eh_branch_state", Proven, "states 1 [-1]"),
    case("eh_loop", Proven, "states 1 [-1]"),
    case("eh_prolog_helper", Proven, "states 2 [-1 0]"),
    case("eh_guard", Try, "states 3 [-1 0 -1]; try 0..=1/2 [N E1 N]"),
    case("eh_catch_returns", Try, "states 2 [-1 -1]; try 0..=0/1 [E1]"),
    case("eh_catch_select", Try, "states 2 [-1 -1]; try 0..=0/1 [E2]"),
];

// `noexcept` under /EHsc registers a frame with no states: no note, as for a
// function without EH. Under /EHa it gets one state, proven.
const NOEXCEPT_SC: Case = case("eh_noexcept", Absent, "states 0 []");
const NOEXCEPT_A: Case = case("eh_noexcept", Proven, "states 1 [-1]");

fn check(flags: &[&str], cases: &[Case], noexcept: Case) -> Option<Built> {
    let mut all = cases.to_vec();
    all.push(noexcept);
    check_build(32, flags, &all)
}

#[test]
fn eh_flow_x86_o2_ehsc() {
    check(&["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"], &O2, NOEXCEPT_SC);
}

#[test]
fn eh_flow_x86_od_ehsc() {
    check(&["/Od", "/GS-", "/Oy-", "/EHsc", "/MT"], &OD, NOEXCEPT_SC);
}

// /EHa: same tables as /EHsc on the day of recording except `noexcept`.
#[test]
fn eh_flow_x86_o2_eha() {
    check(&["/O2", "/GS-", "/Oy-", "/EHa", "/MT"], &O2, NOEXCEPT_A);
}

#[test]
fn eh_flow_x86_od_eha() {
    check(&["/Od", "/GS-", "/Oy-", "/EHa", "/MT"], &OD, NOEXCEPT_A);
}

/// Case 4: /O1 with /GS makes MSVC set the frame up in `__EH_prolog3`
/// (`__EH_prolog3_catch` with a try); /O1 /GS- picks the older `__EH_prolog`.
/// Every EH function of this build uses the helper, and the decompiler today
/// also reports an unbalanced frame for it (E2).
#[test]
fn eh_flow_x86_o1_gs_eh_prolog3() {
    let flags = ["/O1", "/GS", "/Oy-", "/EHsc", "/MT"];
    let Some((bytes, symbols)) = check(&flags, &O2, NOEXCEPT_SC) else { return };
    let (db, img) = vect_db::open(&bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    for Case { func, facts, .. } in O2 {
        let va = entry(&symbols, func);
        let tries = facts.is_some_and(|f| f.contains("; try "));
        let helper = if tries { "__EH_prolog3_catch" } else { "__EH_prolog3" };
        assert!(prologue_calls(image, va, symbols[helper]), "/O1 /GS {func}: no {helper}");
    }
}

/// x64 twins of 1, 5 and 6 (E6): no EH note and `done` today.
#[test]
fn eh_flow_x64_o2_ehsc_twins() {
    let cases = [x64("eh_multi_cleanup"), x64("eh_guard"), x64("eh_catch_returns")];
    check_build(64, &["/O2", "/GS-", "/EHsc", "/MT"], &cases);
}
