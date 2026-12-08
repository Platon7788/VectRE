//! EH-FLOW E3: the exception-path summary (`vect_db::eh_summary`) on the
//! MSVC fixtures, and byte patches that each break one proven part.
//!
//! - `eh_multi_cleanup`: unwinding out of each state destroys one `Tracer`.
//!   The object's place is checked against the body, not against rdex: the
//!   constructor of the object of state `s` stores tag `s + 1` at it (inline,
//!   or as `push s + 1; lea ecx, [ebp+d]; call`).
//! - `eh_guard`: at /O2 the clause that calls `eh_fatal` ends at a trap and
//!   the rethrowing ones at the static `_CxxThrowException` of /MT (rdex
//!   E.9 knows it by what it does): all three are proven never to resume. At
//!   /Od the rethrowing ones are proven too; the `eh_fatal` one keeps its
//!   laid-out continuation and is not.
//! - `eh_catch_returns`, `eh_catch_select`: a clause resumes the function:
//!   PARTIAL.

use std::collections::BTreeMap;

use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use rdex::facts::{FuncletExit, NoReturnBasis, X86CxxFrame};
use vect_db::queries::Function;
use vect_db::{CatchPartial, EhSummary, OnUnwind, UnwindRefusal};

use super::eh_states_neg::{code, patch};
use super::{build, entry, instruction};

const O2: [&str; 5] = ["/O2", "/GS-", "/Oy-", "/EHsc", "/MT"];
const OD: [&str; 5] = ["/Od", "/GS-", "/Oy-", "/EHsc", "/MT"];
const NOP: u8 = 0x90;
const RET: u8 = 0xc3;

fn summary(bytes: &[u8], va: u64) -> EhSummary {
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    vect_db::eh_summary(&db, img, Function::new(&db, va)).expect("an x86 C++ EH frame")
}

/// rdex's frame of the function at `va`, read in the image's context, and
/// the image base.
pub(super) fn frame(bytes: &[u8], va: u64) -> (X86CxxFrame, u64) {
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    let pe = image.pe().expect("PE fixture");
    let helpers = vect_db::crt_helpers(&db, img);
    let context = rdex::facts::CxxContext::new(pe, helpers.as_deref());
    let rva = u32::try_from(va - image.base()).unwrap();
    let frame = rdex::facts::x86_cxx_frame_in(pe, rva, &context).expect("FuncInfo");
    (frame.expect("a frame"), image.base())
}

/// `bytes` with the instruction at `va` replaced by `new` and NOPs.
fn replace(bytes: &[u8], va: u64, new: &[u8]) -> Vec<u8> {
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    let old = instruction(image, va).expect("an instruction");
    let mut new = new.to_vec();
    new.resize(old.len(), NOP);
    patch(bytes, image, va, old.next_ip(), &new)
}

/// Whether the body constructs the object of `tag` at `[ebp+disp]`: stores
/// `tag` there, as an immediate or from a register last set to it (the
/// inlined constructor), or passes `[ebp+disp]` in `ecx` right after
/// pushing `tag` (the called one). The body is read in address order.
fn constructed(body: &[Instruction], disp: i32, tag: u32) -> bool {
    let at = |i: &Instruction| {
        i.memory_base() == Register::EBP
            && i.memory_index() == Register::None
            && i.memory_displacement32() as i32 == disp
    };
    let imm = |i: &Instruction, k: u32| {
        matches!(i.op_kind(k), OpKind::Immediate32 | OpKind::Immediate8to32)
            .then(|| i.immediate(k) as u32)
    };
    let mut consts: BTreeMap<Register, u32> = BTreeMap::new();
    for i in body {
        if i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Memory && at(i) {
            let value = match i.op1_kind() {
                OpKind::Register => consts.get(&i.op1_register()).copied(),
                _ => imm(i, 1),
            };
            if value == Some(tag) {
                return true;
            }
        }
        if i.op0_kind() == OpKind::Register {
            let r = i.op0_register();
            match (i.mnemonic(), imm(i, 1)) {
                (Mnemonic::Mov, Some(v)) if i.op_count() == 2 => consts.insert(r, v),
                _ => consts.remove(&r),
            };
        }
        if i.mnemonic() == Mnemonic::Call {
            for r in [Register::EAX, Register::ECX, Register::EDX] {
                consts.remove(&r);
            }
        }
    }
    body.windows(2).any(|w| {
        w[0].mnemonic() == Mnemonic::Push
            && imm(&w[0], 0) == Some(tag)
            && w[1].mnemonic() == Mnemonic::Lea
            && w[1].op0_register() == Register::ECX
            && at(&w[1])
    })
}

/// /O2: the cleanup's destructors, the guard's clauses, the PARTIAL
/// controls, and one patch each that breaks a destructor funclet and the
/// trap that ends a proven clause.
#[test]
fn eh_summary_x86_o2() {
    let Some((bytes, symbols)) = build("eh_flow", 32, &O2) else { return };
    check_cleanup(&bytes, &symbols);
    check_guard(&bytes, &symbols);
    for func in ["eh_catch_returns", "eh_catch_select"] {
        let s = summary(&bytes, entry(&symbols, func));
        assert!(!s.proven(), "{func}: {s:#?}");
        assert!(
            s.catches
                .iter()
                .any(|c| matches!(&c.verdict, Err(CatchPartial::Resumes { at }) if !at.is_empty())),
            "{func}: a clause resumes: {:#?}",
            s.catches
        );
    }
}

fn check_cleanup(bytes: &[u8], symbols: &BTreeMap<String, u64>) {
    let va = entry(symbols, "eh_multi_cleanup");
    let s = summary(bytes, va);
    assert!(s.proven(), "{s:#?}");
    let states = s.states.as_ref().unwrap();
    let body = code(bytes, va);
    assert_eq!(s.unwind.len(), 3, "{:#?}", s.unwind);
    let mut dtors = Vec::new();
    for step in &s.unwind {
        let Ok(OnUnwind::Destroy { disp, frame, dtor }) = step.action else {
            panic!("state {}: {:?}", step.state, step.action);
        };
        let tag = u32::try_from(step.state + 1).unwrap();
        assert!(
            constructed(&body, disp, tag),
            "state {}: no Tracer({tag}) at [ebp{disp:+}]",
            step.state
        );
        // A local below the record, or an argument's slot reused (/O2).
        let local = frame < states.record;
        assert!(local || frame >= 4, "state {}: {frame} not in the frame", step.state);
        dtors.push(dtor);
    }
    dtors.dedup();
    assert_eq!(dtors.len(), 1, "one destructor: {dtors:x?}");
    if let Some(&dtor) = symbols.get("??1Tracer@@QAE@XZ") {
        assert_eq!(dtors[0], dtor);
    }
    // A destructor funclet broken: its `lea ecx, [ebp+d]` becomes `mov ecx,
    // eax`, an `ecx` from no constant and no frame. The step is refused as a
    // body; the other states stay proven.
    let (rdex, base) = frame(bytes, va);
    let funclet = rdex.unwind_funclets[0].as_ref().expect("a funclet").action_rva;
    let funclet = base + u64::from(funclet);
    let broken = summary(&replace(bytes, funclet, &[0x8b, 0xc8]), va);
    assert_eq!(broken.unwind[0].action, Err(UnwindRefusal::UnwindBody { funclet }));
    assert!(broken.unwind[1..].iter().all(|u| u.action.is_ok()), "{:#?}", broken.unwind);
    assert!(!broken.proven());
    // The `lea` gone: a bare jump, `ecx` not set by the funclet. rdex E.11
    // names it a call with no argument; nothing is said of `ecx`.
    let bare = summary(&replace(bytes, funclet, &[]), va);
    assert!(
        matches!(&bare.unwind[0].action, Ok(OnUnwind::CallWith { this: None, args, .. }) if args.is_empty()),
        "{:?}",
        bare.unwind[0].action
    );
    // The object moved onto the record's handler word (`[ebp-8]`): no
    // object's place.
    let lea = instruction_bytes(bytes, funclet);
    assert_eq!(lea[..2], [0x8d, 0x4d], "lea ecx, [ebp+disp8]");
    let moved = summary(&replace(bytes, funclet, &[0x8d, 0x4d, 0xf8]), va);
    assert_eq!(moved.unwind[0].action, Err(UnwindRefusal::OutsideFrame { disp: -8 }));
}

/// The bytes of the instruction at `va`.
fn instruction_bytes(bytes: &[u8], va: u64) -> Vec<u8> {
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    let image = img.parsed(&db);
    let len = instruction(image, va).expect("an instruction").len();
    image.bytes_at(va, len).expect("mapped").into_owned()
}

fn check_guard(bytes: &[u8], symbols: &BTreeMap<String, u64>) {
    let va = entry(symbols, "eh_guard");
    let s = summary(bytes, va);
    assert!(s.states.is_ok(), "{:?}", s.states);
    // `catch (const char *)` ends at the trap after `eh_fatal`; the two
    // rethrowing clauses at the static `_CxxThrowException` of /MT, which
    // rdex (E.9) names as a call that does not return, by what its body
    // does. All three are proven.
    let verdicts: Vec<Result<(), String>> = s
        .catches
        .iter()
        .map(|c| c.verdict.as_ref().map(|_| ()).map_err(|p| p.reason().to_owned()))
        .collect();
    assert_eq!(verdicts, [Ok(()), Ok(()), Ok(())], "{:#?}", s.catches);
    assert!(s.proven(), "{s:#?}");
    let (rdex, _) = frame(bytes, va);
    for clause in [0, 2] {
        let walk = rdex.try_blocks[0].handlers[clause].funclet.clone().expect("a walk");
        assert!(
            walk.exits.iter().all(|e| matches!(
                e,
                FuncletExit::NoReturnCall {
                    basis: NoReturnBasis::RaisesCxx | NoReturnBasis::RaisesCxxAssumingEspBelowFrame,
                    ..
                }
            )),
            "clause {clause}: {:#?}",
            walk.exits
        );
    }
    let (db, img) = vect_db::open(bytes).expect("open EH-FLOW fixture");
    let c = vect_db::decompile(&db, img, Function::new(&db, va)).value.text.clone();
    assert!(c.contains("never resumes: throws (static _CxxThrowException, "), "{c}");
    assert!(c.contains("never resumes: traps"), "{c}");
    // The proven clause's trap made a plain return: it resumes.
    let (rdex, base) = frame(bytes, va);
    let walk = rdex.try_blocks[0].handlers[1].funclet.clone().expect("a walk");
    let trap = walk
        .exits
        .iter()
        .find_map(|e| match e {
            FuncletExit::Trap { at, .. } => Some(base + u64::from(*at)),
            _ => None,
        })
        .expect("the trap after eh_fatal");
    let patched = summary(&replace(bytes, trap, &[RET]), va);
    assert!(patched.catches[1].verdict.is_err(), "{:#?}", patched.catches[1]);
    assert!(!patched.proven());
}

/// /Od: the rethrowing clauses of the guard end at the static throw and are
/// proven; the `eh_fatal` one keeps its one laid-out continuation (an upper
/// bound): the function is not proven.
#[test]
fn eh_summary_x86_od_guard_resumes() {
    let Some((bytes, symbols)) = build("eh_flow", 32, &OD) else { return };
    let s = summary(&bytes, entry(&symbols, "eh_guard"));
    assert_eq!(s.catches.len(), 3);
    assert!(s.catches[0].verdict.is_ok() && s.catches[2].verdict.is_ok(), "{:#?}", s.catches);
    let fatal = &s.catches[1];
    assert!(
        matches!(&fatal.verdict, Err(CatchPartial::Resumes { at }) if at.len() == 1),
        "{fatal:#?}"
    );
    assert!(!s.proven());
}
