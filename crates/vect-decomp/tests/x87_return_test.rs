//! x86 `double` returns in `ST0`: the callee's `fld qword [x]; ret` is a
//! float return, the caller's `call f; fstp qword [y]` reads it, and x87
//! stack moves alone (a push copying `ST0` into `ST1`, a pop moving `ST1`
//! back) are neither.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, eval_high, infer_signature, undefined_reads,
};
use vect_ir::{OpCode, SsaFunc, Varnode};
use vect_vir_interp::states::states;

const F32: u64 = ORIGIN32 + 0x1000;
const OUT: u64 = 0x40_5000;

fn sig_of(ssa: &SsaFunc, callees: &[(u64, &Signature)]) -> Signature {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let p = infer_signature(ssa, &frame, &abi, callees, &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

#[test]
fn fld_before_ret_is_a_double_return() {
    let ssa = build(32, |a| {
        a.fld(qword_ptr(esp + 4))?;
        a.ret()
    });
    let ret = sig_of(&ssa, &[]).ret.expect("a return");
    assert_eq!((ret.kind, ret.size), (ValueKind::Float, 8));
}

#[test]
fn a_stack_move_before_ret_is_no_return() {
    // `fld x; fstp y` leaves in ST0 what was in ST1 on entry.
    let ssa = build(32, |a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fstp(qword_ptr(OUT))?;
        a.ret()
    });
    assert_eq!(sig_of(&ssa, &[]).ret, None);
}

/// `void g(void)`, cdecl.
fn void_callee(abi: &Abi) -> Signature {
    let mut s = Signature::bottom(abi);
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.confidence = Confidence::Confirmed;
    s
}

/// `double f(void)`, cdecl.
fn double_callee(abi: &Abi) -> Signature {
    let mut s = void_callee(abi);
    s.ret = Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed });
    s
}

fn call_at(ssa: &SsaFunc) -> u64 {
    ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).expect("a call").addr
}

#[test]
fn a_push_after_a_void_call_does_not_read_its_result() {
    // `g(); fld x; fstp y;` — the push copies the call's ST0 into ST1 and
    // the pop moves it back: nobody reads it.
    let ssa = build(32, |a| {
        a.call(F32)?;
        a.fld(qword_ptr(OUT))?;
        a.fstp(qword_ptr(OUT + 8))?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = vect_decomp::caller_site(&ssa, &frame, &abi, call_at(&ssa)).expect("site");
    assert_eq!(site.ret_used, None);
}

/// `y = f();` — the caller stores the callee's ST0.
fn caller() -> SsaFunc {
    build(32, |a| {
        a.call(F32)?;
        a.fstp(qword_ptr(OUT))?;
        a.xor(eax, eax)?;
        a.ret()
    })
}

#[test]
fn the_caller_stores_the_double_result_and_reads_nothing_undefined() {
    let ssa = caller();
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = vect_decomp::caller_site(&ssa, &frame, &abi, call_at(&ssa)).expect("site");
    assert_eq!(site.ret_used, Some(ValueKind::Float));
    let f = double_callee(&abi);
    let sig = sig_of(&ssa, &[(call_at(&ssa), &f)]);
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    assert!(
        !high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}",
        high.diagnostics
    );
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    assert!(undefined_reads(&c.text).unwrap().is_empty(), "{}", c.text);
    // `st0` holds a whole double: no word-width refusal on its variable.
    assert!(
        c.diagnostics.is_empty(),
        "{:?}
{}",
        c.diagnostics,
        c.text
    );
    // High and SSA store the same eight bytes.
    let mut compared = 0;
    for (i, st) in states().iter().take(8).enumerate() {
        let mut m_ssa = seed_machine(st, 32, None);
        let mut m_high = seed_machine(st, 32, None);
        let a = m_ssa.run_ssa(&ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_high(&mut m_high, &high.value, ssa.entry_addr, ssa.end);
        assert_eq!(a, b, "state #{i}");
        if a.is_err() {
            continue;
        }
        compared += 1;
        let out = Varnode::ram(OUT, 8);
        assert_eq!(m_ssa.read(&out).unwrap(), m_high.read(&out).unwrap(), "state #{i}");
    }
    assert!(compared > 0);
    // The void callee's version: the stored ST0 is a leftover, not a result.
    let g = void_callee(&abi);
    let sig = sig_of(&ssa, &[(call_at(&ssa), &g)]);
    assert!(sig.ret.is_none_or(|r| r.kind == ValueKind::Int), "{sig:?}");
}
