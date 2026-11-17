//! x86 `void` against `int`: what a caller does with `eax` after a call
//! (`CallerSite::ret_lo`), and the return decided by the demand over the
//! callers' graph and by the function's own exits, where a void callee's
//! clobber is no result and a call that keeps `eax` is transparent.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::high::Stmt;
use vect_decomp::{
    Abi, Confidence, Convention, Demand, HighHalf, Return, ReturnHints, Signature, ValueKind,
    analyze_frame, build_high, caller_site, caller_sites_kept, infer_signature,
    infer_signature_with,
};
use vect_ir::{OpCode, SsaFunc};

const G: u64 = ORIGIN32 + 0x1000;
const COOKIE: u64 = ORIGIN32 + 0x1100;

fn calls(ssa: &SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

fn ret_lo(ssa: &SsaFunc) -> HighHalf {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    caller_site(ssa, &frame, &abi, calls(ssa)[0]).expect("site").ret_lo
}

/// `void g(void)`, cdecl.
fn void_sig() -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(32));
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.confidence = Confidence::Confirmed;
    s
}

/// `int g(void)`, cdecl.
fn int_sig() -> Signature {
    let mut s = void_sig();
    s.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    s
}

/// `callees` by call address, as `infer_signature` takes them.
fn ret_of(ssa: &SsaFunc, callees: &[(u64, &Signature)], hints: &ReturnHints) -> Option<Return> {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    infer_signature_with(ssa, &frame, &abi, callees, &[], hints, budget()).value.ret
}

#[test]
fn a_later_write_of_eax_is_no_read() {
    let ssa = build(32, |a| {
        a.call(G)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    assert_eq!(ret_lo(&ssa), HighHalf::Unused);
}

#[test]
fn an_operation_on_eax_reads_it() {
    let ssa = build(32, |a| {
        a.call(G)?;
        a.mov(dword_ptr(ecx), eax)?;
        a.ret()
    });
    assert_eq!(ret_lo(&ssa), HighHalf::Read);
}

#[test]
fn eax_returned_as_is_is_forwarded() {
    let ssa = build(32, |a| {
        a.call(G)?;
        a.ret()
    });
    assert_eq!(ret_lo(&ssa), HighHalf::Forwarded);
}

#[test]
fn returned_where_another_path_returns_its_own_integer_is_read() {
    // `return c ? g() : 5;`
    let ssa = build(32, |a| {
        let (mut other, mut exit) = (a.create_label(), a.create_label());
        a.test(ecx, ecx)?;
        a.je(other)?;
        a.call(G)?;
        a.jmp(exit)?;
        a.set_label(&mut other)?;
        a.mov(eax, 5)?;
        a.set_label(&mut exit)?;
        a.ret()
    });
    assert_eq!(ret_lo(&ssa), HighHalf::Read);
}

/// `g(); return;` — what `eax` holds at the exit is `g`'s.
fn forwarding() -> SsaFunc {
    build(32, |a| {
        a.call(G)?;
        a.ret()
    })
}

#[test]
fn a_void_callee_clobber_at_the_exit_is_no_result() {
    let ssa = forwarding();
    let g = void_sig();
    let at = calls(&ssa)[0];
    assert_eq!(ret_of(&ssa, &[(at, &g)], &ReturnHints::default()), None);
}

#[test]
fn an_int_callee_passed_on_is_the_result_and_high_binds_it() {
    let ssa = forwarding();
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let g = int_sig();
    let at = calls(&ssa)[0];
    let sig = infer_signature(&ssa, &frame, &abi, &[(at, &g)], &[], budget()).value;
    assert_eq!(sig.ret.map(|r| r.kind), Some(ValueKind::Int), "{sig:?}");
    let high = build_high(&ssa, &frame, &abi, &sig, &[(G, g)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
}

#[test]
fn an_unknown_callee_passed_on_is_bound_by_high() {
    // `return import();` through an IAT slot without a signature.
    let ssa = build(32, |a| {
        a.call(dword_ptr(0x40_5000))?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let ret = sig.ret.expect("an unknown callee's eax counts as the function's own");
    assert_eq!((ret.kind, ret.confidence), (ValueKind::Int, Confidence::Hypothesis));
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget());
    let bound = high
        .value
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .any(|s| matches!(s, Stmt::Call { ret: Some(_), .. }));
    assert!(bound, "{:#?}", high.value.blocks);
}

#[test]
fn nobody_needing_the_result_makes_the_function_void() {
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(ecx))?;
        a.ret()
    });
    let unused = ReturnHints { demand: Demand::Unused, kept: Vec::new() };
    assert_eq!(ret_of(&ssa, &[], &unused), None);
    let read = ReturnHints { demand: Demand::Read, kept: Vec::new() };
    let r = ret_of(&ssa, &[], &read).expect("a reading caller confirms the return");
    assert_eq!((r.kind, r.confidence), (ValueKind::Int, Confidence::Confirmed));
}

/// `mov eax, 1; call cookie_check; ret` — the /GS epilogue.
fn cookie_epilogue() -> SsaFunc {
    build(32, |a| {
        a.mov(eax, 1)?;
        a.call(COOKIE)?;
        a.ret()
    })
}

#[test]
fn a_call_keeping_eax_passes_the_value_before_it() {
    let ssa = cookie_epilogue();
    let cookie = void_sig();
    let callees = [(calls(&ssa)[0], &cookie)];
    assert_eq!(ret_of(&ssa, &callees, &ReturnHints::default()), None);
    let kept = ReturnHints { demand: Demand::Unknown, kept: calls(&ssa) };
    let r = ret_of(&ssa, &callees, &kept).expect("eax set before the kept call");
    assert_eq!(r.kind, ValueKind::Int);
}

#[test]
fn a_result_returned_through_a_call_keeping_eax_is_forwarded() {
    // `return g();` with the cookie check between the call and `ret`.
    let ssa = build(32, |a| {
        a.call(G)?;
        a.call(COOKIE)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let at = calls(&ssa);
    let site = |kept: &[u64]| {
        caller_sites_kept(&ssa, &frame, &abi, &at[..1], kept)[0].clone().expect("site").ret_lo
    };
    assert_eq!(site(&[]), HighHalf::Unused);
    assert_eq!(site(&at[1..]), HighHalf::Forwarded);
}
