//! x86 `__vectorcall`: MSVC's SSE2 math entry points
//! (`__libm_sse2_sin_precise`) take and return a `double` in `xmm0`. The
//! caller's argument is the low lane of `xmm0`, the result is read from
//! `xmm0` (not `st(0)`), and both print as eight-byte scalars.
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::xmm;
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Param, ParamLoc, Return, Signature, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, infer_signature, undefined_reads,
};
use vect_ir::OpCode;

const F32: u64 = common::ORIGIN32 + 0x1000;

/// `double f(double)` in `xmm0`, `__vectorcall`.
fn sin_like() -> Signature {
    let abi = Abi::for_bits(32);
    let mut s = Signature::bottom(&abi);
    s.convention = Convention::Vectorcall;
    s.convention_confidence = Confidence::Confirmed;
    s.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(xmm(0)),
        kind: ValueKind::Float,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    s.ret = Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed });
    s.confidence = Confidence::Confirmed;
    s
}

#[test]
fn the_argument_and_the_result_travel_in_xmm0() {
    // `*(double *)p = sin(*(double *)p);`
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.movsd_2(xmm0, qword_ptr(eax))?;
        a.push(esi)?;
        a.mov(esi, eax)?;
        a.call(F32)?;
        a.movsd_2(qword_ptr(esi), xmm0)?;
        a.pop(esi)?;
        a.ret()
    });
    let at = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| o.code == OpCode::Call)
        .expect("a call")
        .addr;
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let f = sin_like();
    let sig = infer_signature(&ssa, &frame, &abi, &[(at, &f)], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    assert!(
        !high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}",
        high.diagnostics
    );
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    let t = &c.text;
    assert!(c.diagnostics.is_empty(), "{:?}\n{t}", c.diagnostics);
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
}
