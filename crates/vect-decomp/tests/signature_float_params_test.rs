//! A parameter on an x86 stack is floating when everything the function does
//! with it is.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Convention, Param, ParamLoc, ReturnHints, Signature, ValueKind, analyze_frame,
    infer_signature_with,
};
use vect_ir::OpCode;

const G: u64 = ORIGIN32 + 0x1000;

/// The kind and the size of each parameter; calls have the signature `callee`.
fn params(
    callee: Option<&Signature>,
    code: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Vec<(ValueKind, u16)> {
    let ssa = build(32, code);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let ops = ssa.blocks.iter().flat_map(|b| &b.ops);
    let calls = ops.filter(|op| matches!(op.code, OpCode::Call | OpCode::CallInd));
    let callees: Vec<_> = calls.filter_map(|op| Some((op.addr, callee?))).collect();
    let hints = ReturnHints::default();
    let sig = infer_signature_with(&ssa, &frame, &abi, &callees, &[], &hints, budget()).value;
    sig.params.iter().map(|p| (p.kind, p.size)).collect()
}

fn takes(kind: ValueKind) -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.convention = Convention::Cdecl;
    sig.convention_confidence = vect_decomp::Confidence::Confirmed;
    sig.confidence = vect_decomp::Confidence::Confirmed;
    let loc = ParamLoc::Stack { offset: 4 };
    let confidence = vect_decomp::Confidence::Confirmed;
    sig.params = vec![Param { index: 0, loc, kind, size: 8, confidence }];
    sig
}

#[test]
fn arithmetic_makes_a_double_and_a_float() {
    let double = params(None, |a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fmul(qword_ptr(esp + 4))?;
        a.ret()
    });
    assert_eq!(double, [(ValueKind::Float, 8)]);
    let negated = params(None, |a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fchs()?;
        a.fadd(qword_ptr(esp + 4))?;
        a.ret()
    });
    assert_eq!(negated, [(ValueKind::Float, 8)]);
    let float = params(None, |a| {
        a.movss(xmm0, dword_ptr(esp + 4))?;
        a.mulss(xmm0, dword_ptr(esp + 8))?;
        a.movss(dword_ptr(ecx), xmm0)?;
        a.ret()
    });
    assert!(float.contains(&(ValueKind::Float, 4)), "{float:?}");
}

#[test]
fn one_integer_use_keeps_the_integer() {
    let sign = params(None, |a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fadd(qword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.ret()
    });
    assert!(sign.iter().all(|p| p.0 == ValueKind::Int), "{sign:?}");
}

#[test]
fn a_callee_decides_what_is_passed_on() {
    let forward = |callee: Option<&Signature>| {
        params(callee, |a| {
            a.fld(qword_ptr(esp + 4))?;
            a.sub(esp, 8)?;
            a.fstp(qword_ptr(esp))?;
            a.call(G)?;
            a.add(esp, 8)?;
            a.ret()
        })
    };
    assert_eq!(forward(Some(&takes(ValueKind::Float))), [(ValueKind::Float, 8)]);
    assert_eq!(forward(Some(&takes(ValueKind::Int))), [(ValueKind::Int, 8)]);
    assert_eq!(forward(None), [(ValueKind::Int, 8)]);
}
