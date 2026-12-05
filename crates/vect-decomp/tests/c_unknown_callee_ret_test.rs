//! A call to a callee with no signature (an unresolved indirect call, an
//! undecorated import) whose integer return register the caller reads is a
//! call with a result: `eax` is volatile, so the value read after the call is
//! what the callee returned. The C pointer cast then names that type.
mod common;

use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::high::Stmt;
use vect_decomp::{Abi, analyze_frame, build_high, build_structure, emit_c, infer_signature};

#[test]
fn the_read_eax_of_an_unknown_indirect_call_is_its_result() {
    // return f(x) + 1, `f` in a stack argument.
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.call(eax)?;
        a.add(eax, 1)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    let ret = high
        .value
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { ret, .. } => Some(*ret),
            _ => None,
        })
        .expect("the call");
    assert!(ret.is_some(), "{:?}", high.value.blocks);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(c.text.contains("((uint32_t (*)(void))"), "{}", c.text);
}

#[test]
fn an_unread_eax_of_an_unknown_call_is_no_result() {
    // f(); return 0;
    let ssa = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.call(eax)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    let sig = infer_signature(&ssa, &frame.value, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    assert!(c.text.contains("((void (*)(void))"), "{}", c.text);
}

#[test]
fn xmm0_after_an_integer_callee_is_no_argument_of_an_unknown_call() {
    // Win64: `f()` returns an integer; `g` (no signature) follows. `xmm0` is
    // `f`'s leftover, not a float result passed on to `g`.
    let f = common::ORIGIN + 0x1000;
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.mov(rbx, rcx)?;
        a.call(f)?;
        a.call(rbx)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget());
    let mut f_sig = vect_decomp::Signature::bottom(&abi);
    f_sig.ret = Some(vect_decomp::Return {
        kind: vect_decomp::ValueKind::Int,
        size: 8,
        confidence: vect_decomp::Confidence::Confirmed,
    });
    f_sig.confidence = vect_decomp::Confidence::Confirmed;
    let refs = [(f, &f_sig)];
    let sig = infer_signature(&ssa, &frame.value, &abi, &refs, &[], budget()).value;
    let callees = [(f, f_sig.clone())];
    let high = build_high(&ssa, &frame.value, &abi, &sig, &callees, budget());
    let g_args = high
        .value
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: vect_decomp::high::CallTarget::Indirect(_), args, .. } => {
                Some(args.len())
            }
            _ => None,
        })
        .expect("the call of g");
    assert_eq!(g_args, 0, "{:?}", high.value.blocks);
}
