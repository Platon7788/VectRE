//! Loops, returns and conditions as C has them.
mod common;
use common::{budget, build};
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use vect_decomp::{Abi, analyze_frame, build_high, build_structure, emit_c, infer_signature};

fn c_of(code: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> String {
    let ssa = build(64, code);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    emit_c(&high, &st, &sig, common::ORIGIN, 64, None).text
}

#[test]
fn a_test_at_the_end_is_do_while() {
    let t = c_of(|a| {
        let mut top = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        a.add(eax, dword_ptr(rcx))?;
        a.add(rcx, 4)?;
        a.sub(edx, 1)?;
        a.jne(top)?;
        a.ret()
    });
    assert!(t.contains("do {") && t.contains("} while ("), "{t}");
    assert!(!t.contains("break") && !t.contains("while (1)"), "{t}");
}

#[test]
fn a_test_at_the_start_is_while() {
    let t = c_of(|a| {
        let (mut top, mut end) = (a.create_label(), a.create_label());
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        a.cmp(ecx, 9)?;
        a.jbe(end)?;
        a.shr(ecx, 1)?;
        a.add(eax, 1)?;
        a.jmp(top)?;
        a.set_label(&mut end)?;
        a.ret()
    });
    assert!(t.contains("while (") && !t.contains("while (1)") && !t.contains("break"), "{t}");
    assert!(t.contains(" >> 1") && !t.contains("__vect_shr"), "{t}");
}

#[test]
fn an_assigned_value_is_returned_at_once() {
    let t = c_of(|a| {
        a.mov(eax, ecx)?;
        a.imul_3(eax, edx, 5)?;
        a.add(eax, ecx)?;
        a.ret()
    });
    assert!(t.matches(';').count() <= 3 && t.contains("    return "), "{t}");
}
