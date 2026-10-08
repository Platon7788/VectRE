//! Consuming a result's kind does not confirm its guessed multi-register width.
mod common;
use common::{ORIGIN32, budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, Confidence, ValueKind, analyze_frame, caller_site, infer_signature};
use vect_ir::OpCode;

#[test]
fn an_eax_reader_does_not_confirm_an_edx_eax_return() {
    for high_half in [0_u32, 1, 0x7FFF_FFFF, 0xFFFF_FFFF] {
        let abi = Abi::for_bits(32);
        let callee = build(32, |a| {
            a.mov(eax, 17)?;
            a.mov(edx, high_half)?;
            a.ret()
        });
        let caller = build(32, |a| {
            a.call(ORIGIN32 + 0x1000)?;
            a.add(eax, 3)?;
            a.ret()
        });
        let frame = analyze_frame(&caller, &abi, budget()).value;
        let at = caller
            .blocks
            .iter()
            .flat_map(|b| &b.ops)
            .find(|o| o.code == OpCode::Call)
            .unwrap()
            .addr;
        let site = caller_site(&caller, &frame, &abi, at).unwrap();
        assert_eq!(site.ret_used, Some(ValueKind::Int));
        let frame = analyze_frame(&callee, &abi, budget()).value;
        let result = infer_signature(&callee, &frame, &abi, &[], &[site], budget());
        assert!(result.done);
        let ret = result.value.ret.unwrap();
        assert_eq!(ret.size, 8, "retain the own-code width hypothesis");
        assert_eq!(ret.confidence, Confidence::Hypothesis, "the caller only confirms kind");
    }
}

#[test]
fn single_register_return_consumption_still_confirms_the_result() {
    for bits in [32, 64] {
        let abi = Abi::for_bits(bits);
        let callee = build(bits, |a| {
            a.mov(eax, 17)?;
            a.ret()
        });
        let caller = build(bits, |a| {
            if bits == 64 {
                a.sub(rsp, 40)?;
            }
            a.call(origin(bits) + 0x1000)?;
            a.add(eax, 3)?;
            if bits == 64 {
                a.add(rsp, 40)?;
            }
            a.ret()
        });
        let frame = analyze_frame(&caller, &abi, budget()).value;
        let at = caller
            .blocks
            .iter()
            .flat_map(|b| &b.ops)
            .find(|o| o.code == OpCode::Call)
            .unwrap()
            .addr;
        let site = caller_site(&caller, &frame, &abi, at).unwrap();
        let frame = analyze_frame(&callee, &abi, budget()).value;
        let result = infer_signature(&callee, &frame, &abi, &[], &[site], budget());
        assert_eq!(result.value.ret.unwrap().confidence, Confidence::Confirmed);
    }
}
