//! x86 `edx:eax` return width: a caller reading EDX confirms it, callers that
//! never touch EDX narrow it to a word, and an EDX the function itself
//! consumes is a leftover, not the high half.
mod common;
use common::{ORIGIN32, budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, Confidence, ValueKind, analyze_frame, caller_site, infer_signature};
use vect_ir::OpCode;

#[test]
fn eax_only_callers_narrow_an_own_code_edx_eax_return() {
    for high_half in [0_u32, 1, 0x7FFF_FFFF, 0xFFFF_FFFF] {
        let abi = Abi::for_bits(32);
        let callee = build(32, |a| {
            a.mov(eax, 17)?;
            a.mov(edx, high_half)?;
            a.ret()
        });
        // `mov edx, 0` rebuilds the 8-byte slot from the old upper bytes —
        // not a read of the callee's EDX.
        let caller = build(32, |a| {
            a.call(ORIGIN32 + 0x1000)?;
            a.add(eax, 3)?;
            a.mov(edx, 0)?;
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
        assert_eq!(ret.size, 4, "no caller reads or forwards EDX: the high half is dead");
        assert_eq!(ret.confidence, Confidence::Confirmed, "the caller reads EAX");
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

fn call_site_of(caller: &vect_ir::SsaFunc, abi: &Abi) -> vect_decomp::CallerSite {
    let frame = analyze_frame(caller, abi, budget()).value;
    let at =
        caller.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).unwrap().addr;
    caller_site(caller, &frame, abi, at).unwrap()
}

#[test]
fn a_caller_reading_edx_confirms_an_edx_eax_return() {
    let abi = Abi::for_bits(32);
    let callee = build(32, |a| {
        a.mov(eax, 17)?;
        a.mov(edx, 5)?;
        a.ret()
    });
    let caller = build(32, |a| {
        a.call(ORIGIN32 + 0x1000)?;
        a.mov(ecx, edx)?;
        a.add(eax, ecx)?;
        a.ret()
    });
    let site = call_site_of(&caller, &abi);
    assert_eq!(site.ret_hi, vect_decomp::HighHalf::Read);
    let frame = analyze_frame(&callee, &abi, budget()).value;
    let ret = infer_signature(&callee, &frame, &abi, &[], &[site], budget()).value.ret.unwrap();
    assert_eq!((ret.size, ret.confidence), (8, Confidence::Confirmed));
}

#[test]
fn a_caller_forwarding_edx_leaves_the_width_to_the_callee() {
    let abi = Abi::for_bits(32);
    let caller = build(32, |a| {
        a.call(ORIGIN32 + 0x1000)?;
        a.ret()
    });
    assert_eq!(call_site_of(&caller, &abi).ret_hi, vect_decomp::HighHalf::Forwarded);
}

#[test]
fn an_edx_the_function_consumes_is_not_the_high_half() {
    let abi = Abi::for_bits(32);
    let callee = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(edx))?;
        a.ret()
    });
    let frame = analyze_frame(&callee, &abi, budget()).value;
    let ret = infer_signature(&callee, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
    assert_eq!(ret.size, 4, "EDX was an address, consumed by the load");
    let wide = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.ret()
    });
    let frame = analyze_frame(&wide, &abi, budget()).value;
    let ret = infer_signature(&wide, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
    assert_eq!(ret.size, 8, "EDX computed only for the exit stays the high half");
}
