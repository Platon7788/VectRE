//! x86 `edx:eax` return width: a caller reading EDX confirms it, callers that
//! never touch EDX narrow it to a word (a guess) when they are every call,
//! and an EDX the function itself consumes is a leftover, not the high half.
mod common;
use common::{ORIGIN32, budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Demand, ReturnHints, ValueKind, analyze_frame, caller_site, infer_signature,
    infer_signature_with,
};
use vect_ir::OpCode;

#[test]
fn eax_only_callers_that_are_every_call_narrow_an_own_code_edx_eax_return() {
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
        // The site given is every call of the callee: no caller reads or
        // forwards EDX, the high half is dead.
        let complete =
            ReturnHints { demand: Demand::Read, callers_complete: true, ..Default::default() };
        let sites = std::slice::from_ref(&site);
        let result = infer_signature_with(&callee, &frame, &abi, &[], sites, &complete, budget());
        assert!(result.done);
        let ret = result.value.ret.unwrap();
        assert_eq!(ret.size, 4, "no caller reads or forwards EDX: the high half is dead");
        // A guess against the own EDX: the callers prove only that the
        // image needs the low word (X86R: `_aullrem` was `Int:4 Confirmed`).
        assert_eq!(ret.confidence, Confidence::Hypothesis, "the own EDX is a high half");
        // Not known to be every call (an address taken: a vtable slot, a
        // callback): an unseen caller may read EDX.
        let result = infer_signature(&callee, &frame, &abi, &[], sites, budget());
        assert_eq!(result.value.ret.map(|r| r.size), Some(8), "unseen callers");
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
    // Own evidence counts only in the shape of a high half: the upper word of
    // a wider value (`mul`), a constant, or the high half of a double-word
    // operation beside its low half (`word_pair`). A loaded EDX without a
    // caller that reads it is no evidence (a switch index or an address
    // looks the same) — unless it is the word above `eax`'s (`return x;` of
    // an `__int64 x`).
    let wide = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mul(dword_ptr(esp + 8))?;
        a.ret()
    });
    let frame = analyze_frame(&wide, &abi, budget()).value;
    let ret = infer_signature(&wide, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
    assert_eq!(ret.size, 8, "the high word of a product stays the high half");
    for (lo, hi) in [(8, 4), (4, 0x0C), (4, 4)] {
        let loaded = build(32, |a| {
            a.mov(eax, dword_ptr(esp + lo))?;
            a.mov(edx, dword_ptr(esp + hi))?;
            a.ret()
        });
        let frame = analyze_frame(&loaded, &abi, budget()).value;
        let ret = infer_signature(&loaded, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
        assert_eq!(ret.size, 4, "{lo} {hi}: a loaded EDX without a reading caller is a leftover");
    }
    let pair = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.ret()
    });
    let frame = analyze_frame(&pair, &abi, budget()).value;
    let ret = infer_signature(&pair, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
    assert_eq!(ret.size, 8, "the word above eax's: the high half of an __int64");
    // A high half on one exit only: the other exit leaves the entry EDX, so
    // compiled code never meant EDX:EAX (a pointer function with one
    // product path).
    let one_path = build(32, |a| {
        let mut other = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.je(other)?;
        a.mul(dword_ptr(esp + 8))?;
        a.ret()?;
        a.set_label(&mut other)?;
        a.mov(eax, 1)?;
        a.ret()
    });
    let frame = analyze_frame(&one_path, &abi, budget()).value;
    let ret = infer_signature(&one_path, &frame, &abi, &[], &[], budget()).value.ret.unwrap();
    assert_eq!(ret.size, 4, "EDX untouched on one exit: no EDX:EAX return");
}
