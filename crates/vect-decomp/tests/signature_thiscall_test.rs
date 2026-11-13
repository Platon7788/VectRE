//! x86 `thiscall` (MSVC C++ methods): `this` in `ecx`, the rest on the stack,
//! the callee pops. `edx` is not a parameter — the `fastcall` model used to
//! add it to every method, and with it an undefined argument at each call
//! that follows another call.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, Convention, RCX, RDX};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{Confidence, ParamLoc, caller_site, infer_signature};
use vect_ir::OpCode;

fn call_addrs(ssa: &vect_ir::SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

#[test]
fn a_method_reading_ecx_and_popping_its_stack_is_thiscall_without_edx() {
    let abi = Abi::for_bits(32);
    let method = build(32, |a| {
        a.mov(eax, dword_ptr(ecx + 8))?;
        a.add(eax, dword_ptr(esp + 4))?;
        a.ret_1(4)
    });
    let fr = analyze_frame(&method, &abi, budget()).value;
    let s = infer_signature(&method, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        (s.convention, s.convention_confidence),
        (Convention::Thiscall, Confidence::Confirmed)
    );
    assert_eq!(s.count(), 2, "{:?}", s.params);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert_eq!(s.params[1].loc, ParamLoc::Stack { offset: 4 });
}

#[test]
fn a_method_calling_methods_takes_this_and_its_stack_argument_only() {
    let abi = Abi::for_bits(32);
    // `operator=(const T& other)`: base `operator=`, then a member's — the
    // second call follows the first, where `edx` is the first call's leftover.
    let callee = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(eax))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.mov(eax, ecx)?;
        a.ret_1(4)
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let callee_sig = infer_signature(&callee, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(callee_sig.convention, Convention::Thiscall);
    assert!(!callee_sig.params.iter().any(|p| p.loc == ParamLoc::Reg(RDX)));

    let caller = build(32, |a| {
        let mut base = a.create_label();
        a.push(esi)?;
        a.mov(esi, dword_ptr(esp + 8))?;
        a.push(edi)?;
        a.push(esi)?;
        a.mov(edi, ecx)?;
        a.call(base)?;
        a.lea(eax, dword_ptr(esi + 0x5C))?;
        a.lea(ecx, dword_ptr(edi + 0x5C))?;
        a.push(eax)?;
        a.call(base)?;
        a.mov(eax, edi)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.ret_1(4)?;
        a.set_label(&mut base)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(eax, dword_ptr(eax))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.mov(eax, ecx)?;
        a.ret_1(4)
    });
    let fr = analyze_frame(&caller, &abi, budget()).value;
    let sites = call_addrs(&caller);
    let callees: Vec<_> = sites.iter().map(|&at| (at, &callee_sig)).collect();
    let s = infer_signature(&caller, &fr, &abi, &callees, &[], budget()).value;
    assert_eq!(s.convention, Convention::Thiscall, "{:?}", s.params);
    assert_eq!(s.count(), 2, "{:?}", s.params);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert_eq!(s.params[1].loc, ParamLoc::Stack { offset: 4 });
}

#[test]
fn the_vtable_register_of_a_virtual_call_is_no_argument() {
    let abi = Abi::for_bits(32);
    // `mov edx, [ecx]; call [edx + 8]`: `edx` is the vtable, `ecx` is `this`.
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(ecx))?;
        a.call(dword_ptr(edx + 8))?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &fr, &abi, call_addrs(&ssa)[0]).unwrap();
    assert_eq!(site.placed_regs, vec![(0, vect_decomp::ValueKind::Int)], "only `this`");
    // A value written into `edx` for the callee stays an argument.
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, 5)?;
        a.mov(eax, dword_ptr(ecx))?;
        a.call(dword_ptr(eax + 8))?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &fr, &abi, call_addrs(&ssa)[0]).unwrap();
    assert_eq!(site.placed_regs.len(), 2, "{:?}", site.placed_regs);
}
