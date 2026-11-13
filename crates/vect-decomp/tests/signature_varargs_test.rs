//! Win64 `va_start`: a variadic function spills `rdx`/`r8`/`r9` into their
//! home slots and hands the address of the first variadic slot on. Those
//! spills are the `...`, not uses of fixed parameters.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX, RDX};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{Confidence, ParamLoc, infer_signature};

/// `int sprintf(char *buf, const char *fmt, ...)` the MSVC way: spill the
/// variadic registers, `lea r8, &home[2]`, call `vsprintf(buf, fmt, va)`.
fn sprintf_like() -> vect_ir::SsaFunc {
    build(64, |a| {
        let mut vsprintf = a.create_label();
        a.mov(qword_ptr(rsp + 0x10), rdx)?;
        a.mov(qword_ptr(rsp + 0x18), r8)?;
        a.mov(qword_ptr(rsp + 0x20), r9)?;
        a.sub(rsp, 0x28)?;
        a.lea(r8, qword_ptr(rsp + 0x40))?;
        a.call(vsprintf)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut vsprintf)?;
        a.mov(eax, dword_ptr(r8))?;
        a.add(rax, rcx)?;
        a.add(rax, rdx)?;
        a.ret()
    })
}

#[test]
fn spilled_variadic_registers_are_not_parameters() {
    let abi = Abi::for_bits(64);
    let f = sprintf_like();
    let fr = analyze_frame(&f, &abi, budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[], &[], budget()).value;
    // `fmt` is spilled below the floor and read through: confirmed. `buf`
    // only passes through to a callee without a signature: a hypothesis.
    // `r8`/`r9` are the `...`: no parameters at all.
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert_eq!(locs, [ParamLoc::Reg(RCX), ParamLoc::Reg(RDX)], "{:?}", s.params);
    assert_eq!(s.params[1].confidence, Confidence::Confirmed);
}

/// An Od function spilling its declared parameters and reading them back
/// takes no home address: every spilled register stays a parameter.
#[test]
fn spills_read_back_without_an_escaping_address_stay_parameters() {
    let abi = Abi::for_bits(64);
    let f = build(64, |a| {
        a.mov(qword_ptr(rsp + 0x08), rcx)?;
        a.mov(qword_ptr(rsp + 0x10), rdx)?;
        a.mov(qword_ptr(rsp + 0x18), r8)?;
        a.mov(rax, qword_ptr(rsp + 0x08))?;
        a.add(rax, qword_ptr(rsp + 0x10))?;
        a.add(rax, qword_ptr(rsp + 0x18))?;
        a.ret()
    });
    let fr = analyze_frame(&f, &abi, budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.confirmed_count(), 3, "{:?}", s.params);
}

/// `lua_isnumber`: `r8`'s home slot reused as the local `n` whose address
/// goes to `luaV_tonumber_(o, &n)`. Nothing spilled `r8` there: no `...`,
/// and the fixed parameters keep their evidence.
#[test]
fn a_home_slot_reused_as_an_escaping_local_is_not_variadic() {
    let abi = Abi::for_bits(64);
    let f = build(64, |a| {
        let mut tonumber = a.create_label();
        a.sub(rsp, 0x28)?;
        a.mov(rax, qword_ptr(rcx + rdx * 8))?;
        a.mov(rcx, rax)?;
        a.lea(rdx, qword_ptr(rsp + 0x40))?;
        a.call(tonumber)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut tonumber)?;
        a.mov(eax, dword_ptr(rdx))?;
        a.ret()
    });
    let fr = analyze_frame(&f, &abi, budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.confirmed_count(), 2, "{:?}", s.params);
}

/// `luaL_checkinteger`: `lua_tointegerx(L, arg, &isnum)` with `isnum` in
/// `r8`'s home slot, then `if (!isnum)` reads the slot. Win64 callers never
/// fill the home area, and nothing spilled `r8` there: the read is of the
/// local, not of a third parameter.
#[test]
fn reading_back_a_home_slot_the_function_never_spilled_is_no_parameter() {
    let abi = Abi::for_bits(64);
    let f = build(64, |a| {
        let mut tointegerx = a.create_label();
        a.sub(rsp, 0x28)?;
        a.lea(r8, qword_ptr(rsp + 0x40))?;
        a.call(tointegerx)?;
        a.mov(ecx, dword_ptr(rsp + 0x40))?;
        a.add(eax, ecx)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut tointegerx)?;
        a.mov(dword_ptr(r8), 1)?;
        a.mov(rax, rcx)?;
        a.add(rax, rdx)?;
        a.ret()
    });
    let fr = analyze_frame(&f, &abi, budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[], &[], budget()).value;
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert!(!locs.contains(&ParamLoc::Reg(vect_decomp::abi::R8)), "{:?}", s.params);
}
