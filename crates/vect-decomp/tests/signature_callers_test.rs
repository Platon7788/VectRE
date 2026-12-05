//! Win64: what a caller leaves in a register is no parameter of a callee that
//! never reads it. `movzx r8d, byte [rax+8]; and r8d, 3Fh` for a `switch`,
//! then `call index2value` in one of its cases made `r8` a hypothesis of
//! `index2value` and of every function passing its untouched `r8` on.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX, RDX};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{CallerSite, Confidence, ParamLoc, caller_site, infer_signature};
use vect_ir::OpCode;

fn first_call(ssa: &vect_ir::SsaFunc) -> u64 {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .unwrap()
}

/// A caller computing `r8` for its own test and calling with it still there.
fn leftover_r8_site(abi: &Abi) -> CallerSite {
    let caller = build(64, |a| {
        let mut callee = a.create_label();
        a.sub(rsp, 0x28)?;
        a.movzx(r8d, byte_ptr(rcx + 8))?;
        a.and(r8d, 0x3F)?;
        a.cmp(r8d, 6)?;
        a.call(callee)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let fr = analyze_frame(&caller, abi, budget()).value;
    let site = caller_site(&caller, &fr, abi, first_call(&caller)).unwrap();
    assert!(
        site.placed.iter().any(|&(i, _)| i == 2),
        "the caller does place r8: {:?}",
        site.placed
    );
    site
}

#[test]
fn a_register_the_callee_never_reads_is_no_parameter() {
    let abi = Abi::for_bits(64);
    let site = leftover_r8_site(&abi);
    // `index2value(L, idx)`: reads rcx and rdx, calls nothing.
    let callee = build(64, |a| {
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.movsxd(rdx, edx)?;
        a.lea(rax, qword_ptr(rax + rdx * 8))?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert_eq!(locs, [ParamLoc::Reg(RCX), ParamLoc::Reg(RDX)], "{:?}", s.params);
}

/// A callee making a call whose target's signature is unknown might pass the
/// register on: the caller's placement stays a hypothesis.
#[test]
fn a_callee_with_an_unknown_call_keeps_the_callers_hypothesis() {
    let abi = Abi::for_bits(64);
    let site = leftover_r8_site(&abi);
    let callee = build(64, |a| {
        let mut far = a.create_label();
        a.sub(rsp, 0x28)?;
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.add(rax, rdx)?;
        a.call(far)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut far)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    assert_eq!(s.count(), 3, "{:?}", s.params);
}

/// `v = case ? 5 : r9; f(.., v)`: the entry value reaches the callee's `r9`
/// through a φ. No operation reads it, yet the callee does: a parameter.
#[test]
fn an_entry_register_carried_through_a_phi_into_a_callee_is_a_parameter() {
    let abi = Abi::for_bits(64);
    let far_body = build(64, |a| {
        a.mov(rax, r9)?;
        a.ret()
    });
    let far_fr = analyze_frame(&far_body, &abi, budget()).value;
    let far_sig = infer_signature(&far_body, &far_fr, &abi, &[], &[], budget()).value;
    assert!(far_sig.params.iter().any(|p| p.loc == ParamLoc::Reg(vect_decomp::abi::R9)));
    let f = build(64, |a| {
        let mut join = a.create_label();
        let mut far = a.create_label();
        a.test(ecx, ecx)?;
        a.je(join)?;
        a.mov(r9d, 5)?;
        a.set_label(&mut join)?;
        a.sub(rsp, 0x28)?;
        a.call(far)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut far)?;
        a.ret()
    });
    let fr = analyze_frame(&f, &abi, budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[(first_call(&f), &far_sig)], &[], budget()).value;
    assert!(
        s.params.iter().any(|p| p.loc == ParamLoc::Reg(vect_decomp::abi::R9)),
        "{:?}",
        s.params
    );
}

/// `jmp f` in place of `call f; ret`: the tail target's signature speaks for
/// the registers it receives, as a call's does — a target reading `r8` makes
/// it a parameter, a target that does not leaves the caller's leftover out.
#[test]
fn a_tail_jump_hands_its_target_the_registers_like_a_call() {
    let abi = Abi::for_bits(64);
    // `if (t->x) return; jmp f` — f lies outside the function.
    let f = build(64, |a| {
        let mut out = a.create_label();
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.test(rax, rax)?;
        a.je(out)?;
        a.ret()?;
        a.set_label(&mut out)?;
        a.jmp(ORIGIN + 0x1000)
    });
    let fr = analyze_frame(&f, &abi, budget()).value;
    let tails = vect_decomp::tail_targets(&f, &fr);
    assert_eq!(tails.len(), 1, "one tail jump: {:?}", fr.tails);
    let r8_reader = build(64, |a| {
        a.mov(rax, r8)?;
        a.ret()
    });
    let rfr = analyze_frame(&r8_reader, &abi, budget()).value;
    let reads_r8 = infer_signature(&r8_reader, &rfr, &abi, &[], &[], budget()).value;
    let s = infer_signature(&f, &fr, &abi, &[(tails[0].0, &reads_r8)], &[], budget()).value;
    assert!(
        s.params.iter().any(|p| p.loc == ParamLoc::Reg(vect_decomp::abi::R8)),
        "{:?}",
        s.params
    );

    let rcx_only = build(64, |a| {
        a.mov(rax, rcx)?;
        a.ret()
    });
    let cfr = analyze_frame(&rcx_only, &abi, budget()).value;
    let reads_rcx = infer_signature(&rcx_only, &cfr, &abi, &[], &[], budget()).value;
    let site = leftover_r8_site(&abi);
    let s = infer_signature(&f, &fr, &abi, &[(tails[0].0, &reads_rcx)], &[site], budget()).value;
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert_eq!(locs, [ParamLoc::Reg(RCX)], "{:?}", s.params);
}

/// `luaZ_fill`: `reader(L, data, &size)` through a pointer. The unknown call
/// sees what `rcx`/`rdx`/`r8` were set to, not their entry values, so a
/// caller's leftover `r8` is no parameter; `r9` reaches the call untouched
/// and the caller's placement stays a hypothesis.
#[test]
fn a_register_written_before_an_unknown_call_is_not_seen_by_it() {
    let abi = Abi::for_bits(64);
    let site = leftover_r8_site(&abi);
    let callee = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.mov(rax, qword_ptr(rcx + 0x10))?;
        a.mov(rdx, qword_ptr(rcx + 0x18))?;
        a.lea(r8, qword_ptr(rsp + 0x30))?;
        a.mov(rcx, qword_ptr(rcx + 0x20))?;
        a.call(rax)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], std::slice::from_ref(&site), budget()).value;
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert_eq!(locs, [ParamLoc::Reg(RCX)], "{:?}", s.params);

    let mut r9_site = site;
    r9_site.placed.push((3, vect_decomp::ValueKind::Int));
    let s = infer_signature(&callee, &fr, &abi, &[], &[r9_site], budget()).value;
    assert_eq!(s.count(), 4, "r9 reaches the unknown call: {:?}", s.params);
}

/// x86 cdecl `printf(fmt, a, b)`: what callers push is only ever a
/// hypothesis of the callee's parameters — for a variadic callee it is its
/// `...` — and `Confirmed` comes from the callee's own reads alone. The
/// printer's `va_start` check relies on it (`c_print::frame_use::va`
/// `named_end` takes only confirmed stack parameters as named).
#[test]
fn stack_arguments_callers_push_are_never_confirmed_parameters() {
    let abi = Abi::for_bits(32);
    let caller = build(32, |a| {
        let mut callee = a.create_label();
        a.push(3)?;
        a.push(2)?;
        a.push(1)?;
        a.call(callee)?;
        a.add(esp, 12)?;
        a.ret()?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let fr = analyze_frame(&caller, &abi, budget()).value;
    let site = caller_site(&caller, &fr, &abi, first_call(&caller)).unwrap();
    assert_eq!(site.placed.len(), 3, "the caller pushes three: {:?}", site.placed);
    // `printf` reads `fmt` and takes the address of its `...` (`va_start`):
    // a callee that provably reads no word past `fmt` would have no more
    // parameters (`signature_unread_stack_test`).
    let callee = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.lea(ecx, dword_ptr(esp + 8))?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    let got: Vec<(ParamLoc, Confidence)> = s.params.iter().map(|p| (p.loc, p.confidence)).collect();
    let stack = |offset| ParamLoc::Stack { offset };
    assert_eq!(
        got,
        [
            (stack(4), Confidence::Confirmed),
            (stack(8), Confidence::Hypothesis),
            (stack(12), Confidence::Hypothesis),
        ],
        "{:?}",
        s.params
    );
}
