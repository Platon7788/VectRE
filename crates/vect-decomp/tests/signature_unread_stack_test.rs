//! x86: what a caller leaves in its outgoing area is no stack parameter of a
//! callee that provably never reads it. `AGameInfo::AGameInfo` keeps the
//! funclet's `this` at `[ebp-10h]` just above the call of its base
//! constructor `0x20055D10`, which takes only `this` in `ecx` and ends in
//! `ret`: the slot made that constructor take six stack words, and its
//! callers passed saved registers and an unwritten slot as arguments.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{CallerSite, ParamLoc, caller_site, infer_signature};
use vect_ir::OpCode;

fn first_call(ssa: &vect_ir::SsaFunc) -> u64 {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .unwrap()
}

/// The caller's shape: a frame slot written just before the call, read by
/// no one in the caller (the C++ EH funclet reads it), in the window of the
/// call's outgoing area.
fn leftover_slot_site(abi: &Abi) -> CallerSite {
    let caller = build(32, |a| {
        let mut callee = a.create_label();
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.push(esi)?;
        a.mov(esi, ecx)?;
        a.mov(dword_ptr(ebp - 4), esi)?;
        a.call(callee)?;
        a.mov(dword_ptr(esi), 0x1234)?;
        a.mov(eax, esi)?;
        a.pop(esi)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()?;
        a.set_label(&mut callee)?;
        a.ret()
    });
    let fr = analyze_frame(&caller, abi, budget()).value;
    let site = caller_site(&caller, &fr, abi, first_call(&caller)).unwrap();
    assert!(!site.placed.is_empty(), "the caller does leave a slot there: {site:?}");
    site
}

fn stack_params(s: &vect_decomp::Signature) -> Vec<i64> {
    s.params
        .iter()
        .filter_map(|p| match p.loc {
            ParamLoc::Stack { offset } => Some(offset),
            ParamLoc::Reg(_) => None,
        })
        .collect()
}

#[test]
fn a_stack_word_the_callee_never_reads_is_no_parameter() {
    let abi = Abi::for_bits(32);
    let site = leftover_slot_site(&abi);
    // The base constructor: `this` in `ecx`, a field written, `ret`.
    let callee = build(32, |a| {
        a.mov(dword_ptr(ecx), 0x5678)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    let locs: Vec<ParamLoc> = s.params.iter().map(|p| p.loc).collect();
    assert_eq!(locs, [ParamLoc::Reg(RCX)], "{:?}", s.params);
}

/// A callee that reads its first stack word keeps it; the caller's
/// leftover second word is still no parameter.
#[test]
fn a_stack_word_the_callee_reads_stays() {
    let abi = Abi::for_bits(32);
    let site = leftover_slot_site(&abi);
    let callee = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    assert_eq!(stack_params(&s), [4], "{:?}", s.params);
}

/// The address of the incoming area leaves the function (`va_list`, an
/// argument array): a callee may read any word of it. The hypothesis stays.
#[test]
fn an_escaped_incoming_area_keeps_the_callers_hypothesis() {
    let abi = Abi::for_bits(32);
    let site = leftover_slot_site(&abi);
    let callee = build(32, |a| {
        let mut far = a.create_label();
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(far)?;
        a.add(esp, 4)?;
        a.ret()?;
        a.set_label(&mut far)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    assert!(!stack_params(&s).is_empty(), "{:?}", s.params);
}

/// A tail jump hands the incoming area to its target, whose reads are not
/// seen here: the hypothesis stays.
#[test]
fn a_tail_jump_keeps_the_callers_hypothesis() {
    let abi = Abi::for_bits(32);
    let site = leftover_slot_site(&abi);
    let callee = build(32, |a| {
        a.mov(dword_ptr(ecx), 0x5678)?;
        a.jmp(0x50_0000u64)
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    assert!(!stack_params(&s).is_empty(), "{:?}", s.params);
}

/// An access through a frame address whose offset is lost (SP differs by
/// path) may be a read of any incoming word: the hypothesis stays.
#[test]
fn a_lost_frame_access_keeps_the_callers_hypothesis() {
    let abi = Abi::for_bits(32);
    let site = leftover_slot_site(&abi);
    let callee = build(32, |a| {
        let mut join = a.create_label();
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.test(edx, edx)?;
        a.je(join)?;
        a.sub(esp, 8)?;
        a.set_label(&mut join)?;
        a.mov(eax, dword_ptr(esp + 16))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    });
    let fr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &fr, &abi, &[], &[site], budget()).value;
    assert!(stack_params(&s).len() >= 3, "{:?}", s.params);
}
