//! Win64: what a caller leaves in a register is no parameter of a callee that
//! never reads it. `movzx r8d, byte [rax+8]; and r8d, 3Fh` for a `switch`,
//! then `call index2value` in one of its cases made `r8` a hypothesis of
//! `index2value` and of every function passing its untouched `r8` on.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, RCX, RDX};
use vect_decomp::frame::analyze_frame;
use vect_decomp::high::{ExprKind, Stmt};
use vect_decomp::{CallerSite, Confidence, ParamLoc, ValueKind, caller_site, infer_signature};
use vect_ir::{Location, OpCode, Origin, SsaFunc};

fn first_call(ssa: &vect_ir::SsaFunc) -> u64 {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .unwrap()
}

// Two distinct call sites join before the call under test. The stores keep
// both register versions live in the optimized SSA without writing either
// argument register. This fixture is assembled and analyzed, never executed.
fn x86_joined_calls(write_ecx_on_right: bool, write_edx_after: bool) -> (SsaFunc, [u64; 3]) {
    let ssa = build(32, |a| {
        let mut right = a.create_label();
        let mut join = a.create_label();
        let mut clobber = a.create_label();
        let mut target = a.create_label();
        a.test(eax, eax)?;
        a.je(right)?;
        a.call(clobber)?;
        a.jmp(join)?;
        a.set_label(&mut right)?;
        a.call(clobber)?;
        if write_ecx_on_right {
            a.mov(ecx, 17)?;
        }
        a.set_label(&mut join)?;
        a.mov(dword_ptr(esi), ecx)?;
        a.mov(dword_ptr(esi + 4), edx)?;
        if write_edx_after {
            a.mov(edx, 17)?;
        }
        a.call(target)?;
        a.ret()?;
        a.set_label(&mut clobber)?;
        a.ret()?;
        a.set_label(&mut target)?;
        a.ret()
    });
    let mut calls: Vec<_> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| o.code == OpCode::Call)
        .map(|o| o.addr)
        .collect();
    calls.sort_unstable();
    (ssa, calls.try_into().expect("two predecessor calls and the joined call"))
}

fn join_origins(ssa: &SsaFunc, abi: &Abi, at: u64, register: usize) -> Vec<Origin> {
    let loc = Location::Slot(abi.fastcall_args[register]);
    let phi = ssa
        .blocks
        .iter()
        .filter(|b| b.start <= at)
        .flat_map(|b| &b.phis)
        .find(|p| ssa.values[p.output.index()].location == loc)
        .expect("the fixture must retain this argument-register phi");
    phi.args.iter().map(|&(_, v)| ssa.values[v.index()].origin).collect()
}

#[test]
fn two_joined_call_clobbers_do_not_place_x86_register_arguments() {
    let abi = Abi::for_bits(32);
    let (ssa, [left, right, at]) = x86_joined_calls(false, false);
    for register in 0..2 {
        let leaves = join_origins(&ssa, &abi, at, register);
        assert_eq!(leaves.len(), 2);
        assert!(leaves.contains(&Origin::Call { at: left }), "{leaves:?}");
        assert!(leaves.contains(&Origin::Call { at: right }), "{leaves:?}");
    }

    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &frame, &abi, at).unwrap();
    assert!(site.placed_regs.is_empty(), "call clobbers are not placed ECX/EDX: {site:?}");
}

#[test]
fn an_explicit_x86_register_write_on_one_join_arm_is_still_placed() {
    let abi = Abi::for_bits(32);
    let (ssa, [left, _, at]) = x86_joined_calls(true, false);
    let leaves = join_origins(&ssa, &abi, at, 0);
    assert_eq!(leaves.len(), 2);
    assert!(leaves.contains(&Origin::Call { at: left }), "{leaves:?}");
    assert!(leaves.contains(&Origin::Op), "{leaves:?}");

    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &frame, &abi, at).unwrap();
    assert!(site.placed_regs.contains(&(0, ValueKind::Int)), "{site:?}");
}

#[test]
fn an_unknown_x86_call_does_not_move_edx_into_the_ecx_argument() {
    let abi = Abi::for_bits(32);
    let (ssa, [_, _, at]) = x86_joined_calls(false, true);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &frame, &abi, at).unwrap();
    assert_eq!(site.placed_regs, [(1, ValueKind::Int)], "{site:?}");
    let high = assert_unknown_first_arg(&ssa, &frame, &abi, at);
    let call_type = high.call_types.iter().find(|ty| ty.addr == at).unwrap();
    assert_eq!(call_type.passing.ecx_edx, 2, "{call_type:?}");
}

#[test]
fn an_unknown_win64_call_does_not_move_xmm1_into_the_first_argument() {
    let abi = Abi::for_bits(64);
    let h = ORIGIN + 0x1200;
    let ssa = build(64, |a| {
        let mut other = a.create_label();
        let mut join = a.create_label();
        a.sub(rsp, 0x28)?;
        a.test(eax, eax)?;
        a.je(other)?;
        a.call(ORIGIN + 0x1000)?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        a.call(ORIGIN + 0x1100)?;
        a.set_label(&mut join)?;
        a.mov(qword_ptr(rbx), rcx)?;
        a.movq(xmm1, qword_ptr(rbx + 8))?;
        a.call(h)?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let at = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| o.code == OpCode::Call)
        .map(|o| o.addr)
        .max()
        .unwrap();
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &frame, &abi, at).unwrap();
    assert_eq!(site.placed, [(1, ValueKind::Float)], "{site:?}");
    let high = assert_unknown_first_arg(&ssa, &frame, &abi, at);
    let call_type = high.call_types.iter().find(|ty| ty.addr == at).unwrap();
    assert_eq!(call_type.doubles, 1 << 1, "{call_type:?}");
}

fn assert_unknown_first_arg(
    ssa: &SsaFunc,
    frame: &vect_decomp::Frame,
    abi: &Abi,
    at: u64,
) -> vect_decomp::high::HighFunc {
    let sig = infer_signature(ssa, frame, abi, &[], &[], budget()).value;
    let result = vect_decomp::build_high(ssa, frame, abi, &sig, &[], budget());
    let high = result.value;
    let args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, addr, .. } if *addr == at => Some(args),
            _ => None,
        })
        .expect("joined call");
    assert_eq!(args.len(), 2, "the second argument must not move to position zero");
    assert!(matches!(high.expr(args[0]), ExprKind::Var(v)
        if high.vars[v.index()].name.starts_with("unresolved_arg_")));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.addr == at && d.kind == vect_decomp::DiagnosticKind::UndefinedRead)
    );
    high
}

/// The last call of a Win64 caller and its High arguments.
fn last_call_args(ssa: &SsaFunc) -> (u64, vect_decomp::Partial<vect_decomp::high::HighFunc>) {
    let abi = Abi::for_bits(64);
    let at = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .max()
        .unwrap();
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let sig = infer_signature(ssa, &frame, &abi, &[], &[], budget()).value;
    (at, vect_decomp::build_high(ssa, &frame, &abi, &sig, &[], budget()))
}

/// `5`, as written (`mov edx, 5` zero-extends into `rdx`).
fn is_five(high: &vect_decomp::high::HighFunc, e: &ExprKind) -> bool {
    match e {
        ExprKind::Const { value: 5, .. } => true,
        ExprKind::Op { code: OpCode::IntZExt, args, .. } => {
            matches!(high.expr(args[0]), ExprKind::Const { value: 5, .. })
        }
        _ => false,
    }
}

fn call_args(high: &vect_decomp::high::HighFunc, at: u64) -> Vec<&ExprKind> {
    high.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { args, addr, .. } if *addr == at => Some(args),
            _ => None,
        })
        .expect("the call under test")
        .iter()
        .map(|&a| high.expr(a))
        .collect()
}

/// F1: `rcx` is the entry value on one path and `h()`'s leftover on the
/// other; `rdx` is written. An undeclared callee gets `5` in the second
/// position, never in the first: the first is a hole and the call is marked.
#[test]
fn a_win64_join_of_entry_and_leftover_rcx_does_not_move_rdx_first() {
    let ssa = build(64, |a| {
        let mut join = a.create_label();
        a.sub(rsp, 0x28)?;
        a.test(eax, eax)?;
        a.je(join)?;
        a.call(ORIGIN + 0x1000)?;
        a.set_label(&mut join)?;
        a.mov(edx, 5)?;
        a.call(qword_ptr(rbx))?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let (at, high) = last_call_args(&ssa);
    let args = call_args(&high.value, at);
    assert_eq!(args.len(), 2, "rdx stays the second argument: {args:?}");
    assert!(!is_five(&high.value, args[0]), "{args:?}");
    assert!(is_five(&high.value, args[1]), "{args:?}");
    assert!(
        high.diagnostics
            .iter()
            .any(|d| d.addr == at && d.kind == vect_decomp::DiagnosticKind::UndefinedRead),
        "the unknown first position is marked: {:?}",
        high.diagnostics
    );
}

/// The same with `rcx` untouched on every path: the caller's own first
/// parameter goes on in the first position, `5` in the second.
#[test]
fn a_win64_untouched_rcx_keeps_its_position_before_rdx() {
    let ssa = build(64, |a| {
        a.sub(rsp, 0x28)?;
        a.mov(rax, qword_ptr(rcx))?;
        a.mov(edx, 5)?;
        a.call(qword_ptr(rax + 8))?;
        a.add(rsp, 0x28)?;
        a.ret()
    });
    let (at, high) = last_call_args(&ssa);
    let args = call_args(&high.value, at);
    assert_eq!(args.len(), 2, "{args:?}");
    let first = match args[0] {
        ExprKind::Var(v) => high.value.vars[v.index()].name.as_str(),
        other => panic!("the first argument is the caller's rcx: {other:?}"),
    };
    assert_eq!(first, "a0", "{args:?}");
    assert!(is_five(&high.value, args[1]), "{args:?}");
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
