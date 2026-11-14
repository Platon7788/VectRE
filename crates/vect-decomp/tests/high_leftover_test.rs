//! A hypothesis argument whose register holds, on every path, only another
//! call's leftover is no argument — also when two branches call different
//! functions and join before the call (`φ(leftover, leftover)`).
mod common;
use common::{ORIGIN, Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::{R8, RCX};
use vect_decomp::high::Stmt;
use vect_decomp::{
    Abi, Confidence, Param, ParamLoc, Signature, ValueKind, analyze_frame, build_high,
    infer_signature,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

const F: u64 = ORIGIN + 0x1000;
const G: u64 = ORIGIN + 0x1100;
const H: u64 = ORIGIN + 0x1200;
const F32: u64 = common::ORIGIN32 + 0x1000;
const H32: u64 = common::ORIGIN32 + 0x1200;

/// `h(p, ?)`: one confirmed parameter, a hypothesis in `rdx`/`r8`.
fn h_sig() -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(64));
    for (index, (r, confidence)) in [
        (RCX, Confidence::Confirmed),
        (vect_decomp::abi::RDX, Confidence::Hypothesis),
        (R8, Confidence::Hypothesis),
    ]
    .into_iter()
    .enumerate()
    {
        s.params.push(Param {
            index,
            loc: ParamLoc::Reg(r),
            kind: ValueKind::Int,
            size: 8,
            confidence,
        });
    }
    s.confidence = Confidence::Hypothesis;
    s
}

fn one_param() -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(64));
    s.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(RCX),
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    s.confidence = Confidence::Confirmed;
    s
}

#[test]
fn a_leftover_merged_from_two_calls_is_no_argument() {
    // if (c) f(p); else g(p); h(p);  — rdx/r8 at h: only f's or g's leftover.
    let mut a = CodeAssembler::new(64).unwrap();
    let (mut other, mut join) = (a.create_label(), a.create_label());
    a.push(rbx).unwrap();
    a.sub(rsp, 0x20).unwrap();
    a.mov(rbx, rcx).unwrap();
    a.test(edx, edx).unwrap();
    a.je(other).unwrap();
    a.call(F).unwrap();
    a.jmp(join).unwrap();
    a.set_label(&mut other).unwrap();
    a.mov(rcx, rbx).unwrap();
    a.call(G).unwrap();
    a.set_label(&mut join).unwrap();
    a.mov(rcx, rbx).unwrap();
    a.call(H).unwrap();
    a.add(rsp, 0x20).unwrap();
    a.pop(rbx).unwrap();
    a.ret().unwrap();
    let bytes = a.assemble(origin(64)).unwrap();
    let code = Slice { base: origin(64), bytes };
    let dis = Disassembler::new(64).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(64);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let callees = [(F, one_param()), (G, one_param()), (H, h_sig())];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget()).value;
    let h_args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: vect_decomp::high::CallTarget::Direct(t), args, .. }
                if *t == H =>
            {
                Some(args.len())
            }
            _ => None,
        })
        .expect("the call of h");
    assert_eq!(h_args, 1, "{:?}", high.blocks);
}

#[test]
fn x86_ecx_untouched_on_one_path_and_clobbered_on_the_other_is_no_argument() {
    // if (c) f(); h();  — `ecx` at h: the entry value or f's leftover; the
    // caller never put a `this` there.
    let abi = Abi::for_bits(32);
    let this_reg = abi.fastcall_args[0];
    let mut a = CodeAssembler::new(32).unwrap();
    let mut skip = a.create_label();
    a.mov(eax, dword_ptr(esp + 4)).unwrap();
    a.test(eax, eax).unwrap();
    a.je(skip).unwrap();
    a.call(F32).unwrap();
    a.set_label(&mut skip).unwrap();
    a.call(H32).unwrap();
    a.ret().unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut f = Signature::bottom(&abi);
    f.confidence = Confidence::Confirmed;
    let mut h = Signature::bottom(&abi);
    h.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(this_reg),
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Hypothesis,
    });
    h.confidence = Confidence::Hypothesis;
    let callees = [(F32, f), (H32, h)];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget()).value;
    let h_args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: vect_decomp::high::CallTarget::Direct(t), args, .. }
                if *t == H32 =>
            {
                Some(args.len())
            }
            _ => None,
        })
        .expect("the call of h");
    assert_eq!(h_args, 0, "{:?}", high.blocks);
}
