//! A register argument set differently on two paths that join before the
//! call (`xor edx,edx` / `mov edx,1`) has no single reaching version; High
//! must not silently pick one of them.
mod common;
use common::{ORIGIN, Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::{RCX, RDX};
use vect_decomp::high::{CallTarget, ExprKind, Stmt};
use vect_decomp::{
    Abi, Confidence, Param, ParamLoc, Signature, ValueKind, analyze_frame, build_high,
    infer_signature,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

const H: u64 = ORIGIN + 0x1200;

fn h_sig() -> Signature {
    let mut s = Signature::bottom(&Abi::for_bits(64));
    for (index, r) in [RCX, RDX].into_iter().enumerate() {
        s.params.push(Param {
            index,
            loc: ParamLoc::Reg(r),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
    }
    s.confidence = Confidence::Confirmed;
    s
}

#[test]
fn a_register_argument_merged_from_two_paths_is_not_one_of_them() {
    // h(p, c ? 0 : 1)
    let mut a = CodeAssembler::new(64).unwrap();
    let (mut other, mut join) = (a.create_label(), a.create_label());
    a.sub(rsp, 0x28).unwrap();
    a.test(edx, edx).unwrap();
    a.je(other).unwrap();
    a.xor(edx, edx).unwrap();
    a.jmp(join).unwrap();
    a.set_label(&mut other).unwrap();
    a.mov(edx, 1).unwrap();
    a.set_label(&mut join).unwrap();
    a.call(H).unwrap();
    a.add(rsp, 0x28).unwrap();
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
    let callees = [(H, h_sig())];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget()).value;
    let second = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(t), args, .. } if *t == H => {
                args.get(1).copied()
            }
            _ => None,
        })
        .expect("the call of h with two arguments");
    // Both paths must reach the argument: it is a variable assigned in each
    // predecessor of the join, not the value of one path.
    let ExprKind::Var(v) = *high.expr(second) else {
        panic!("the merged argument is no variable: {:#?}", high.blocks)
    };
    let writers = high
        .blocks
        .iter()
        .filter(|b| b.stmts.iter().any(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == v)))
        .count();
    assert!(writers >= 2, "the argument {v:?} is written on one path only: {:#?}", high.blocks);
}
