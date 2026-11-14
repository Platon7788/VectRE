//! `jmp f` at a frame tail, `f` with a known register signature: C prints
//! `return f(args);` instead of an unresolved machine transfer, and High
//! evaluation still leaves the function at the jump.
mod common;
use common::{ORIGIN, Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::{RCX, RDX};
use vect_decomp::high::{CallTarget, Stmt};
use vect_decomp::{
    Abi, Confidence, Meter, Param, ParamLoc, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, infer_signature, simplify,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

const TARGET: u64 = ORIGIN + 0x1000;

fn two_int_params() -> Signature {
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
    s.ret = Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed });
    s.confidence = Confidence::Confirmed;
    s
}

#[test]
fn a_tail_jump_to_a_known_function_prints_as_return_of_its_call() {
    // `return f(p, p->x + 8);`
    let mut a = CodeAssembler::new(64).unwrap();
    a.mov(rdx, qword_ptr(rcx + 0x10)).unwrap();
    a.add(rdx, 8).unwrap();
    a.jmp(TARGET).unwrap();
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
    let callee = two_int_params();
    let tails = vect_decomp::tail_targets(&ssa, &frame);
    assert_eq!(tails.len(), 1, "{:?}", frame.tails);
    let sig = infer_signature(&ssa, &frame, &abi, &[(tails[0].0, &callee)], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[(TARGET, callee)], budget()).value;
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(
            s,
            Stmt::Call { target: CallTarget::Tail(t), args, .. } if *t == TARGET && args.len() == 2
        )),
        "{:?}",
        high.blocks
    );
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, 64, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    // The function's own result is not inferred here (no callers): the call
    // and then `return;`.
    assert!(c.text.contains(&format!("sub_{TARGET:X}(a0, ")), "{}", c.text);
    assert!(!c.text.contains("__vect_transfer"), "{}", c.text);
}
