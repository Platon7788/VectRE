//! x86: the caller's `add esp, N` right after a call bounds the stack
//! arguments it passed. A hypothesis position at or beyond `N` is a slot the
//! caller pushed for a later call (MSVC pushes the next call's argument
//! before cleaning up), not an argument of this one.
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::high::{CallTarget, Stmt};
use vect_decomp::{
    Abi, Confidence, Param, ParamLoc, Signature, ValueKind, analyze_frame, build_high,
    infer_signature,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

const F32: u64 = common::ORIGIN32 + 0x1000;
const H32: u64 = common::ORIGIN32 + 0x1200;

/// `h(a, ?, ?)`: one confirmed stack parameter and two hypotheses.
fn h_sig(abi: &Abi) -> Signature {
    let mut s = Signature::bottom(abi);
    for (index, confidence) in
        [Confidence::Confirmed, Confidence::Hypothesis, Confidence::Hypothesis]
            .into_iter()
            .enumerate()
    {
        s.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence,
        });
    }
    s.confidence = Confidence::Hypothesis;
    s
}

fn args_of(high: &vect_decomp::HighFunc, target: u64) -> usize {
    high.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(t), args, .. } if *t == target => {
                Some(args.len())
            }
            _ => None,
        })
        .expect("the call")
}

#[test]
fn a_slot_beyond_the_cleanup_is_no_hypothesis_argument() {
    // push 3 (for f); push 2; push 1; call h; add esp, 8; call f; add esp, 4
    let abi = Abi::for_bits(32);
    let mut a = CodeAssembler::new(32).unwrap();
    a.push(3).unwrap();
    a.push(2).unwrap();
    a.push(1).unwrap();
    a.call(H32).unwrap();
    a.add(esp, 8).unwrap();
    a.call(F32).unwrap();
    a.add(esp, 4).unwrap();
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
    f.confidence = Confidence::Hypothesis;
    let callees = [(F32, f), (H32, h_sig(&abi))];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget()).value;
    assert_eq!(args_of(&high, H32), 2, "{:?}", high.blocks);
}

/// `h(a, ?)` with one confirmed stack parameter and a hypothesis; `g(a, b, c)`.
fn confirmed(abi: &Abi, n: usize) -> Signature {
    let mut s = Signature::bottom(abi);
    for index in 0..n {
        s.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    s.confidence = Confidence::Confirmed;
    s
}

#[test]
fn an_early_pushed_argument_crosses_the_call_before_it() {
    // MSVC /O2 `g(a, h(a, b), c)`: `c` is pushed first, then `h`'s two
    // arguments; `add esp, 8` leaves `c` on the stack for `g`. `h` cannot
    // reach that slot (above its arguments, no frame address escapes), so
    // `g`'s third argument is the pushed `c`, not an unresolved value.
    let abi = Abi::for_bits(32);
    let mut a = CodeAssembler::new(32).unwrap();
    a.push(dword_ptr(esp + 0xC)).unwrap();
    a.push(dword_ptr(esp + 0xC)).unwrap();
    a.push(dword_ptr(esp + 0xC)).unwrap();
    a.call(H32).unwrap();
    a.add(esp, 8).unwrap();
    a.push(eax).unwrap();
    a.push(dword_ptr(esp + 0xC)).unwrap();
    a.call(F32).unwrap();
    a.add(esp, 0xC).unwrap();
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
    let mut h = confirmed(&abi, 2);
    h.params.push(Param {
        index: 2,
        loc: ParamLoc::Stack { offset: 12 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Hypothesis,
    });
    h.confidence = Confidence::Hypothesis;
    let g = confirmed(&abi, 3);
    let refs = [(H32, &h), (F32, &g)];
    let sig = infer_signature(&ssa, &frame, &abi, &refs, &[], budget()).value;
    let callees = [(H32, h.clone()), (F32, g.clone())];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget());
    assert_eq!(args_of(&high.value, H32), 2, "{:?}", high.value.blocks);
    assert_eq!(args_of(&high.value, F32), 3, "{:?}", high.value.blocks);
    assert!(high.done, "{:?}", high.diagnostics);
}

#[test]
fn a_narrow_parameter_pushed_as_a_word_is_resolved() {
    // `g(p, 0)` with `g(int, char)`: MSVC pushes the `char` as a whole stack
    // word (`push 0`). The callee reads its low byte; the argument is the
    // pushed word, not a value with no definition.
    let abi = Abi::for_bits(32);
    let mut a = CodeAssembler::new(32).unwrap();
    a.push(0).unwrap();
    a.push(dword_ptr(esp + 8)).unwrap();
    a.call(F32).unwrap();
    a.add(esp, 8).unwrap();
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
    let mut g = confirmed(&abi, 2);
    g.params[1].size = 1;
    let refs = [(F32, &g)];
    let sig = infer_signature(&ssa, &frame, &abi, &refs, &[], budget()).value;
    let callees = [(F32, g.clone())];
    let high = build_high(&ssa, &frame, &abi, &sig, &callees, budget());
    assert_eq!(args_of(&high.value, F32), 2, "{:?}", high.value.blocks);
    assert!(
        !high.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::UndefinedRead),
        "{:?}",
        high.diagnostics
    );
    assert!(high.done, "{:?}", high.diagnostics);
}
