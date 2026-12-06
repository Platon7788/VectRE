//! `jmp f` at a frame tail, `f` with a known register signature: C prints
//! `return f(args);` instead of an unresolved machine transfer, and High
//! evaluation still leaves the function at the jump.
mod common;
use common::{ORIGIN, Slice, budget, origin};
use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::{RCX, RDX};
use vect_decomp::high::{CallTarget, CalleeDeclarations, Stmt, build_high_with_callees};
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

fn assemble_import_tail64(
    emit: impl FnOnce(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>,
) -> (vect_ir::SsaFunc, u64) {
    // The IAT cell RIP-relative, as real imports are: `jmp [rip + slot]`.
    let mut a = CodeAssembler::new(64).unwrap();
    let mut slot = a.create_label();
    emit(&mut a, slot).unwrap();
    a.set_label(&mut slot).unwrap();
    a.dq(&[0x1_4000_9000]).unwrap();
    let base = origin(64);
    let assembled =
        a.assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
    let slot = assembled.label_ip(&slot).unwrap();
    let code = Slice { base, bytes: assembled.inner.code_buffer };
    let dis = Disassembler::new(64).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(64);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    assert!(low.is_complete(), "{:?}", low.refused);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    ssa.validate().unwrap();
    (ssa, slot)
}

/// `jmp [slot]` of an identified import without a prototype (a C name:
/// `realloc`): the arguments are the registers the function writes before the
/// jump, contiguous from `rcx` (`mov rcx, rdx; mov rdx, r9`).
#[test]
fn an_import_tail_jump_passes_the_registers_written_before_it() {
    let (ssa, slot) = assemble_import_tail64(|a, slot| {
        a.mov(rcx, rdx)?;
        a.mov(rdx, r9)?;
        a.jmp(qword_ptr(slot))
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    // The identical memory jump without IAT identity stays a transfer.
    let ordinary = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    assert!(
        ordinary.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s, Stmt::JumpInd { .. }))
    );
    assert!(
        !ordinary
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|s| matches!(s, Stmt::Call { target: CallTarget::TailInd(_), .. }))
    );
    let mut high = build_high_with_callees(
        &ssa,
        &frame,
        &abi,
        &sig,
        CalleeDeclarations { direct: &[], imports: &[(slot, None)] },
        budget(),
    )
    .value;
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(
            s,
            Stmt::Call { target: CallTarget::TailInd(_), args, .. } if args.len() == 2
        )),
        "{:?}",
        high.blocks
    );
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, origin(64), 64, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(!c.text.contains("tail ABI arguments unresolved"), "{}", c.text);
    assert!(c.text.contains("(a1, a3)"), "{}", c.text);
}

/// RCX reaches a tail import without a prototype as the caller's own argument on
/// one path and a call clobber on the other. Neither zero nor one argument
/// is established; retain the unresolved machine transfer.
#[test]
fn an_import_tail_jump_does_not_guess_at_conditional_forwarding() {
    let (code, slot) = assemble_import_tail64(|a, slot| {
        let mut join = a.create_label();
        a.sub(rsp, 0x28)?;
        a.test(eax, eax)?;
        a.je(join)?;
        a.call(TARGET)?;
        a.set_label(&mut join)?;
        a.mov(qword_ptr(rbx), rcx)?;
        a.add(rsp, 0x28)?;
        a.jmp(qword_ptr(slot))
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&code, &abi, budget()).value;
    assert_eq!(frame.tails.len(), 1, "{:?}", frame.tails);
    let mut sig = two_int_params();
    sig.ret = None;
    sig.params.truncate(1);
    let high = build_high_with_callees(
        &code,
        &frame,
        &abi,
        &sig,
        CalleeDeclarations { direct: &[], imports: &[(slot, None)] },
        budget(),
    )
    .value;
    assert!(high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s, Stmt::JumpInd { .. })));
    assert!(
        !high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|s| matches!(s, Stmt::Call { target: CallTarget::TailInd(_), .. })),
        "{:?}",
        high.blocks
    );
}

/// x86: an import takes its arguments on the stack — at the jump they are the
/// caller's own incoming ones, which no register shows. No guessed call.
#[test]
fn an_x86_import_tail_jump_stays_a_transfer() {
    const SLOT32: u64 = common::ORIGIN32 + 0x2000;
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(ecx, dword_ptr(esp + 4)).unwrap();
    a.jmp(dword_ptr(SLOT32)).unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high_with_callees(
        &ssa,
        &frame,
        &abi,
        &sig,
        CalleeDeclarations { direct: &[], imports: &[(SLOT32, None)] },
        budget(),
    )
    .value;
    assert!(
        !high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|s| matches!(s, Stmt::Call { target, .. } if target.is_tail())),
        "{:?}",
        high.blocks
    );
}

/// An x86 import thunk `jmp [__imp_strstr]` (lua-x86-O2 0x42c41c): at the
/// jump the import's stack arguments are the thunk's own incoming ones, so
/// it passes its two stack parameters through — `return strstr(a0, a1);`.
#[test]
fn an_x86_import_thunk_passes_its_stack_parameters_through() {
    const SLOT32: u64 = common::ORIGIN32 + 0x2000;
    let mut a = CodeAssembler::new(32).unwrap();
    a.jmp(dword_ptr(SLOT32)).unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    // The thunk's signature as its callers show it: cdecl, two words.
    let mut sig = Signature::bottom(&abi);
    sig.convention = vect_decomp::Convention::Cdecl;
    sig.convention_confidence = Confidence::Confirmed;
    for index in 0..2 {
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    let mut high = build_high_with_callees(
        &ssa,
        &frame,
        &abi,
        &sig,
        CalleeDeclarations { direct: &[], imports: &[(SLOT32, None)] },
        budget(),
    )
    .value;
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(
            s,
            Stmt::Call { target: CallTarget::TailInd(_), args, .. } if args.len() == 2
        )),
        "{:?}",
        high.blocks
    );
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(c.text.contains("(a0, a1)"), "{}", c.text);
}

/// x86 `lstop` shape (lua-x86-O2 0x422e00): the function writes its own
/// second argument slot and jumps to a cdecl `f(a, b, c)` with the SP at its
/// entry value. The target's confirmed stack parameters are this function's
/// own where it leaves the slot untouched (`[esp+12]`), not where it wrote
/// it (`[esp+8]`, that is the target's argument, not a parameter); the
/// result is the target's (`void`), not the leftover in `eax`; C prints
/// the call with the written value.
#[test]
fn an_x86_tail_jump_hands_on_its_untouched_stack_parameters_and_takes_the_result() {
    const TARGET32: u64 = common::ORIGIN32 + 0x1000;
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(eax, dword_ptr(esp + 4)).unwrap();
    a.mov(dword_ptr(esp + 8), 5).unwrap();
    a.jmp(TARGET32).unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut callee = Signature::bottom(&abi);
    callee.convention = vect_decomp::Convention::Cdecl;
    callee.convention_confidence = Confidence::Confirmed;
    for index in 0..3 {
        callee.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    callee.confidence = Confidence::Confirmed;
    let tails = vect_decomp::tail_targets(&ssa, &frame);
    assert_eq!(tails, vec![(tails[0].0, TARGET32)], "{:?}", frame.tails);
    let sig = infer_signature(&ssa, &frame, &abi, &[(tails[0].0, &callee)], &[], budget()).value;
    let offsets: Vec<_> = sig.params.iter().map(|p| (p.loc, p.confidence)).collect();
    assert_eq!(sig.params.len(), 3, "{offsets:?}");
    assert_eq!(sig.params[2].loc, ParamLoc::Stack { offset: 12 });
    assert_eq!(sig.params[2].confidence, Confidence::Confirmed, "{offsets:?}");
    assert_eq!(sig.ret, None, "the target returns nothing: {:?}", sig.ret);
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[(TARGET32, callee)], budget()).value;
    // High keeps the store (the slot is the caller's memory); the printer
    // folds it into the call's argument.
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s, Stmt::Store { .. })),
        "{:?}",
        high.blocks
    );
    assert_eq!(high.silent_stores.len(), 1, "{:?}", high.silent_stores);
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(c.text.contains(&format!("sub_{TARGET32:X}(a0, 5, a2)")), "{}", c.text);
    assert!(!c.text.contains("__vect_transfer"), "{}", c.text);
    // The store only hands the call its argument: no local of its own,
    // neither assigned nor declared.
    assert!(!c.text.contains("= 5;"), "{}", c.text);
    assert!(!c.text.contains(" s8;"), "{}", c.text);
}

/// The same tail, but the function also reads the slot it writes: the store
/// is no mere argument of the call — it stays.
#[test]
fn a_tail_argument_store_into_a_slot_read_elsewhere_stays() {
    const TARGET32: u64 = common::ORIGIN32 + 0x1000;
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(eax, dword_ptr(esp + 8)).unwrap();
    a.mov(dword_ptr(eax), 1).unwrap();
    a.mov(dword_ptr(esp + 8), 5).unwrap();
    a.jmp(TARGET32).unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut callee = Signature::bottom(&abi);
    callee.convention_confidence = Confidence::Confirmed;
    for index in 0..2 {
        callee.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    callee.confidence = Confidence::Confirmed;
    let tails = vect_decomp::tail_targets(&ssa, &frame);
    let sig = infer_signature(&ssa, &frame, &abi, &[(tails[0].0, &callee)], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[(TARGET32, callee)], budget()).value;
    let stores = |h: &vect_decomp::high::HighFunc| {
        h.blocks.iter().flat_map(|b| &b.stmts).filter(|s| matches!(s, Stmt::Store { .. })).count()
    };
    assert_eq!(stores(&high), 2, "{:?}", high.blocks);
    assert!(high.silent_stores.is_empty(), "{:?}", high.silent_stores);
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, 32, None);
    assert!(c.text.contains("5;"), "{}", c.text);
}
