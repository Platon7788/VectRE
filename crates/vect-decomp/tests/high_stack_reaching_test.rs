//! Stack arguments must preserve reaching stores across CFG edges.
mod common;

use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::Abi;
use vect_decomp::high::{ExprKind, Stmt, build_high};
use vect_decomp::{Confidence, Convention, Param, ParamLoc, Signature, ValueKind, analyze_frame};

const CALLEE: u64 = ORIGIN + 0x1000;

fn argument(ssa: &vect_ir::SsaFunc) -> vect_decomp::Partial<vect_decomp::HighFunc> {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.convention = Convention::Win64;
    sig.params = vec![Param {
        index: 4,
        loc: ParamLoc::Stack { offset: 40 },
        size: 4,
        kind: ValueKind::Int,
        confidence: Confidence::Confirmed,
    }];
    build_high(ssa, &frame, &abi, &Signature::bottom(&abi), &[(CALLEE, sig)], budget())
}

fn call_arg(high: &vect_decomp::HighFunc) -> &ExprKind {
    let arg = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|stmt| match stmt {
            Stmt::Call { target: vect_decomp::CallTarget::Direct(CALLEE), args, .. } => {
                args.first()
            }
            _ => None,
        })
        .expect("call argument");
    high.expr(*arg)
}

#[test]
fn a_stack_store_in_the_predecessor_reaches_the_call() {
    let ssa = build(64, |a| {
        let mut call = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.jmp(call)?;
        a.set_label(&mut call)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(high.done, "{:?}", high.diagnostics);
    assert_eq!(call_arg(&high.value), &ExprKind::Const { value: 7, size: 4 });
}

/// Different stores on the two paths are merged, not resolved to one of
/// them nor to zero: a variable assigned 7 on one path and 9 on the other.
#[test]
fn conflicting_predecessor_stores_merge_without_inventing_zero() {
    let ssa = build(64, |a| {
        let mut alternate = a.create_label();
        let mut call = a.create_label();
        a.sub(rsp, 40)?;
        a.test(ecx, ecx)?;
        a.jz(alternate)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.jmp(call)?;
        a.set_label(&mut alternate)?;
        a.mov(dword_ptr(rsp + 32), 9)?;
        a.set_label(&mut call)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(high.done, "{:?}", high.diagnostics);
    let &ExprKind::Var(v) = call_arg(&high.value) else {
        panic!("the argument is no variable: {:#?}", high.value.blocks)
    };
    let mut written: Vec<u64> = high
        .value
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match s {
            Stmt::Assign { dst, src, .. } if *dst == v => match high.value.expr(*src) {
                ExprKind::Const { value, .. } => Some(*value),
                other => panic!("{other:?}"),
            },
            _ => None,
        })
        .collect();
    written.sort_unstable();
    assert_eq!(written, [7, 9], "{:#?}", high.value.blocks);
}

#[test]
fn a_shared_store_survives_a_diamond_without_writes() {
    let ssa = build(64, |a| {
        let mut alternate = a.create_label();
        let mut call = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.test(ecx, ecx)?;
        a.jz(alternate)?;
        a.mov(edx, 1)?;
        a.jmp(call)?;
        a.set_label(&mut alternate)?;
        a.mov(edx, 2)?;
        a.set_label(&mut call)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(high.done, "{:?}", high.diagnostics);
    assert_eq!(call_arg(&high.value), &ExprKind::Const { value: 7, size: 4 });
}

#[test]
fn a_missing_store_on_one_path_remains_unresolved() {
    let ssa = build(64, |a| {
        let mut call = a.create_label();
        a.sub(rsp, 40)?;
        a.test(ecx, ecx)?;
        a.jz(call)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.set_label(&mut call)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(!high.done);
    assert!(matches!(call_arg(&high.value), ExprKind::Var(_)));
}

#[test]
fn a_partial_overwrite_does_not_reuse_the_older_full_store() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.mov(byte_ptr(rsp + 33), 9)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(!high.done);
    assert!(matches!(call_arg(&high.value), ExprKind::Var(_)));
}

/// Запись по чужому указателю (`[rcx]`) может задеть слот, только если
/// адрес кадра утёк (`lea rdx, [rsp+32]` — его можно было передать или
/// сохранить); без утечки она кадра не касается
/// (`high_eval_test::a_store_through_a_foreign_pointer_does_not_hide_a_stack_argument`).
#[test]
fn an_unknown_alias_write_blocks_an_older_store() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.lea(rdx, qword_ptr(rsp + 32))?;
        a.mov(dword_ptr(rcx), 9)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(!high.done);
    assert!(matches!(call_arg(&high.value), ExprKind::Var(_)));
}

#[test]
fn an_untouched_pre_loop_store_remains_the_call_argument() {
    let ssa = build(64, |a| {
        let mut repeat = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.set_label(&mut repeat)?;
        a.dec(ecx)?;
        a.jnz(repeat)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert_preceding_loop(&ssa);
    let high = argument(&ssa);
    assert!(high.done, "{:?}", high.diagnostics);
    assert_eq!(call_arg(&high.value), &ExprKind::Const { value: 7, size: 4 });
}

/// The loop, not a diamond immediately before the call, must supply the
/// evidence. `stack_merge` handles a direct multi-predecessor call even
/// without 7b; these witnesses exercise the cyclic backward walk instead.
fn assert_preceding_loop(ssa: &vect_ir::SsaFunc) -> u64 {
    let (call, addr) = ssa
        .blocks
        .iter()
        .find_map(|block| {
            block.ops.iter().find_map(|op| {
                (op.code == vect_ir::OpCode::Call
                    && matches!(
                        op.inputs.first(),
                        Some(vect_ir::Operand::Const { value: CALLEE, .. })
                    ))
                .then_some((block, op.addr))
            })
        })
        .expect("the test call survives SSA passes");
    let &[head] = call.preds.as_slice() else {
        panic!("the call must have exactly one predecessor, got {:?}", call.preds);
    };
    let mut pending = ssa.block(head).succs.clone();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(block) = pending.pop() {
        if block == head {
            return addr;
        }
        if block != call.id && seen.insert(block) {
            pending.extend_from_slice(&ssa.block(block).succs);
        }
    }
    panic!("the predecessor of the call must be on the loop");
}

fn assert_loop_argument_is_unresolved(ssa: &vect_ir::SsaFunc) {
    let addr = assert_preceding_loop(ssa);
    let high = argument(ssa);
    assert!(!high.done);
    assert!(
        high.diagnostics
            .iter()
            .any(|d| d.addr == addr && d.kind == vect_decomp::DiagnosticKind::UndefinedRead),
        "no unresolved-argument diagnosis at {addr:#x}: {:?}",
        high.diagnostics
    );
    let ExprKind::Var(unresolved) = call_arg(&high.value) else {
        panic!("unresolved argument must not become a fabricated constant");
    };
    assert!(
        !high
            .value
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|stmt| matches!(stmt, Stmt::Assign { dst, .. } if dst == unresolved))
    );
}

#[test]
fn a_path_bypassing_the_store_into_the_loop_keeps_the_argument_unresolved() {
    let ssa = build(64, |a| {
        let mut repeat = a.create_label();
        a.sub(rsp, 40)?;
        a.test(edx, edx)?;
        a.jz(repeat)?; // Same frame, but this incoming path never writes the argument.
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.set_label(&mut repeat)?;
        a.dec(ecx)?;
        a.jnz(repeat)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert_loop_argument_is_unresolved(&ssa);
}

fn loop_with_later_write(
    write: impl FnOnce(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> vect_ir::SsaFunc {
    build(64, |a| {
        let mut repeat = a.create_label();
        let mut call = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.set_label(&mut repeat)?;
        a.dec(ecx)?;
        a.jz(call)?; // The first iteration can reach the call before the loop write.
        write(a)?;
        a.jmp(repeat)?;
        a.set_label(&mut call)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    })
}

#[test]
fn a_conflicting_full_store_on_a_later_iteration_is_not_one_value() {
    let ssa = loop_with_later_write(|a| a.mov(dword_ptr(rsp + 32), 9));
    let at = assert_preceding_loop(&ssa);
    let high = argument(&ssa);
    assert!(high.done, "call at {at:#x}: {:?}", high.diagnostics);
    assert!(matches!(call_arg(&high.value), ExprKind::Var(_)));

    // The full-store merge can supply either value, but never a single
    // folded constant. Exercise both exits and a repeated back edge.
    for (count, expected) in [(1, 7_u128), (2, 9), (3, 9)] {
        let mut machine =
            vect_analysis::oracle2::seed_machine(&vect_vir_interp::states::states()[0], 64, None);
        machine.write(&vect_ir::Varnode::reg(8, 8), count).unwrap();
        let (stop, trace) = vect_decomp::eval_high_traced(
            &mut machine,
            &high.value,
            ssa.entry_addr,
            ssa.end,
            &|_| None,
        );
        assert!(stop.is_ok(), "{stop:?}");
        assert_eq!(trace.calls, [(CALLEE, vec![expected])], "ecx={count}");
    }
}

#[test]
fn a_partial_overwrite_on_a_later_iteration_blocks_the_old_word() {
    let ssa = loop_with_later_write(|a| a.mov(byte_ptr(rsp + 33), 9));
    assert_loop_argument_is_unresolved(&ssa);
}

#[test]
fn an_intervening_call_does_not_reuse_a_stack_argument() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        a.call(CALLEE + 0x100)?;
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    let high = argument(&ssa);
    assert!(!high.done);
    let ExprKind::Var(unresolved) = call_arg(&high.value) else {
        panic!("unresolved argument must not become a fabricated constant")
    };
    assert!(
        !high
            .value
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|stmt| matches!(stmt, Stmt::Assign { dst, .. } if dst == unresolved))
    );
}

#[test]
fn predecessor_search_spends_the_shared_high_budget() {
    let ssa = build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(dword_ptr(rsp + 32), 7)?;
        for _ in 0..32 {
            let mut next = a.create_label();
            a.jmp(next)?;
            a.set_label(&mut next)?;
        }
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    });
    assert!(argument(&ssa).done);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = Signature::bottom(&abi);
    sig.params = vec![Param {
        index: 4,
        loc: ParamLoc::Stack { offset: 40 },
        size: 4,
        kind: ValueKind::Int,
        confidence: Confidence::Confirmed,
    }];
    let operation_count = ssa.blocks.iter().map(|b| b.ops.len() as u64).sum::<u64>();
    let result = build_high(
        &ssa,
        &frame,
        &abi,
        &Signature::bottom(&abi),
        &[(CALLEE, sig)],
        vect_decomp::Budget { ops: 2 * operation_count, wall: None, ..budget() },
    );
    assert!(!result.done);
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|d| d.kind == vect_decomp::DiagnosticKind::BudgetExhausted)
            .count(),
        1
    );
}
