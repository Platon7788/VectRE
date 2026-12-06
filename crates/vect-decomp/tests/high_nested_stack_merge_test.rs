//! A later call must see the reaching stack argument through two successive
//! CFG joins, and must not invent one when a path has no complete store.
mod common;

use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{CallTarget, ExprKind, HighFunc, Stmt};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Param, ParamLoc, Partial, Signature, ValueKind,
    analyze_frame, build_high, eval_high_traced, infer_signature,
};
use vect_ir::{OpCode, Operand, SsaFunc, Varnode};
use vect_vir_interp::states::states;

const CALLEE: u64 = ORIGIN32 + 0x1000;

#[derive(Clone, Copy)]
enum Case {
    Complete,
    MissingInnerStore,
    OverlappingByte,
}

fn caller(case: Case) -> SsaFunc {
    build(32, |a| {
        let (mut nine, mut eleven, mut inner, mut outer, mut invoke) = (
            a.create_label(),
            a.create_label(),
            a.create_label(),
            a.create_label(),
            a.create_label(),
        );
        a.sub(esp, 8)?;
        a.test(ecx, ecx)?;
        a.jz(eleven)?;
        a.test(edx, edx)?;
        a.jz(nine)?;
        a.mov(dword_ptr(esp), 7)?;
        a.jmp(inner)?;
        a.set_label(&mut nine)?;
        match case {
            Case::MissingInnerStore => a.mov(dword_ptr(esp + 4), 9)?,
            Case::Complete | Case::OverlappingByte => a.mov(dword_ptr(esp), 9)?,
        }
        a.set_label(&mut inner)?;
        // The extra reserved word is disjoint from the outgoing argument.
        a.mov(dword_ptr(esp + 4), 17)?;
        a.jmp(outer)?;
        a.set_label(&mut eleven)?;
        a.mov(dword_ptr(esp), 11)?;
        a.set_label(&mut outer)?;
        match case {
            Case::OverlappingByte => a.mov(byte_ptr(esp + 1), 0x7f)?,
            Case::Complete | Case::MissingInnerStore => a.mov(dword_ptr(esp + 4), 19)?,
        }
        a.jmp(invoke)?;
        a.set_label(&mut invoke)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.xor(eax, eax)?;
        a.ret()
    })
}

fn check_topology(ssa: &SsaFunc) -> u64 {
    let (call, at) = ssa
        .blocks
        .iter()
        .find_map(|block| {
            block
                .ops
                .iter()
                .find(|op| {
                    op.code == OpCode::Call
                        && matches!(op.inputs.first(), Some(Operand::Const { value: CALLEE, .. }))
                })
                .map(|op| (block, op.addr))
        })
        .expect("fixture contains the direct call");
    let [outer] = call.preds.as_slice() else {
        panic!("the call needs a sole predecessor, got {:?}", call.preds);
    };
    let outer = ssa.block(*outer);
    assert_eq!(outer.preds.len(), 2, "outer join predecessors");
    assert_eq!(
        outer.preds.iter().filter(|&&id| ssa.block(id).preds.len() == 2).count(),
        1,
        "one incoming arm of the outer join must itself be a two-way join"
    );
    at
}

fn high_of(ssa: &SsaFunc) -> Partial<HighFunc> {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let sig = infer_signature(ssa, &frame, &abi, &[], &[], budget()).value;
    let mut callee = Signature::bottom(&abi);
    callee.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    callee.convention = Convention::Cdecl;
    callee.convention_confidence = Confidence::Confirmed;
    callee.confidence = Confidence::Confirmed;
    build_high(ssa, &frame, &abi, &sig, &[(CALLEE, callee)], budget())
}

fn call_arg(high: &HighFunc, at: u64) -> &ExprKind {
    let args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(CALLEE), addr, args, .. } if *addr == at => {
                Some(args)
            }
            _ => None,
        })
        .expect("High contains the target call");
    let [arg] = args.as_slice() else {
        panic!("expected exactly one argument, got {args:?}");
    };
    high.expr(*arg)
}

#[test]
fn nested_stack_joins_pass_the_argument_from_each_executed_path() {
    let ssa = caller(Case::Complete);
    let at = check_topology(&ssa);
    let high = high_of(&ssa);
    assert!(high.done, "call at {at:#x}: {:?}", high.diagnostics);
    assert!(matches!(call_arg(&high.value, at), ExprKind::Var(_)));

    let seed = &states()[0];
    let (cx_reg, dx_reg) = (Varnode::reg(8, 8), Varnode::reg(16, 8));
    for (cx_value, dx_value, expected) in [(1, 1, 7_u128), (1, 0, 9), (0, 0, 11)] {
        let mut machine = seed_machine(seed, 32, None);
        machine.write(&cx_reg, cx_value).unwrap();
        machine.write(&dx_reg, dx_value).unwrap();
        // None records the High Call expression rather than rereading the stack.
        let (stop, trace) =
            eval_high_traced(&mut machine, &high.value, ssa.entry_addr, ssa.end, &|_| None);
        assert!(stop.is_ok(), "ecx={cx_value}, edx={dx_value}: {stop:?}");
        assert_eq!(trace.calls, [(CALLEE, vec![expected])], "ecx={cx_value}, edx={dx_value}");
    }
}

fn assert_does_not_invent_an_argument(case: Case) {
    let ssa = caller(case);
    let at = check_topology(&ssa);
    let high = high_of(&ssa);
    assert!(!high.done);
    assert!(
        high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead && d.addr == at),
        "missing diagnostic for call at {at:#x}: {:?}",
        high.diagnostics
    );
    let &ExprKind::Var(unresolved) = call_arg(&high.value, at) else {
        panic!("the argument must remain an unresolved variable");
    };
    assert!(
        !high
            .value
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == unresolved)),
        "unresolved argument must not acquire an assignment on any path"
    );
}

#[test]
fn nested_stack_merge_rejects_a_missing_inner_store() {
    assert_does_not_invent_an_argument(Case::MissingInnerStore);
}

#[test]
fn nested_stack_merge_rejects_a_partial_overwrite_after_the_joins() {
    assert_does_not_invent_an_argument(Case::OverlappingByte);
}
