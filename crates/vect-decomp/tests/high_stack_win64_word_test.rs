//! Win64's lone-dword compatibility fallback must not undo an overlapping
//! write to the upper dword of a fully populated eight-byte argument.
mod common;

use common::{ORIGIN, budget, build};
use iced_x86::code_asm::{dword_ptr, ecx, edx, qword_ptr, r8d, r9d, rax, rsp};
use vect_analysis::oracle2::seed_machine;
use vect_decomp::frame::{Frame, Rel};
use vect_decomp::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, Param, ParamLoc, Partial, Signature, ValueKind, analyze_frame,
    build_high, eval_high_traced,
};
use vect_ir::{OpCode, Operand, SsaFunc};
use vect_vir_interp::states::states;

const CALLEE: u64 = ORIGIN + 0x1000;
const OLD: u64 = 0x1122_3344_5566_7788;
const NEW_HIGH: u32 = 0x1234_5678;
const LONE_LOW: u32 = 0x8123_4567;

#[derive(Clone, Copy)]
enum Pattern {
    HighAfterQword,
    LowAfterQword,
    HighBeforeLow,
    LoneLow,
}

fn caller(pattern: Pattern) -> SsaFunc {
    build(64, |a| {
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.mov(edx, 2)?;
        a.mov(r8d, 3)?;
        a.mov(r9d, 4)?;
        match pattern {
            Pattern::HighAfterQword | Pattern::LowAfterQword => {
                a.mov(rax, OLD)?;
                a.mov(qword_ptr(rsp + 32), rax)?;
                if matches!(pattern, Pattern::HighAfterQword) {
                    a.mov(dword_ptr(rsp + 36), NEW_HIGH)?;
                } else {
                    a.mov(dword_ptr(rsp + 32), LONE_LOW)?;
                }
            }
            Pattern::HighBeforeLow => {
                a.mov(dword_ptr(rsp + 36), NEW_HIGH)?;
                a.mov(dword_ptr(rsp + 32), LONE_LOW)?;
            }
            Pattern::LoneLow => a.mov(dword_ptr(rsp + 32), LONE_LOW)?,
        }
        a.call(CALLEE)?;
        a.add(rsp, 40)?;
        a.ret()
    })
}

fn check_form(ssa: &SsaFunc, frame: &Frame, pattern: Pattern) -> u64 {
    let (at, before) = ssa
        .blocks
        .iter()
        .find_map(|block| {
            let at = block.ops.iter().position(|op| {
                op.code == OpCode::Call
                    && matches!(op.inputs.first(), Some(Operand::Const { value: CALLEE, .. }))
            })?;
            Some((block.ops[at].addr, &block.ops[..at]))
        })
        .expect("fixture contains the direct call");
    let site = frame.calls.iter().find(|call| call.at == at).expect("analyzed call site");
    assert_eq!(site.target, Some(CALLEE));
    assert_eq!(site.sp, Some(-40), "pre-call SP relative to entry");

    let stores: Vec<_> = before
        .iter()
        .filter_map(|op| {
            if op.code != OpCode::Store {
                return None;
            }
            let [Operand::Value(addr), src] = op.inputs.as_slice() else { return None };
            let Rel::Known(offset @ (-8 | -4)) = frame.rel[addr.index()] else { return None };
            let size = match *src {
                Operand::Const { size, .. } => size,
                Operand::Value(v) => ssa.values[v.index()].size,
            };
            Some((offset, size))
        })
        .collect();
    let expected: &[(i64, u16)] = match pattern {
        Pattern::HighAfterQword => &[(-8, 8), (-4, 4)],
        Pattern::LowAfterQword => &[(-8, 8), (-8, 4)],
        Pattern::HighBeforeLow => &[(-4, 4), (-8, 4)],
        Pattern::LoneLow => &[(-8, 4)],
    };
    assert_eq!(stores, expected, "post-pass argument stores in execution order");
    at
}

fn high_of(ssa: &SsaFunc, pattern: Pattern) -> (Partial<HighFunc>, u64) {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let at = check_form(ssa, &frame, pattern);
    let mut callee = Signature::bottom(&abi);
    for (index, loc) in abi
        .int_args
        .iter()
        .copied()
        .map(ParamLoc::Reg)
        .chain([ParamLoc::Stack { offset: 40 }])
        .enumerate()
    {
        callee.params.push(Param {
            index,
            loc,
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
    }
    callee.confidence = Confidence::Confirmed;
    (build_high(ssa, &frame, &abi, &Signature::bottom(&abi), &[(CALLEE, callee)], budget()), at)
}

fn fifth_arg(high: &HighFunc, at: u64) -> ExprId {
    let args = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|stmt| match stmt {
            Stmt::Call { target: CallTarget::Direct(CALLEE), addr, args, .. } if *addr == at => {
                Some(args)
            }
            _ => None,
        })
        .expect("High emitted the target call");
    assert_eq!(args.len(), 5);
    args[4]
}

#[test]
fn upper_dword_overwrite_cannot_reuse_the_older_qword() {
    // The full argument is 0x12345678_55667788 in the machine. The current
    // proof does not combine partial overwrites; it must not return OLD.
    refuse_widening(Pattern::HighAfterQword);
}

#[test]
fn newer_low_dword_does_not_zero_the_high_half_of_an_older_qword() {
    refuse_widening(Pattern::LowAfterQword);
}

#[test]
fn an_explicit_upper_dword_prevents_compatibility_widening() {
    refuse_widening(Pattern::HighBeforeLow);
}

fn refuse_widening(pattern: Pattern) {
    let ssa = caller(pattern);
    let (high, at) = high_of(&ssa, pattern);
    let arg = high.value.expr(fifth_arg(&high.value, at));
    assert!(!high.done, "overlapping stores do not prove this argument: {arg:?}");
    assert!(
        high.diagnostics.iter().any(|d| d.addr == at && d.kind == DiagnosticKind::UndefinedRead),
        "{:?}",
        high.diagnostics
    );
    let &ExprKind::Var(unresolved) = arg else { panic!("expected unresolved argument: {arg:?}") };
    assert!(
        !high
            .value
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == unresolved))
    );
}

#[test]
fn a_lone_dword_still_uses_the_win64_compatibility_widening() {
    let ssa = caller(Pattern::LoneLow);
    let (high, at) = high_of(&ssa, Pattern::LoneLow);
    assert!(high.done, "call at {at:#x}: {:?}", high.diagnostics);
    let _ = fifth_arg(&high.value, at);
    let mut machine = seed_machine(&states()[0], 64, None);
    // Inspect the inferred High operand, not the native uninitialized
    // upper bytes of this compatibility case.
    let (stop, trace) =
        eval_high_traced(&mut machine, &high.value, ssa.entry_addr, ssa.end, &|_| None);
    assert!(stop.is_ok(), "{stop:?}");
    assert_eq!(trace.calls, [(CALLEE, vec![1, 2, 3, 4, u128::from(LONE_LOW)])]);
}
