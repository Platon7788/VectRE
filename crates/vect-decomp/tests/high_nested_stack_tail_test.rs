//! A nested tail transfer reads the captured reaching argument, not a replay.

mod common;

use common::{ORIGIN32, budget, build};
use iced_x86::{
    Code,
    code_asm::{dword_ptr, ecx, edx, esp},
};
use vect_analysis::oracle2::seed_machine;
use vect_decomp::frame::{Frame, Rel};
use vect_decomp::high::{AliasClass, CallTarget, ExprKind, Stmt};
use vect_decomp::{
    Abi, Confidence, Convention, Param, ParamLoc, Signature, ValueKind, analyze_frame, build_high,
    eval_high,
};
use vect_ir::{IntrinsicId, OpCode, Operand, SsaFunc, SsaOp, Varnode};
use vect_vir_interp::{Stop, states::states};

const TARGET: u64 = ORIGIN32 + 0x1000;
const SOURCE: u64 = 0x40_5000;
const OTHER: u64 = SOURCE + 4;
const OBSERVE: u64 = SOURCE + 8;
const OLD: u64 = 0x1122_3344;
const NEW: i32 = 0x5566_7788;

fn caller() -> SsaFunc {
    build(32, |a| {
        let (mut second, mut third, mut inner, mut outer, mut tail) = (
            a.create_label(),
            a.create_label(),
            a.create_label(),
            a.create_label(),
            a.create_label(),
        );
        a.test(ecx, ecx)?;
        a.jz(third)?;
        a.test(edx, edx)?;
        a.jz(second)?;
        a.fld(dword_ptr(SOURCE))?;
        a.fstp(dword_ptr(esp + 4))?;
        a.mov(dword_ptr(SOURCE), NEW)?;
        a.jmp(inner)?;
        a.set_label(&mut second)?;
        a.mov(dword_ptr(esp + 4), 9)?;
        a.set_label(&mut inner)?;
        a.mov(dword_ptr(OTHER), 17)?;
        a.jmp(outer)?;
        a.set_label(&mut third)?;
        a.mov(dword_ptr(esp + 4), 11)?;
        a.set_label(&mut outer)?;
        a.mov(dword_ptr(OTHER), 19)?;
        a.jmp(tail)?;
        a.set_label(&mut tail)?;
        a.jmp(TARGET)
    })
}

/// Bind both joins, the known tail and the actual memory operations in SSA.
fn check_shape(ssa: &SsaFunc, frame: &Frame) -> (u64, u64) {
    let &[(at, Rel::Known(0))] = frame.tails.as_slice() else {
        panic!("the fixture needs one external tail with unchanged SP: {:?}", frame.tails);
    };
    let terminal = ssa
        .blocks
        .iter()
        .find(|b| {
            b.ops.iter().any(|op| {
                op.addr == at
                    && op.code == OpCode::Branch
                    && matches!(op.inputs.first(), Some(Operand::Const { value: TARGET, .. }))
            })
        })
        .expect("known direct tail in SSA");
    let [outer] = terminal.preds.as_slice() else { panic!("tail must follow the outer join") };
    let outer = ssa.block(*outer);
    assert_eq!(outer.preds.len(), 2);
    assert_eq!(outer.preds.iter().filter(|&&id| ssa.block(id).preds.len() == 2).count(), 1);

    let (source, overwrite) = ssa
        .blocks
        .iter()
        .find_map(|block| {
            block
                .ops
                .iter()
                .find(|op| op.code == OpCode::Store && reads_address(&block.ops, op))
                .map(|op| (block, op.addr))
        })
        .expect("a source block overwrites the original address");
    let captured = source
        .ops
        .iter()
        .find(|op| op.code == OpCode::Load && reads_address(&source.ops, op))
        .expect("the source block first loads from the original address");
    let incoming = source
        .ops
        .iter()
        .find(|op| {
            op.code == OpCode::Store
                && matches!(op.inputs.first(), Some(Operand::Value(v))
            if frame.rel[v.index()] == Rel::Known(4))
        })
        .expect("a native store captures that input in the tail argument's stack slot");
    assert!(captured.addr < incoming.addr && incoming.addr < overwrite);
    (at, overwrite)
}

fn reads_address(ops: &[SsaOp], op: &SsaOp) -> bool {
    match op.inputs.first() {
        Some(Operand::Const { value: SOURCE, .. }) => true,
        Some(Operand::Value(address)) => ops.iter().any(|def| {
            def.addr == op.addr
                && def.output == Some(*address)
                && def.code == OpCode::Copy
                && matches!(def.inputs.as_slice(), [Operand::Const { value: SOURCE, .. }])
        }),
        _ => false,
    }
}

// Both test inputs are finite f32 values, so this round trip is exact.
fn transfer_value(id: IntrinsicId, input: &[u128]) -> Option<u128> {
    let &[bits] = input else { return None };
    match Code::try_from(id.0 as usize).ok()? {
        Code::Fld_m32fp => Some(u128::from(f64::from(f32::from_bits(bits as u32)).to_bits())),
        Code::Fstp_m32fp => Some(u128::from((f64::from_bits(bits as u64) as f32).to_bits())),
        _ => None,
    }
}

#[test]
fn a_nested_stack_tail_passes_the_captured_load_before_an_aliasing_write() {
    let ssa = caller();
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let (tail_at, overwrite) = check_shape(&ssa, &frame.value);
    let mut callee = Signature::bottom(&abi);
    callee.convention = Convention::Cdecl;
    callee.convention_confidence = Confidence::Confirmed;
    callee.confidence = Confidence::Confirmed;
    callee.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    // Both sides of the synthetic tail are void.
    let sig = Signature::bottom(&abi);
    let lifted = build_high(&ssa, &frame.value, &abi, &sig, &[(TARGET, callee)], budget());
    assert!(lifted.done, "{:?}", lifted.diagnostics);
    let mut high = lifted.value;
    let (tail_block, tail_stmt, arg) = high
        .blocks
        .iter()
        .enumerate()
        .find_map(|(bi, b)| {
            b.stmts.iter().enumerate().find_map(|(si, stmt)| match stmt {
                Stmt::Call { target: CallTarget::Tail(TARGET), args, addr, .. }
                    if *addr == tail_at =>
                {
                    let [arg] = args.as_slice() else {
                        panic!("tail must pass one argument: {args:?}")
                    };
                    Some((bi, si, *arg))
                }
                _ => None,
            })
        })
        .expect("the nested stack argument must be exposed at the tail transfer");
    let &ExprKind::Var(merged) = high.expr(arg) else {
        panic!("expected a merge of distinct values")
    };
    let producer = high
        .blocks
        .iter()
        .find(|b| {
            b.stmts
                .iter()
                .any(|s| matches!(s, Stmt::Store { addr_insn, .. } if *addr_insn == overwrite))
        })
        .expect("source with an aliasing store in High");
    let index = producer
        .stmts
        .iter()
        .position(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == merged))
        .expect("the argument is assigned in its frontier source block");
    let at = |s: &Stmt| matches!(s, Stmt::Store { addr_insn, .. } if *addr_insn == overwrite);
    assert!(producer.stmts[..index].iter().any(at), "the source-exit write is after the overwrite");
    assert!(
        producer.stmts[index + 1..].iter().any(|s| matches!(s, Stmt::Branch { .. })),
        "the source-exit write is still before the source's transfer"
    );

    // Observe the exact tail argument expression with a normal High Store
    // immediately before its Tail annotation. The High evaluator intentionally
    // skips Tail call targets; only the real external jump remains operative.
    let dest = high.intern(ExprKind::Const { value: OBSERVE, size: 4 });
    high.blocks[tail_block].stmts.insert(
        tail_stmt,
        Stmt::Store {
            addr: dest,
            val: arg,
            size: 4,
            class: AliasClass::Global { addr: OBSERVE },
            addr_insn: tail_at,
        },
    );
    let source = Varnode::ram(SOURCE, 4);
    let observed = Varnode::ram(OBSERVE, 4);
    for (cx_value, dx_value, expected) in [(1, 1, OLD), (1, 0, 9), (0, 0, 11)] {
        let mut machine = seed_machine(&states()[0], 32, None);
        machine.set_intrinsics(transfer_value);
        machine.write(&Varnode::reg(8, 8), cx_value).unwrap();
        machine.write(&Varnode::reg(16, 8), dx_value).unwrap();
        machine.write(&source, OLD).unwrap();
        machine.write(&observed, 0).unwrap();
        let stack = machine.read(&Varnode::reg(32, 8)).unwrap();
        let stop = eval_high(&mut machine, &high, ssa.entry_addr, ssa.end).unwrap();
        assert_eq!(stop, Stop::Left(TARGET));
        assert_eq!(
            machine.read(&Varnode::ram(stack + 4, 4)).unwrap(),
            expected,
            "the original caller's physical argument still contains its reaching store"
        );
        assert_eq!(
            machine.read(&source).unwrap(),
            if cx_value == 1 && dx_value == 1 { NEW as u64 } else { OLD }
        );
        assert_eq!(
            machine.read(&observed).unwrap(),
            expected,
            "reconstructed tail argument must not re-read the changed source; ecx={cx_value}, edx={dx_value}"
        );
    }
}
