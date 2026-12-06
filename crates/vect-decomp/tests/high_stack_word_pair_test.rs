//! Two x86 stack words form one argument without replaying either captured load.

mod common;

use common::{ORIGIN32, budget, build};
use iced_x86::{Code, code_asm::*};
use vect_analysis::oracle2::seed_machine;
use vect_decomp::frame::{Frame, SlotKind};
use vect_decomp::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Param, ParamLoc, Partial, Signature, ValueKind,
    analyze_frame, build_high, eval_high_traced, infer_signature,
};
use vect_ir::{IntrinsicId, OpCode, Operand, SsaFunc, SsaOp, Varnode};
use vect_vir_interp::states::states;

const F32: u64 = ORIGIN32 + 0x1000;
const SOURCE: u64 = 0x40_5000;
const SINK: u64 = SOURCE + 4;
const HIGH: i32 = 0x1122_3344;
const OVERWRITE: i32 = 0x4020_0000; // 2.5f32, different from both seeded values.

fn high_of(ssa: &SsaFunc, frame: &Frame, abi: &Abi) -> Partial<HighFunc> {
    let mut callee = Signature::bottom(abi);
    callee.convention = Convention::Cdecl;
    callee.convention_confidence = Confidence::Confirmed;
    callee.confidence = Confidence::Confirmed;
    callee.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    let sig = infer_signature(ssa, frame, abi, &[], &[], budget()).value;
    build_high(ssa, frame, abi, &sig, &[(F32, callee)], budget())
}

fn call_arg(high: &HighFunc) -> (ExprId, u64) {
    let mut calls = high.blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| match s {
        Stmt::Call { target: CallTarget::Direct(target), args, addr, .. } if *target == F32 => {
            let [arg] = args.as_slice() else {
                panic!("expected one eight-byte argument: {args:?}")
            };
            Some((*arg, *addr))
        }
        _ => None,
    });
    let call = calls.next().expect("direct call in High");
    assert!(calls.next().is_none(), "one occurrence of the fixture call");
    call
}

/// Expose the native absolute operands to High's alias classifier. The generic
/// lift puts them behind instruction-local copies; that more conservative form
/// prevents the fold this witness is meant to exercise.
fn expose_absolute_operands(ssa: &mut SsaFunc) {
    for block in &mut ssa.blocks {
        let constants: Vec<_> = block
            .ops
            .iter()
            .filter_map(|op| match op.inputs.as_slice() {
                [value @ Operand::Const { value: SOURCE | SINK, size: 4 }]
                    if op.code == OpCode::Copy =>
                {
                    Some((op.addr, op.output?, *value))
                }
                _ => None,
            })
            .collect();
        for op in &mut block.ops {
            if matches!(op.code, OpCode::Load | OpCode::Store)
                && let Some(Operand::Value(v)) = op.inputs.first_mut()
                && let Some(&(_, _, value)) =
                    constants.iter().find(|&&(at, id, _)| at == op.addr && id == *v)
            {
                op.inputs[0] = value;
            }
        }
    }
}

/// This fixture only uses finite f32 values whose f64 round trip is exact.
fn transfer_value(id: IntrinsicId, input: &[u128]) -> Option<u128> {
    let &[bits] = input else { return None };
    match Code::try_from(id.0 as usize).ok()? {
        Code::Fld_m32fp => Some(u128::from(f64::from(f32::from_bits(bits as u32)).to_bits())),
        Code::Fstp_m32fp => Some(u128::from((f64::from_bits(bits as u64) as f32).to_bits())),
        _ => None,
    }
}

/// Verify that the fixture really hides one of two uses of the same captured
/// SSA value: the x87 read is forwarded, while the push itself is elidable.
fn captured_push(ssa: &SsaFunc, frame: &Frame) -> u64 {
    let call = frame.calls.first().expect("the sole call's frame record");
    let call_sp = call.sp.expect("known incoming SP at call");
    assert!(frame.balanced, "an unbalanced frame does not elide outgoing stores");
    assert!(
        frame.slots.iter().any(|slot| {
            slot.offset == call_sp
                && slot.size == 4
                && slot.reads == 0
                && slot.kind == SlotKind::Outgoing
        }),
        "the captured low word must be an unread outgoing slot: {frame:#?}"
    );

    let block = ssa
        .blocks
        .iter()
        .find(|b| b.ops.iter().any(|op| op.code == OpCode::Call && op.addr == call.at))
        .expect("call block");
    let fp_read = OpCode::Intrinsic(IntrinsicId(Code::Fld_m32fp as u32));
    // The native absolute address can be a constant or an instruction-local
    // Copy of that constant in lifted SSA.
    let at_source = |op: &SsaOp| match op.inputs.first() {
        Some(Operand::Const { value: SOURCE, .. }) => true,
        Some(Operand::Value(address)) => block.ops.iter().any(|def| {
            def.addr == op.addr
                && def.output == Some(*address)
                && def.code == OpCode::Copy
                && matches!(def.inputs.as_slice(), [Operand::Const { value: SOURCE, .. }])
        }),
        _ => false,
    };
    let load = block
        .ops
        .iter()
        .find(|op| op.code == OpCode::Load && at_source(op))
        .expect("the push directly fetches the source dword in the call block");
    let v = load.output.expect("the push's captured load");
    assert_eq!(ssa.values[v.index()].size, 4);
    assert!(ssa.spills.contains(&load.addr), "x87 spill forwarding must recognize the push");
    let users: Vec<_> = block
        .ops
        .iter()
        .filter(|op| op.inputs.contains(&Operand::Value(v)))
        .map(|op| (op.addr, op.code))
        .collect();
    let [(pushed_at, OpCode::Store), (read_at, code)] = users.as_slice() else {
        panic!(
            "the same captured ValueId needs a push-store and a forwarded visible reader: {users:?}"
        );
    };
    assert_eq!((*pushed_at, *code), (load.addr, fp_read));
    let overwrite = block
        .ops
        .iter()
        .find(|op| op.code == OpCode::Store && at_source(op))
        .expect("later store to the original source address");
    assert!(load.addr < *read_at && *read_at < overwrite.addr && overwrite.addr < call.at);
    load.addr
}

#[test]
fn x86_two_stack_words_keep_the_low_word_captured_before_an_aliasing_write() {
    let mut ssa = build(32, |a| {
        a.push(HIGH)?;
        a.push(dword_ptr(SOURCE))?;
        // The forwarded read gives the captured dword a second reader in SSA.
        // The sink makes that reader observable without changing the stack word.
        a.fld(dword_ptr(esp))?;
        a.fstp(dword_ptr(SINK))?;
        a.mov(dword_ptr(SOURCE), OVERWRITE)?;
        a.call(F32)?;
        a.add(esp, 8)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    expose_absolute_operands(&mut ssa);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let push = captured_push(&ssa, &frame.value);
    let high = high_of(&ssa, &frame.value, &abi);
    assert!(high.done, "{:?}\n{:#?}", high.diagnostics, high.value.blocks);
    assert!(
        !high
            .value
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .any(|stmt| { matches!(stmt, Stmt::Store { addr_insn, .. } if *addr_insn == push) }),
        "this test requires the outgoing store to be elided"
    );
    let _ = call_arg(&high.value);

    let source = Varnode::ram(SOURCE, 4);
    let sink = Varnode::ram(SINK, 4);
    for old in [0x3fc0_0000u64, 0x4040_0000] {
        // 1.5f32, 3.0f32 round-trip exactly.
        let mut machine = seed_machine(&states()[0], 32, None);
        machine.set_intrinsics(transfer_value);
        machine.write(&source, old).expect("seed the fetched dword");
        machine.write(&sink, 0).expect("initialize the sink");
        let (stop, trace) =
            eval_high_traced(&mut machine, &high.value, ssa.entry_addr, ssa.end, &|_| None);
        stop.expect("the synthetic caller finishes");
        assert_eq!(machine.read(&sink).unwrap(), old, "the early reader sees the captured dword");
        assert_eq!(machine.read(&source).unwrap(), OVERWRITE as u64, "the aliasing write executes");
        let expected = (HIGH as u128) << 32 | u128::from(old);
        assert_eq!(
            trace.calls,
            [(F32, vec![expected])],
            "the call must not re-read the changed source"
        );
    }
}

#[test]
fn x86_an_insufficient_high_word_leaves_the_eight_byte_argument_unresolved() {
    let ssa = build(32, |a| {
        a.sub(esp, 8)?;
        a.mov(dword_ptr(esp), 0x1234_5678)?;
        a.mov(word_ptr(esp + 4), 0x3456)?;
        a.call(F32)?;
        a.add(esp, 8)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let high = high_of(&ssa, &frame.value, &abi);
    let (arg, call) = call_arg(&high.value);
    assert!(!high.done, "a two-byte store cannot prove the four-byte high word");
    assert!(
        high.diagnostics.iter().any(|d| d.addr == call && d.kind == DiagnosticKind::UndefinedRead),
        "expected a refusal for the argument at the call: {:?}",
        high.diagnostics
    );
    let ExprKind::Var(v) = high.value.expr(arg) else {
        panic!(
            "a partly written high word must not yield a packed value: {:#?}",
            high.value.blocks
        );
    };
    assert!(high.value.vars[v.index()].name.starts_with("unresolved_arg_"));
}
