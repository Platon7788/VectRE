//! B4.2 print-only controls for readership invisible in a statement-local use walk.
#[path = "common/x86_materialized_byte.rs"]
mod specimen;

use specimen::{ENTRY, MEMORY, Observe, materialized};
use vect_decomp::high::{
    AliasClass, CallTarget, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin,
};
use vect_decomp::out_of_ssa::out_of_ssa;
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, OpCode, Varnode};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Edges {
    Explicit,
    Slot,
    SlotWithUnwrittenRight,
}

fn phi_witness(observe: Observe, edges: Edges) -> (HighFunc, Structured, Signature) {
    let (mut h, _, mut sig) = materialized(observe);
    let [load, ecx, lea, store, _] = h.blocks.pop().unwrap().stmts.try_into().unwrap();
    let Stmt::Assign { dst: lhs, src: lea1, .. } = lea else { unreachable!() };
    let Stmt::Store { addr, val, size, class, .. } = store else { unreachable!() };
    let ExprKind::Op { code: OpCode::Piece, args, size: 8 } = h.expr(lea1) else {
        unreachable!("EAX backing cell");
    };
    let &[synthetic_high, sum] = args.as_slice() else { unreachable!() };
    let ExprKind::Op { code: OpCode::IntAdd, args, size: 4 } = h.expr(sum) else {
        unreachable!("dword LEA");
    };
    let &[dword, _] = args.as_slice() else { unreachable!() };
    let two = h.intern(ExprKind::Const { value: 2, size: 4 });
    let second_sum = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [dword, two].into_iter().collect(),
        size: 4,
    });
    let lea2 = h.intern(ExprKind::Op {
        code: OpCode::Piece,
        args: [synthetic_high, second_sum].into_iter().collect(),
        size: 8,
    });
    let rhs = h.intern_var(
        "right_eax".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let phi = h.intern_var(
        "joined_eax".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let phi_read = h.intern(ExprKind::Var(phi));
    let ExprKind::Op { code: OpCode::SubPiece, args, .. } = h.expr(val) else {
        unreachable!("store is an EAX slice");
    };
    let &[_, offset] = args.as_slice() else { unreachable!() };
    let joined = h.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [phi_read, offset].into_iter().collect(),
        size,
    });

    let stack = ParamLoc::Stack { offset: 4 };
    sig.params.push(Param {
        index: 0,
        loc: stack,
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    let selector =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Param { index: 0 });
    h.params.push((0, stack));
    let cond = h.intern(ExprKind::Var(selector));

    let mut ids = CfgBuilder::new(ENTRY);
    let entry = ids.add_block(ENTRY, ENTRY + 0x10);
    let left = ids.add_block(ENTRY + 0x10, ENTRY + 0x20);
    let right = ids.add_block(ENTRY + 0x20, ENTRY + 0x30);
    let join = ids.add_block(ENTRY + 0x30, ENTRY + 0x40);
    h.entry = Some(entry);
    h.phi[phi.index()] = true;
    h.phi_blocks.push((phi, join));
    if edges == Edges::Explicit {
        h.phi_args.extend([(phi, left, lhs), (phi, right, rhs)]);
    }
    let goto_join = |addr| Stmt::Branch { cond: None, taken: join, fall: None, leave: None, addr };
    let mut right_stmts = Vec::new();
    if edges != Edges::SlotWithUnwrittenRight {
        right_stmts.push(Stmt::Assign { dst: rhs, src: lea2, addr: ENTRY + 0x20 });
    }
    right_stmts.push(goto_join(ENTRY + 0x2f));
    h.blocks = vec![
        HighBlock {
            id: entry,
            start: ENTRY,
            end: ENTRY + 0x10,
            preds: vec![],
            succs: vec![left, right],
            stmts: vec![
                load,
                ecx,
                Stmt::Branch {
                    cond: Some(cond),
                    taken: left,
                    fall: Some(right),
                    leave: None,
                    addr: ENTRY + 0xf,
                },
            ],
        },
        HighBlock {
            id: left,
            start: ENTRY + 0x10,
            end: ENTRY + 0x20,
            preds: vec![entry],
            succs: vec![join],
            stmts: vec![
                Stmt::Assign { dst: lhs, src: lea1, addr: ENTRY + 0x10 },
                goto_join(ENTRY + 0x1f),
            ],
        },
        HighBlock {
            id: right,
            start: ENTRY + 0x20,
            end: ENTRY + 0x30,
            preds: vec![entry],
            succs: vec![join],
            stmts: right_stmts,
        },
        HighBlock {
            id: join,
            start: ENTRY + 0x30,
            end: ENTRY + 0x40,
            preds: vec![left, right],
            succs: vec![],
            stmts: vec![
                Stmt::Store { addr, val: joined, size, class, addr_insn: ENTRY + 0x30 },
                Stmt::Return { val: None, addr: ENTRY + 0x3f },
            ],
        },
    ];

    let mut st = Structured::empty();
    let e = st.intern(Region::Leaf(entry));
    let l = st.intern(Region::Leaf(left));
    let r = st.intern(Region::Leaf(right));
    let bifurcation = st.intern(Region::If { cond, then: l, els: Some(r) });
    let tail = st.intern(Region::Leaf(join));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![e, bifurcation, tail, ret])));
    (h, st, sig)
}

#[test]
fn materialized_phi_with_two_proven_low_edges_ignores_old_ecx() {
    let (h, st, sig) = phi_witness(Observe::Al, Edges::Explicit);
    let lowered = out_of_ssa(&h, &st, &Abi::for_bits(32), None, ENTRY);
    assert!(lowered.slot_phi_slots.is_empty(), "fixture did not use SSA edge copies");
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(!c.text.contains("__vect_entry_ecx"), "only the low phi lane is read:\n{}", c.text);
}

#[test]
fn materialized_phi_with_wide_or_unproven_slot_inputs_is_not_discarded() {
    for (observe, edges) in [(Observe::Ah, Edges::Explicit), (Observe::Eax, Edges::Slot)] {
        let (h, st, sig) = phi_witness(observe, edges);
        let lowered = out_of_ssa(&h, &st, &Abi::for_bits(32), None, ENTRY);
        assert_eq!(lowered.slot_phi_slots.contains(&0), edges == Edges::Slot);
        let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
        assert!(c.diagnostics.is_empty(), "{observe:?}: {:?}\n{}", c.diagnostics, c.text);
        assert!(
            c.text.contains("__vect_entry_ecx"),
            "lost requested bytes in {observe:?}:\n{}",
            c.text
        );
    }

    let (h, st, sig) = phi_witness(Observe::Al, Edges::SlotWithUnwrittenRight);
    let lowered = out_of_ssa(&h, &st, &Abi::for_bits(32), None, ENTRY);
    assert!(lowered.slot_phi_slots.contains(&0), "fixture lacks an implicit last-write reader");
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(
        c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::OutOfSsa),
        "an unwritten incoming EAX slot must not turn into a source byte or zero:\n{}",
        c.text
    );
}

#[test]
fn a_complete_phi_that_cannot_place_edge_copies_preserves_reaching_slot_values() {
    let (mut h, st, sig) = phi_witness(Observe::Al, Edges::Explicit);
    // The metadata still covers both edges with correct byte widths. A
    // frame cell is not a C value var, so edge lowering rejects that plan
    // and instead reads the last EAX write on both branches.
    let frame = h.intern_var(
        "edge_frame".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::Frame { offset: -8 },
    );
    h.phi_args[1].2 = frame;
    let lowered = out_of_ssa(&h, &st, &Abi::for_bits(32), None, ENTRY);
    assert!(lowered.slot_phi_slots.contains(&0), "fixture must fall back after edge planning");
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        c.text.contains("__vect_entry_ecx"),
        "the slot fallback was not conservatively kept:\n{}",
        c.text
    );
}

#[test]
fn a_low_store_does_not_hide_the_implicit_full_eax_return() {
    for exact_return in [true, false] {
        let (mut h, st, mut sig) = materialized(Observe::Al);
        sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        let result = h.blocks[0]
            .stmts
            .iter()
            .find_map(|s| match s {
                Stmt::Assign { dst, .. }
                    if h.vars[dst.index()].origin == VarOrigin::LiveOut { slot: 0 } =>
                {
                    Some(*dst)
                }
                _ => None,
            })
            .unwrap();
        let block = h.blocks[0].id;
        assert!(matches!(h.blocks[0].stmts.last(), Some(Stmt::Return { val: None, .. })));
        if exact_return {
            h.ret_values.push((block, 0, result));
        }
        let lowered = out_of_ssa(&h, &st, &Abi::for_bits(32), Some(Varnode::reg(0, 4)), ENTRY);
        assert!(lowered.returns.contains_key(&block), "fixture lacks a return-slot consumer");
        let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
        assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
        assert!(
            c.text.contains("return ") && c.text.contains("__vect_entry_ecx"),
            "old ECX affects the full return:\n{}",
            c.text
        );
    }
}

/// The physical EAX word whose low byte the original fixture stores.
fn materialized_eax_word(high: &mut HighFunc) -> ExprId {
    let Stmt::Store { val, .. } = high.blocks[0].stmts[3] else { unreachable!() };
    let ExprKind::Op { code: OpCode::SubPiece, args, size: 1 } = high.expr(val) else {
        unreachable!("fixture no longer uses a low-byte store");
    };
    let args = args.clone();
    high.intern(ExprKind::Op { code: OpCode::SubPiece, args, size: 4 })
}

#[test]
fn a_one_byte_compare_result_still_needs_both_full_operands() {
    let (mut h, st, sig) = materialized(Observe::Al);
    let eax = materialized_eax_word(&mut h);
    let distinct_high_bytes = h.intern(ExprKind::Const { value: 0x1234_5601, size: 4 });
    let compare = h.intern(ExprKind::Op {
        code: OpCode::IntEqual,
        args: [eax, distinct_high_bytes].into_iter().collect(),
        size: 1,
    });
    let Stmt::Store { val, .. } = &mut h.blocks[0].stmts[3] else { unreachable!() };
    *val = compare;
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(c.text.contains(" == "), "fixture did not emit its comparison:\n{}", c.text);
    assert!(
        c.text.contains("__vect_entry_ecx"),
        "comparison reads all input bytes, not just the width of its result:\n{}",
        c.text
    );
}

#[test]
fn an_explicit_full_word_call_argument_keeps_the_old_bytes() {
    const CALLEE: u64 = ENTRY + 0x1000;
    let (mut h, st, sig) = materialized(Observe::Al);
    let eax = materialized_eax_word(&mut h);
    // Keep the copied registers in High temporaries: the conservative
    // fence for live machine slots cannot replace the explicit arg edge.
    // Temporaries hold physical words; GP32 no longer narrows them for us.
    h.vars[h.entry_values[0].0.index()].hint = TypeHint::Unknown { size: 4 };
    for i in 1..3 {
        let Stmt::Assign { dst, src, .. } = h.blocks[0].stmts[i] else { unreachable!() };
        h.vars[dst.index()].origin = VarOrigin::Scratch;
        h.vars[dst.index()].hint = TypeHint::Unknown { size: 4 };
        let ExprKind::Op { code: OpCode::Piece, args, size } = &mut h.exprs[src.index()] else {
            unreachable!("fixture's backing value must be a Piece")
        };
        *size = 4;
        let &[upper, lower] = args.as_slice() else { unreachable!() };
        match &mut h.exprs[upper.index()] {
            ExprKind::Op { code: OpCode::SubPiece, size, .. } => *size = 3,
            ExprKind::Const { value: 0, .. } => h.copy_expr(src, lower),
            _ => unreachable!("the physical word must keep an old or zero upper part"),
        }
    }
    h.blocks[0].stmts.insert(
        3,
        Stmt::Call {
            target: CallTarget::Direct(CALLEE),
            args: vec![eax],
            ret: None,
            addr: ENTRY + 7,
        },
    );
    h.call_types.push(vect_decomp::high::CallType {
        addr: ENTRY + 7,
        ret: vect_decomp::high::CallResult::Void,
        doubles: 0,
        passing: Default::default(),
    });
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    let call = format!("    sub_{CALLEE:X}(");
    assert!(c.text.lines().any(|line| line.starts_with(&call)), "{}", c.text);
    assert!(
        c.text.contains("__vect_entry_ecx"),
        "the callee observes the full argument even though the store is narrow:\n{}",
        c.text
    );
}

#[test]
fn a_typed_call_result_does_not_prove_all_register_inputs_were_recovered() {
    let (mut h, st, sig) = materialized(Observe::Al);
    h.blocks[0].stmts.insert(
        3,
        Stmt::Call {
            target: CallTarget::Direct(ENTRY + 0x1000),
            args: vec![],
            ret: None,
            addr: ENTRY + 7,
        },
    );
    h.call_types.push(vect_decomp::high::CallType {
        addr: ENTRY + 7,
        ret: vect_decomp::high::CallResult::Void,
        doubles: 0,
        passing: Default::default(),
    });
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        c.text.contains("__vect_entry_ecx"),
        "an unseen register input cannot be assumed dead:\n{}",
        c.text
    );
}

#[test]
fn a_narrow_store_needs_its_full_address() {
    let (mut h, st, sig) = materialized(Observe::Al);
    let eax = materialized_eax_word(&mut h);
    let Stmt::Store { addr, .. } = &mut h.blocks[0].stmts[3] else { unreachable!() };
    *addr = eax;
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        c.text
            .lines()
            .filter_map(|line| line.split_once(" = "))
            .any(|(lhs, _)| lhs.trim_start().starts_with("*(uint8_t *)")),
        "fixture did not emit its one-byte store:\n{}",
        c.text
    );
    assert!(
        c.text.contains("__vect_entry_ecx"),
        "the store size bounds the written value, not its address:\n{}",
        c.text
    );
}

fn addresses(text: &str) -> usize {
    let hex = format!("0X{MEMORY:X}");
    let decimal = MEMORY.to_string();
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.eq_ignore_ascii_case(&hex) || *s == decimal.as_str())
        .count()
}

#[test]
fn a_store_between_capture_and_use_does_not_replay_the_partial_load() {
    let (mut h, st, sig) = materialized(Observe::Al);
    let Stmt::Store { addr, .. } = h.blocks[0].stmts[3] else { unreachable!() };
    let overwritten = h.intern(ExprKind::Const { value: 0xe7, size: 1 });
    h.blocks[0].stmts.insert(
        3,
        Stmt::Store {
            addr,
            val: overwritten,
            size: 1,
            class: AliasClass::Unknown,
            addr_insn: ENTRY + 7,
        },
    );
    let c = emit_c(&h, &st, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    let accesses: Vec<_> = c.text.lines().filter(|line| addresses(line) != 0).collect();
    assert_eq!(addresses(&c.text), 3, "one read and two stores to [m]:\n{}", c.text);
    assert_eq!(accesses.len(), 3, "the capture cannot be moved into the final store:\n{}", c.text);
    for (line, wanted) in accesses.into_iter().zip([(0, 1), (1, 0), (1, 0)]) {
        let (lhs, rhs) = line.split_once(" = ").expect("emitted memory assignment");
        assert_eq!((addresses(lhs), addresses(rhs)), wanted, "{}", c.text);
    }
    assert!(
        !c.text.contains("__vect_entry_ecx"),
        "the old ECX bytes are not needed even with an interposed store:\n{}",
        c.text
    );
}
