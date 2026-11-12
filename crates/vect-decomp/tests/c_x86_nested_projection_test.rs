//! Structure holds original expression IDs while nested byte slices project.
use vect_decomp::high::{AliasClass, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, OpCode, Varnode};

#[test]
fn nested_slices_in_arithmetic_preserve_structure_ids_and_effectful_high_reads() {
    for (effectful, condition) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut high = HighFunc::empty();
        let parameter = high.intern_var(
            "input".into(),
            TypeHint::Unknown { size: 8 },
            VarOrigin::Param { index: 0 },
        );
        high.params.push((0, ParamLoc::Reg(Varnode::reg(8, 8))));
        let input = high.intern(ExprKind::Var(parameter));
        let offset = high.intern(ExprKind::Const { value: 0, size: 1 });
        let four = high.intern(ExprKind::Const { value: 4, size: 1 });
        let low = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [input, offset].into_iter().collect(),
            size: 4,
        });
        let five = high.intern(ExprKind::Const { value: 5, size: 4 });
        let added = high.intern(ExprKind::Op {
            code: OpCode::IntAdd,
            args: [low, five].into_iter().collect(),
            size: 4,
        });
        let upper = if effectful {
            let address = high.intern(ExprKind::Const { value: 0x123400, size: 4 });
            high.intern(ExprKind::Load { addr: address, size: 4, class: AliasClass::Unknown })
        } else {
            high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [input, four].into_iter().collect(),
                size: 4,
            })
        };
        let whole = high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [upper, added].into_iter().collect(),
            size: 8,
        });
        let nested = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [whole, offset].into_iter().collect(),
            size: 4,
        });
        let one = high.intern(ExprKind::Const { value: 1, size: 4 });
        let result = high.intern(ExprKind::Op {
            code: OpCode::IntOr,
            args: [nested, one].into_iter().collect(),
            size: 4,
        });
        let mut st = Structured::empty();
        if condition {
            let then = st.intern(Region::Return { val: Some(one) });
            let els = st.intern(Region::Return { val: Some(five) });
            st.root = Some(st.intern(Region::If { cond: result, then, els: Some(els) }));
        } else {
            st.root = Some(st.intern(Region::Return { val: Some(result) }));
        }
        let original = high.clone();
        let structure = st.clone();
        let mut sig = Signature::bottom(&Abi::for_bits(32));
        sig.params.push(Param {
            index: 0,
            loc: ParamLoc::Reg(Varnode::reg(8, 8)),
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
        sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
        // An effectful upper half cannot be dropped by narrowing; the whole
        // Piece then prints as a real `uint64_t` (no refusal either way).
        assert!(
            !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            "{:?}\n{}",
            c.diagnostics,
            c.text
        );
        if effectful {
            assert_eq!(
                c.text.matches("0x123400").count(),
                1,
                "effectful read lost or duplicated:\n{}",
                c.text
            );
        } else {
            assert!(c.diagnostics.is_empty(), "{c:?}");
            assert!(!c.text.contains("__vect_unknown_"), "{}", c.text);
            assert!(!c.text.contains("uint64_t"), "{}", c.text);
        }
        assert_eq!(high, original, "only the emission clone is transformed");
        assert_eq!(st, structure, "structure's expression references retain their IDs");
    }
}

#[test]
fn structural_projection_preserves_unsupported_copy_width_boundaries() {
    for nested in [false, true] {
        let mut high = HighFunc::empty();
        let input = high.intern(ExprKind::Const { value: 0x12345678, size: 8 });
        let mut unsupported = high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [input].into_iter().collect(),
            size: 3,
        });
        if nested {
            unsupported = high.intern(ExprKind::Op {
                code: OpCode::Copy,
                args: [unsupported].into_iter().collect(),
                size: 8,
            });
        }
        let offset = high.intern(ExprKind::Const { value: 0, size: 1 });
        let value = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [unsupported, offset].into_iter().collect(),
            size: 1,
        });
        let mut st = Structured::empty();
        st.root = Some(st.intern(Region::Return { val: Some(value) }));
        let mut sig = Signature::bottom(&Abi::for_bits(32));
        sig.ret = Some(Return { kind: ValueKind::Int, size: 1, confidence: Confidence::Confirmed });
        let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
        assert!(c.text.contains("__vect_unknown_401000_Copy_3"), "{}", c.text);
    }
}

#[test]
fn unreachable_orphan_variables_in_the_arena_do_not_panic_or_change_live_output() {
    for orphan_index in [2, 25, 37] {
        let mut high = HighFunc::empty();
        let parameter = high.intern_var(
            "input".into(),
            TypeHint::Unsigned { size: 4 },
            VarOrigin::Param { index: 0 },
        );
        let live = high.intern(ExprKind::Var(parameter));
        let output = high.intern_var(
            "eax_value".into(),
            TypeHint::Unsigned { size: 4 },
            VarOrigin::LiveOut { slot: 0 },
        );
        let mut orphan = parameter;
        for index in 2..=orphan_index {
            orphan = high.intern_var(
                format!("removed{index}"),
                TypeHint::Unknown { size: 8 },
                VarOrigin::Scratch,
            );
        }
        let removed = high.intern(ExprKind::Var(orphan));
        let offset = high.intern(ExprKind::Const { value: 0, size: 1 });
        let slice = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [removed, offset].into_iter().collect(),
            size: 4,
        });
        let copy = high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [slice].into_iter().collect(),
            size: 8,
        });
        high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [copy, offset].into_iter().collect(),
            size: 4,
        });
        let block = CfgBuilder::new(0x401000).add_block(0x401000, 0x401001);
        high.entry = Some(block);
        high.blocks.push(HighBlock {
            id: block,
            start: 0x401000,
            end: 0x401001,
            preds: vec![],
            succs: vec![],
            stmts: vec![
                Stmt::Assign { dst: output, src: live, addr: 0x401000 },
                Stmt::Return { val: None, addr: 0x401000 },
            ],
        });
        // The real compactor remaps only statement-reachable expressions;
        // detached expressions intentionally keep their former VarIds.
        high.keep_reachable_vars();
        assert_eq!(high.vars.len(), 2);
        let mut st = Structured::empty();
        let leaf = st.intern(Region::Leaf(block));
        let ret = st.intern(Region::Return { val: None });
        st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
        let original = high.clone();
        let structure = st.clone();
        let mut sig = Signature::bottom(&Abi::for_bits(32));
        sig.params.push(Param {
            index: 0,
            loc: ParamLoc::Stack { offset: 4 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
        sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
        assert!(c.diagnostics.is_empty(), "{orphan_index}: {c:?}");
        let body = c.text.split_once(") {").unwrap().1;
        assert!(body.contains("a0") && body.contains("return "), "{}", c.text);
        assert!(!body.contains("return 0;"), "{}", c.text);
        assert!(!c.text.contains("removed"), "{}", c.text);
        assert_eq!(high, original);
        assert_eq!(st, structure);
    }
}
