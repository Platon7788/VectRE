//! Operation boundaries and width-preserving C emission, independent of corpus.

use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return,
    Signature, Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, IntrinsicId, OpCode};
use vect_lift::x86::X86Lifter;

const ENTRY: u64 = 0x1_4000_1000;

fn params(widths: &[u16], result: u16) -> (HighFunc, Vec<ExprId>, Signature) {
    let abi = Abi::for_bits(64);
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&abi);
    let mut expressions = Vec::new();
    for (index, &size) in widths.iter().enumerate() {
        let id = high.intern_var(
            format!("input{index}"),
            TypeHint::Unsigned { size },
            VarOrigin::Param { index },
        );
        expressions.push(high.intern(ExprKind::Var(id)));
        sig.params.push(Param {
            index,
            loc: ParamLoc::Reg(abi.int_args[index]),
            kind: ValueKind::Int,
            size,
            confidence: Confidence::Confirmed,
        });
    }
    sig.ret =
        Some(Return { kind: ValueKind::Int, size: result, confidence: Confidence::Confirmed });
    (high, expressions, sig)
}

fn op(high: &mut HighFunc, code: OpCode, args: &[ExprId], size: u16) -> ExprId {
    high.intern(ExprKind::Op { code, args: args.iter().copied().collect(), size })
}

#[test]
fn unsupported_casts_cannot_disappear_through_self_xor() {
    for code in [OpCode::Copy, OpCode::IntZExt, OpCode::IntSExt, OpCode::SubPiece] {
        let (mut high, _, sig) = params(&[], 4);
        // A 16-byte constant's slice folds to its value (`lanes`); a value
        // the printer cannot narrow is what must stay a refused boundary.
        let wide = if code == OpCode::SubPiece {
            let v = high.intern_var(
                "wide".into(),
                TypeHint::Unknown { size: 16 },
                VarOrigin::LiveOut { slot: 256 },
            );
            high.intern(ExprKind::Var(v))
        } else {
            high.intern(ExprKind::Const { value: 0, size: 16 })
        };
        let offset = high.intern(ExprKind::Const { value: 0, size: 1 });
        let args = if code == OpCode::SubPiece { vec![wide, offset] } else { vec![wide] };
        let cast = op(&mut high, code, &args, 4);
        let value = op(&mut high, OpCode::IntXor, &[cast, cast], 4);
        let c = emit(&high, value, &sig);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{code:?}: {c:?}");
        assert!(c.text.contains(&format!("_{code:?}_4_16")), "{code:?}: {}", c.text);
    }
}

fn emit(high: &HighFunc, value: ExprId, sig: &Signature) -> Decompiled {
    emit_bits(high, value, sig, 64)
}

fn emit_bits(high: &HighFunc, value: ExprId, sig: &Signature, bits: u32) -> Decompiled {
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    emit_c(high, &st, sig, ENTRY, bits, None)
}

#[test]
fn representation_widths_cannot_bypass_operation_boundaries() {
    let (mut high, args, mut sig) = params(&[8], 4);
    let offset = high.intern(ExprKind::Const { value: 4, size: 1 });
    let upper = op(&mut high, OpCode::SubPiece, &[args[0], offset], 4);
    let upper = emit_bits(&high, upper, &sig, 32);
    assert!(upper.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{upper:?}");

    // An eight-byte load is a real 64-bit value on x86 too: `uint64_t`.
    let address = high.intern(ExprKind::Const { value: 0x2000, size: 4 });
    let load = high.intern(ExprKind::Load { addr: address, size: 8, class: AliasClass::Unknown });
    sig.params.clear();
    let load = emit_bits(&high, load, &sig, 32);
    assert!(!load.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{load:?}");
    assert!(load.text.contains("*(uint64_t *)"), "{}", load.text);

    // Even a small constant cannot prove a wide integer return ABI.
    sig.ret.as_mut().unwrap().size = 8;
    let literal = high.intern(ExprKind::Const { value: 1, size: 4 });
    let ret = emit_bits(&high, literal, &sig, 32);
    assert!(ret.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{ret:?}");

    // Signature inputs matter even if the function body does not read them.
    let (mut high, args, sig) = params(&[16], 4);
    let literal = high.intern(ExprKind::Const { value: 1, size: 4 });
    for value in [literal, args[0]] {
        let c = emit(&high, value, &sig);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    }

    let (high, args, sig) = params(&[8], 8);
    let c = emit(&high, args[0], &sig);
    assert!(c.diagnostics.is_empty(), "supported x64 representation: {c:?}");
}

#[test]
fn discarded_wide_high_reads_do_not_require_a_c_representation() {
    let (mut high, _, sig) = params(&[], 4);
    let address = high.intern(ExprKind::Const { value: 0x2000, size: 4 });
    let load = high.intern(ExprKind::Load { addr: address, size: 8, class: AliasClass::Unknown });
    let scratch =
        high.intern_var("discarded".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let scratch_expr = high.intern(ExprKind::Var(scratch));
    let literal = high.intern(ExprKind::Const { value: 1, size: 4 });
    // Deobfuscation can leave High statements outside the recovered region tree.
    let mut cfg = CfgBuilder::new(ENTRY);
    let block = cfg.add_block(ENTRY, ENTRY + 4);
    let orphan = cfg.add_block(ENTRY + 4, ENTRY + 8);
    let result = high.intern_var(
        "result".into(),
        TypeHint::Unknown { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    high.entry = Some(block);
    high.blocks.push(HighBlock {
        id: block,
        start: ENTRY,
        end: ENTRY + 4,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Assign { dst: result, src: literal, addr: ENTRY },
            Stmt::Return { val: None, addr: ENTRY + 3 },
        ],
    });
    high.blocks.push(HighBlock {
        id: orphan,
        start: ENTRY + 4,
        end: ENTRY + 8,
        succs: vec![],
        preds: vec![],
        stmts: vec![Stmt::Assign { dst: scratch, src: load, addr: ENTRY + 4 }],
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    let discarded = emit_c(&high, &st, &sig, ENTRY, 32, None);
    assert!(discarded.diagnostics.is_empty(), "discarded High: {discarded:?}");
    assert!(!discarded.text.contains("*("), "{}", discarded.text);
    // Read by the tree, an eight-byte load or scratch value is a real 64-bit
    // C value on x86; an eight-byte register slot is not (it is a word).
    high.blocks.clear();
    high.entry = None;
    for value in [load, scratch_expr] {
        let emitted = emit_bits(&high, value, &sig, 32);
        assert!(
            !emitted.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            "a real wide read: {emitted:?}"
        );
    }
    // A GPR slot is narrowed to its word; the FS base slot is not, and it is
    // 32-bit architecturally.
    let register = high.intern_var(
        "fs_base".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: vect_decomp::abi::FS_BASE.offset },
    );
    let register = high.intern(ExprKind::Var(register));
    let emitted = emit_bits(&high, register, &sig, 32);
    assert!(
        emitted.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
        "an eight-byte register slot: {emitted:?}"
    );
}

#[test]
fn unresolved_intrinsic_keeps_opcode_inputs_and_refusal() {
    let (mut high, args, sig) = params(&[4, 4], 4);
    let intrinsic = op(&mut high, OpCode::Intrinsic(IntrinsicId(173)), &args, 4);
    let c = emit(&high, intrinsic, &sig);
    let name = X86Lifter::intrinsic_name(IntrinsicId(173)).unwrap().to_lowercase();
    assert!(c.text.contains(&format!("return __vect_unknown_{name}_4_4_4(a0, a1)")), "{}", c.text);
    let refusals: Vec<_> =
        c.diagnostics.iter().filter(|d| d.kind == DiagnosticKind::Refusal).collect();
    assert_eq!(refusals.len(), 1, "{:?}", c.diagnostics);
    assert_eq!(refusals[0].addr, ENTRY);
    assert!(refusals[0].message.to_lowercase().contains(&name), "{refusals:?}");
}

#[test]
fn absorbing_identity_cannot_hide_an_unresolved_operation() {
    // A 16-byte division of plain 16-byte values (not extensions of 8-byte
    // ones) stays unresolved; a 16-byte `+` no longer is — its low byte is
    // the 1-byte sum.
    for code in [OpCode::Intrinsic(IntrinsicId(173)), OpCode::IntDiv] {
        let input_width = if code == OpCode::IntDiv { 16 } else { 1 };
        let (mut high, args, sig) = params(&[input_width, input_width], 1);
        let unresolved = op(&mut high, code, &args, input_width);
        let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
        let narrowed = op(&mut high, OpCode::SubPiece, &[unresolved, zero], 1);
        let absorbed = op(&mut high, OpCode::IntAnd, &[narrowed, zero], 1);
        let c = emit(&high, absorbed, &sig);
        assert!(c.text.contains("(a0, a1)"), "{code:?}: {}", c.text);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{code:?}: {c:?}");
    }
}

#[test]
fn dynamic_subpiece_preserves_both_inputs_even_under_absorbing_zero() {
    for absorb in [false, true] {
        let (mut high, args, sig) = params(&[4, 1], 1);
        let extraction = op(&mut high, OpCode::SubPiece, &args, 1);
        let value = if absorb {
            let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
            op(&mut high, OpCode::IntAnd, &[extraction, zero], 1)
        } else {
            extraction
        };
        let c = emit(&high, value, &sig);
        assert!(c.text.contains("__vect_unknown_140001000_SubPiece_1_4_1(a0, a1)"), "{}", c.text);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    }
}

#[test]
fn noncanonical_arithmetic_widths_are_explicit_boundaries() {
    for width in [0, 3, 5, 6, 7] {
        for absorb in [false, true] {
            let (mut high, args, sig) = params(&[width, width], 1);
            let addition = op(&mut high, OpCode::IntAdd, &args, width);
            let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
            let narrowed = op(&mut high, OpCode::SubPiece, &[addition, zero], 1);
            let value =
                if absorb { op(&mut high, OpCode::IntAnd, &[narrowed, zero], 1) } else { narrowed };
            let c = emit(&high, value, &sig);
            assert!(
                c.text.contains(&format!(
                    "__vect_unknown_140001000_IntAdd_{width}_{width}_{width}(a0, a1)"
                )),
                "{}",
                c.text
            );
            assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
        }
    }
}

#[test]
fn subpiece_rejects_unproven_offsets_and_out_of_source_ranges() {
    for (offset, result) in [(8, 1), (7, 2), (1, 8)] {
        let (mut high, args, sig) = params(&[8], result);
        let offset = high.intern(ExprKind::Const { value: offset, size: 1 });
        let value = op(&mut high, OpCode::SubPiece, &[args[0], offset], result);
        let c = emit(&high, value, &sig);
        assert!(c.text.contains("__vect_unknown_140001000_SubPiece"), "{}", c.text);
        assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    }
    let (mut high, args, sig) = params(&[4], 1);
    let literal = high.intern(ExprKind::Const { value: 0xFF, size: 1 });
    let sign_extended = op(&mut high, OpCode::IntSExt, &[literal], 8);
    let value = op(&mut high, OpCode::SubPiece, &[args[0], sign_extended], 1);
    let c = emit(&high, value, &sig);
    assert!(c.text.contains("__vect_unknown_140001000_SubPiece"), "{}", c.text);
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
}

#[test]
fn subpiece_literal_offset_uses_its_declared_width() {
    let (mut high, args, sig) = params(&[4], 1);
    let offset = high.intern(ExprKind::Const { value: 256, size: 1 });
    let value = op(&mut high, OpCode::SubPiece, &[args[0], offset], 1);
    let c = emit(&high, value, &sig);
    assert!(!c.text.contains(">>"), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{c:?}");
}

#[test]
fn x86_low_product_projection_keeps_unproven_wide_products_partial() {
    for (source_width, offset, result_width) in [(4, 0, 4), (2, 0, 4), (4, 0, 8), (4, 1, 4)] {
        let (mut high, args, mut sig) = params(&[source_width, source_width], result_width);
        for param in &mut sig.params {
            param.loc = ParamLoc::Stack { offset: 4 + param.index as i64 * 4 };
        }
        let left = op(&mut high, OpCode::IntSExt, &[args[0]], 8);
        let right = op(&mut high, OpCode::IntSExt, &[args[1]], 8);
        let product = op(&mut high, OpCode::IntMult, &[left, right], 8);
        let offset = high.intern(ExprKind::Const { value: offset, size: 1 });
        let value = op(&mut high, OpCode::SubPiece, &[product, offset], result_width);
        let mut st = Structured::empty();
        st.root = Some(st.intern(Region::Return { val: Some(value) }));
        let c = emit_c(&high, &st, &sig, ENTRY, 32, None);
        // Any word of the 64-bit product prints exactly (in `uint64_t` when
        // no 32-bit form is proven); an eight-byte result is an EDX:EAX
        // return, which the printer does not compose yet.
        let proven = result_width == 4;
        assert_eq!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            !proven,
            "{source_width} {result_width}: {:?}\n{}",
            c.diagnostics,
            c.text,
        );
    }
}

#[test]
fn unsupported_float_return_declares_conversion_and_reports_refusal() {
    let (high, args, mut sig) = params(&[8], 8);
    sig.ret = Some(Return { kind: ValueKind::Float, size: 16, confidence: Confidence::Confirmed });
    let c = emit(&high, args[0], &sig);
    assert!(c.text.contains("static double __vect_bits_f64(uint64_t x)"), "{}", c.text);
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
}

#[test]
fn float_lane_projection_preserves_region_only_wide_conditions() {
    for condition in [false, true] {
        let (mut high, args, mut sig) = params(&[8], 8);
        sig.ret =
            Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed });
        let wide = high.intern_var(
            "wide".into(),
            TypeHint::Unknown { size: 16 },
            VarOrigin::LiveOut { slot: 256 },
        );
        let wide_expr = high.intern(ExprKind::Var(wide));
        let src = op(&mut high, OpCode::IntZExt, &[args[0]], 16);
        let block = CfgBuilder::new(ENTRY).add_block(ENTRY, ENTRY + 4);
        high.entry = Some(block);
        high.blocks.push(HighBlock {
            id: block,
            start: ENTRY,
            end: ENTRY + 4,
            succs: vec![],
            preds: vec![],
            stmts: vec![
                Stmt::Assign { dst: wide, src, addr: ENTRY },
                Stmt::Return { val: None, addr: ENTRY + 3 },
            ],
        });
        let mut st = Structured::empty();
        let leaf = st.intern(Region::Leaf(block));
        let ret = st.intern(Region::Return { val: None });
        let mut sequence = vec![leaf];
        if condition {
            let body = st.intern(Region::Seq(vec![]));
            let region = st.intern(Region::If { cond: wide_expr, then: body, els: None });
            sequence.push(region);
        }
        sequence.push(ret);
        st.root = Some(st.intern(Region::Seq(sequence)));
        let c = emit_c(&high, &st, &sig, ENTRY, 64, None);
        let refused = c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal);
        assert_eq!(refused, condition, "condition={condition}: {c:?}");
        assert_eq!(
            c.text.contains("__vect_unknown_140001000_IntZExt_16_8"),
            condition,
            "{}",
            c.text
        );
    }
}

#[test]
fn carry_and_signed_overflow_helpers_cover_each_machine_width() {
    for width in [1, 2, 4, 8] {
        let mask = if width == 8 { u64::MAX } else { (1u64 << (8 * width)) - 1 };
        let sign = 1u64 << (8 * width - 1);
        let suffix = if width <= 4 { "U" } else { "ULL" };
        let carrier = if width <= 4 { "uint32_t" } else { "uint64_t" };
        for (code, name) in [
            (OpCode::IntCarry, "carry"),
            (OpCode::IntSCarry, "scarry"),
            (OpCode::IntSBorrow, "sborrow"),
        ] {
            let (mut high, args, sig) = params(&[width, width], 1);
            let value = op(&mut high, code, &args, 1);
            let c = emit(&high, value, &sig);
            let helper = format!("__vect_{name}_{width}_{ENTRY:X}");
            assert!(
                c.text.contains(&format!("static uint8_t {helper}({carrier} x, {carrier} y)")),
                "{}",
                c.text
            );
            assert!(c.text.contains(&format!("return {helper}(a0, a1);")), "{}", c.text);
            assert!(c.text.contains(&format!("x &= {mask}{suffix}")), "{}", c.text);
            assert!(c.text.contains(&format!("y &= {mask}{suffix}")), "{}", c.text);
            if code != OpCode::IntCarry {
                assert!(c.text.contains(&format!("{sign}{suffix}")), "{}", c.text);
            }
            assert!(c.diagnostics.is_empty(), "{width} {code:?}: {:?}", c.diagnostics);
        }
    }
}

#[test]
fn narrow_multiplication_promotes_to_unsigned_before_multiplying() {
    for width in [1, 2] {
        let (mut high, args, sig) = params(&[width, width], width);
        let value = op(&mut high, OpCode::IntMult, &args, width);
        let c = emit(&high, value, &sig);
        let result = if width == 1 { "uint8_t" } else { "uint16_t" };
        let statement =
            c.text.lines().find(|line| line.trim_start().starts_with("return ")).unwrap();
        assert!(statement.contains(result), "{}", c.text);
        assert!(
            statement.contains("a0") && statement.contains("a1") && statement.contains('*'),
            "{}",
            c.text
        );
        assert!(
            statement.matches("uint32_t").count() >= 2
                || statement.matches("uint64_t").count() >= 2,
            "unsigned promotion before product: {}",
            c.text
        );
        assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
    }
}

#[test]
fn piece_preserves_both_halves_instead_of_returning_only_low() {
    for half in [1, 2, 4] {
        let width = half * 2;
        let (mut high, args, sig) = params(&[half, half], width);
        let value = op(&mut high, OpCode::Piece, &args, width);
        let c = emit(&high, value, &sig);
        let statement =
            c.text.lines().find(|line| line.trim_start().starts_with("return ")).unwrap();
        assert!(statement.contains("a0") && statement.contains("a1"), "{}", c.text);
        assert!(statement.contains(&format!("<< {}", half * 8)), "{}", c.text);
        assert!(statement.contains('|'), "{}", c.text);
        assert!(c.diagnostics.is_empty(), "{:?}", c.diagnostics);
    }
}

#[test]
fn structural_seven_byte_slices_preserve_high_and_low_piece_bits() {
    for seven_is_high in [true, false] {
        let (mut high, args, sig) = params(&[8, 1], 8);
        let offset = high.intern(ExprKind::Const { value: u64::from(seven_is_high), size: 1 });
        let seven = op(&mut high, OpCode::SubPiece, &[args[0], offset], 7);
        let halves = if seven_is_high { [seven, args[1]] } else { [args[1], seven] };
        let value = op(&mut high, OpCode::Piece, &halves, 8);
        let c = emit(&high, value, &sig);
        assert!(c.diagnostics.is_empty(), "{c:?}");
        let statement =
            c.text.lines().find(|line| line.trim_start().starts_with("return ")).unwrap();
        assert!(statement.contains("a0") && statement.contains("a1"), "{}", c.text);
        if seven_is_high {
            // `piece(subpiece(a0, 1), a1)` — запись младшего байта: a0 без
            // младшего байта и a1 на его месте.
            assert!(statement.contains("a0 & 0xFFFFFFFFFFFFFF00ULL"), "low-byte merge: {}", c.text);
        } else {
            assert!(statement.contains("0xFFFFFFFFFFFFFFULL"), "exact seven-byte mask: {}", c.text);
            assert!(statement.contains("<< 56"), "{}", c.text);
        }
        assert!(!statement.contains("__vect_unknown"), "{}", c.text);
    }
}

#[test]
fn subpiece_uses_unsigned_shift_and_exact_noncanonical_mask() {
    let (mut high, args, sig) = params(&[8], 4);
    let ExprKind::Var(input) = *high.expr(args[0]) else { unreachable!() };
    high.vars[input.index()].hint = TypeHint::Signed { size: 8 };
    let offset = high.intern(ExprKind::Const { value: 1, size: 1 });
    let value = op(&mut high, OpCode::SubPiece, &[args[0], offset], 3);
    let c = emit(&high, value, &sig);
    assert!(c.diagnostics.is_empty(), "{c:?}");
    assert!(c.text.contains("((uint64_t)(a0) >> 8)"), "logical bit extraction: {}", c.text);
    assert!(c.text.contains("& 0xFFFFFFU"), "three-byte truncation: {}", c.text);
}

#[test]
fn x86_partial_byte_updates_use_only_32bit_structural_carriers() {
    for byte_offset in [0, 1] {
        let (mut high, args, sig) = params(&[4, 1], 4);
        let high_offset = high.intern(ExprKind::Const { value: byte_offset + 1, size: 1 });
        let upper_size = 3 - byte_offset as u16;
        let upper = op(&mut high, OpCode::SubPiece, &[args[0], high_offset], upper_size);
        let value = if byte_offset == 0 {
            op(&mut high, OpCode::Piece, &[upper, args[1]], 4)
        } else {
            let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
            let low = op(&mut high, OpCode::SubPiece, &[args[0], zero], 1);
            let low_pair = op(&mut high, OpCode::Piece, &[args[1], low], 2);
            op(&mut high, OpCode::Piece, &[upper, low_pair], 4)
        };
        let c = emit_bits(&high, value, &sig, 32);
        assert!(c.diagnostics.is_empty(), "{c:?}");
        let statement =
            c.text.lines().find(|line| line.trim_start().starts_with("return ")).unwrap();
        assert!(
            !statement.contains("uint64_t") && !statement.contains("ULL"),
            "32-bit register update needs no 64-bit CRT shifts: {}",
            c.text
        );
        // Запись байта `byte_offset`: a0 без него и a1 на его месте.
        let keep = if byte_offset == 0 { "a0 & 0xFFFFFF00U" } else { "a0 & 0xFFFF00FFU" };
        assert!(statement.contains(keep), "low-part merge: {}", c.text);
        assert!(statement.contains("a1"), "{}", c.text);
        if byte_offset == 1 {
            assert!(statement.contains("<< 8"), "a1 above the kept low byte: {}", c.text);
        }
    }
}

#[test]
fn piece_requires_exact_sum_of_input_widths() {
    let (mut high, args, sig) = params(&[4, 1], 8);
    let value = op(&mut high, OpCode::Piece, &args, 8);
    let c = emit(&high, value, &sig);
    assert!(c.text.contains("__vect_unknown_140001000_Piece"), "{}", c.text);
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
}
