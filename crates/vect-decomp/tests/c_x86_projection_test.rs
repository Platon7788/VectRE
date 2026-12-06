//! GPR projection keeps subregister bytes before SSA destroys register origins.
mod common;

use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::high::{AliasClass, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, analyze_frame, build_high, build_structure, emit_c,
};
use vect_ir::{CfgBuilder, OpCode, Varnode};

fn signature() -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(Varnode::reg(8, 4)),
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig
}

#[test]
fn al_and_ah_updates_preserve_the_other_eax_bytes() {
    let ssa = build(32, |a| {
        a.mov(eax, ecx)?;
        a.mov(al, 0xAAu32)?;
        a.mov(ah, 0x55u32)?;
        a.mov(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let sig = signature();
    let frame = analyze_frame(&ssa, &abi, budget());
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    // Both byte updates keep the other eax bytes: after the SSA slice fold
    // (`vect_analysis::fold_slices`) the two writes are one merge of the
    // upper half of `ecx` with both new low bytes.
    assert!(c.text.contains("& 0xFFFF0000U) | 0xAAU | 0x5500U"), "al/ah update: {}", c.text);
    // TODO(naming): the projection reads `ecx` through its eight-byte entry
    // (`__vect_entry_ecx`), not as `a0` (`return_bits::byte_slice` projects
    // `LiveOut` variables only).
    if let Some(dir) = std::env::var_os("VECTRE_C_QUALITY_ARTIFACTS") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x86-al-ah.c"), c.text).unwrap();
    }
}

#[test]
fn only_proven_gp_parameter_storage_is_normalized_to_x86_width() {
    for (loc, abi_size, partial) in [
        (ParamLoc::Reg(Varnode::reg(8, 8)), 4, false),
        (ParamLoc::Reg(Varnode::reg(8, 8)), 8, true),
        // An eight-byte stack parameter is ABI-exact as `uint64_t`.
        (ParamLoc::Stack { offset: 4 }, 8, false),
    ] {
        let mut high = HighFunc::empty();
        high.params.push((0, loc));
        let param = high.intern_var(
            "input".into(),
            TypeHint::Unknown { size: 8 },
            VarOrigin::Param { index: 0 },
        );
        let input = high.intern(ExprKind::Var(param));
        let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
        let low = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [input, zero].into_iter().collect(),
            size: 4,
        });
        let mut st = Structured::empty();
        st.root = Some(st.intern(Region::Return { val: Some(low) }));
        let mut sig = signature();
        sig.params[0].loc = loc;
        sig.params[0].size = abi_size;
        let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
        assert_eq!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            partial,
            "{loc:?} ABI {abi_size}: {:?}\n{}",
            c.diagnostics,
            c.text
        );
        if !partial {
            assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
            let declared = if abi_size == 8 { "uint64_t a0" } else { "uint32_t a0" };
            assert!(c.text.contains(declared), "{}", c.text);
        }
        // Emission projects a clone; analysis retains its wide storage model.
        assert_eq!(high.vars[param.index()].hint, TypeHint::Unknown { size: 8 });
    }
}

fn emit_gp_source(
    make: impl FnOnce(&mut HighFunc) -> vect_decomp::high::ExprId,
) -> vect_decomp::Decompiled {
    let mut high = HighFunc::empty();
    let dst = high.intern_var(
        "eax_result".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let src = make(&mut high);
    let block = CfgBuilder::new(0x401000).add_block(0x401000, 0x401004);
    high.entry = Some(block);
    high.blocks.push(HighBlock {
        id: block,
        start: 0x401000,
        end: 0x401004,
        preds: vec![],
        succs: vec![],
        stmts: vec![
            Stmt::Assign { dst, src, addr: 0x401000 },
            Stmt::Return { val: None, addr: 0x401003 },
        ],
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
    let mut sig = signature();
    sig.params.clear();
    emit_c(&high, &st, &sig, 0x401000, 32, None)
}

#[test]
fn gp_projection_cannot_discard_an_effectful_high_piece() {
    let c = emit_gp_source(|high| {
        let addr = high.intern(ExprKind::Const { value: 0x123400, size: 4 });
        let upper = high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
        let low = high.intern(ExprKind::Const { value: 7, size: 4 });
        high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [upper, low].into_iter().collect(),
            size: 8,
        })
    });
    // The effectful high half stays: the Piece prints as a real `uint64_t`
    // whose low word is assigned (no refusal, the load evaluated once).
    assert!(!c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    assert_eq!(c.text.matches("0x123400").count(), 1, "{}", c.text);
    assert!(c.text.contains("*(uint32_t *)"), "{}", c.text);
    assert!(c.text.contains("uint64_t"), "{}", c.text);
}

#[test]
fn gp_projection_does_not_claim_a_real_wide_division_is_supported() {
    let c = emit_gp_source(|high| {
        let x = high.intern(ExprKind::Const { value: 0x100000007, size: 8 });
        let y = high.intern(ExprKind::Const { value: 3, size: 8 });
        high.intern(ExprKind::Op {
            code: OpCode::IntDiv,
            args: [x, y].into_iter().collect(),
            size: 8,
        })
    });
    assert!(c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal), "{c:?}");
    assert!(c.text.contains("0x100000007"), "{}", c.text);
    assert!(c.text.contains(" / "), "{}", c.text);
}

#[test]
fn narrow_stores_project_structural_values_but_retain_effectful_high_operands() {
    for (extension, effectful_upper, wrappers) in [
        (OpCode::IntZExt, false, 0),
        (OpCode::IntZExt, true, 0),
        (OpCode::IntSExt, false, 0),
        (OpCode::IntSExt, true, 0),
        (OpCode::IntZExt, false, 1),
        (OpCode::IntZExt, true, 1),
        (OpCode::IntSExt, false, 1),
        (OpCode::IntSExt, true, 1),
        (OpCode::IntZExt, false, 2),
        (OpCode::IntZExt, true, 2),
        (OpCode::IntSExt, false, 2),
        (OpCode::IntSExt, true, 2),
    ] {
        let mut high = HighFunc::empty();
        let gp = high.intern_var(
            "eax_value".into(),
            TypeHint::Unknown { size: 8 },
            VarOrigin::LiveOut { slot: 0 },
        );
        let gp_expr = high.intern(ExprKind::Var(gp));
        let initial = high.intern(ExprKind::Const { value: 7, size: 8 });
        let zero = high.intern(ExprKind::Const { value: 0, size: 1 });
        let four = high.intern(ExprKind::Const { value: 4, size: 1 });
        let input_address = high.intern(ExprKind::Const { value: 0x123400, size: 4 });
        let input = high.intern(ExprKind::Load {
            addr: input_address,
            size: 4,
            class: AliasClass::Unknown,
        });
        let old_low = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [gp_expr, zero].into_iter().collect(),
            size: 4,
        });
        let low = high.intern(ExprKind::Op {
            code: OpCode::IntSub,
            args: [old_low, input].into_iter().collect(),
            size: 4,
        });
        let upper = if effectful_upper {
            let addr = high.intern(ExprKind::Const { value: 0x123404, size: 4 });
            high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown })
        } else {
            high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [gp_expr, four].into_iter().collect(),
                size: 4,
            })
        };
        let whole = high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [upper, low].into_iter().collect(),
            size: 8,
        });
        let extended = high.intern(ExprKind::Op {
            code: extension,
            args: [whole].into_iter().collect(),
            size: 8,
        });
        // The real regression already had a four-byte SubPiece result.
        // Its exact-width identity must still traverse the nested structure.
        let mut stored = extended;
        if wrappers > 0 {
            stored = high.intern(ExprKind::Op {
                code: OpCode::SubPiece,
                args: [stored, zero].into_iter().collect(),
                size: 4,
            });
        }
        if wrappers > 1 {
            stored = high.intern(ExprKind::Op {
                code: extension,
                args: [stored].into_iter().collect(),
                size: 4,
            });
            stored = high.intern(ExprKind::Op {
                code: OpCode::Copy,
                args: [stored].into_iter().collect(),
                size: 4,
            });
        }
        let address = high.intern(ExprKind::Const { value: 0x123500, size: 4 });
        let block = CfgBuilder::new(0x401000).add_block(0x401000, 0x401004);
        high.entry = Some(block);
        high.blocks.push(HighBlock {
            id: block,
            start: 0x401000,
            end: 0x401004,
            preds: vec![],
            succs: vec![],
            stmts: vec![
                Stmt::Assign { dst: gp, src: initial, addr: 0x401000 },
                Stmt::Store {
                    addr: address,
                    val: stored,
                    size: 4,
                    class: AliasClass::Unknown,
                    addr_insn: 0x401001,
                },
                Stmt::Return { val: None, addr: 0x401003 },
            ],
        });
        let mut st = Structured::empty();
        let leaf = st.intern(Region::Leaf(block));
        let ret = st.intern(Region::Return { val: None });
        st.root = Some(st.intern(Region::Seq(vec![leaf, ret])));
        let mut sig = signature();
        sig.params.clear();
        let c = emit_c(&high, &st, &sig, 0x401000, 32, None);
        // An effectful upper half cannot be dropped: the value then prints as
        // a real `uint64_t`, with no refusal either way.
        assert!(
            !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            "{:?}\n{}",
            c.diagnostics,
            c.text
        );
        assert_eq!(c.text.matches("0x123400").count(), 1, "low load evaluated once:\n{}", c.text);
        assert!(c.text.contains("0x123500"), "store address preserved:\n{}", c.text);
        if effectful_upper {
            assert!(c.text.contains("0x123404"), "effectful high load dropped:\n{}", c.text);
        } else {
            assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
        }
    }
}

#[path = "common/x86_materialized_byte.rs"]
mod materialized_byte;

// Independently check the same native bytes reach the normal optimized SSA
// with a full-width ECX read. The separate model pins the materialization
// instead of depending on the current heuristic that inlines short trees.
fn assert_native_owner_shape(observe: materialized_byte::Observe) {
    use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
    use vect_disasm::Disassembler;
    use vect_ir::{Location, Operand};
    use vect_lift::x86::X86Lifter;

    let code =
        common::Slice { base: materialized_byte::ENTRY, bytes: materialized_byte::native(observe) };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    assert!(low.is_complete(), "{:?}", low.refused);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    ssa.validate().unwrap();

    let ops = || ssa.blocks.iter().flat_map(|b| &b.ops);
    let add =
        ops().find(|o| o.code == OpCode::IntAdd && o.addr == code.base + 6).expect("32-bit LEA");
    assert_eq!(ssa.values[add.output.unwrap().index()].size, 4);
    let [Operand::Value(ecx_use), Operand::Const { value: 1, .. }] = add.inputs.as_slice() else {
        panic!("not the owner LEA: {add:?}");
    };
    let read = ops().find(|o| o.output == Some(*ecx_use)).unwrap();
    assert_eq!(read.code, OpCode::SubPiece, "{read:?}");
    let [Operand::Value(ecx_value), Operand::Const { value: 0, .. }] = read.inputs.as_slice()
    else {
        panic!("not a full dword read of the ECX slot: {read:?}");
    };
    assert_eq!(ssa.values[ecx_value.index()].location, Location::Slot(Varnode::reg(8, 8)));
    assert_eq!(ops().find(|o| o.output == Some(*ecx_value)).unwrap().code, OpCode::Piece);
    let store = ops().find(|o| o.code == OpCode::Store).unwrap();
    let Operand::Value(stored) = store.inputs[1] else { panic!("expected hardware result") };
    assert_eq!(ssa.values[stored.index()].size, observe.store_size());
}

fn print_materialized_byte(observe: materialized_byte::Observe) -> String {
    use materialized_byte::{ENTRY, MEMORY};
    assert_native_owner_shape(observe);
    let (high, structure, sig) = materialized_byte::materialized(observe);
    let original_high = high.clone();
    let original_structure = structure.clone();
    assert!(sig.params.is_empty() && sig.ret.is_none());
    let c = emit_c(&high, &structure, &sig, ENTRY, 32, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert_eq!(high, original_high, "printer projection must use a clone");
    assert_eq!(structure, original_structure, "existing structured expression IDs must not change");
    assert!(
        c.text.contains("void sub_401000()") || c.text.contains("void sub_401000(void)"),
        "do not infer EAX return or ECX argument to make the fixture easy:\n{}",
        c.text
    );
    // No names/overlays are supplied: [m] is one actual load and one store.
    let address_hex = format!("0x{MEMORY:X}");
    let address_decimal = MEMORY.to_string();
    assert_eq!(
        c.text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| s.eq_ignore_ascii_case(&address_hex) || *s == address_decimal.as_str())
            .count(),
        2,
        "read lost, replayed, or store lost:\n{}",
        c.text
    );
    c.text
}

#[test]
fn materialized_lea_used_only_as_al_does_not_read_old_ecx() {
    let text = print_materialized_byte(materialized_byte::Observe::Al);
    assert!(!text.contains("__vect_entry_ecx"), "undemanded upper ECX bytes:\n{text}");
}

#[test]
fn materialized_lea_used_as_ah_or_eax_keeps_old_ecx() {
    for observe in [materialized_byte::Observe::Ah, materialized_byte::Observe::Eax] {
        let text = print_materialized_byte(observe);
        assert!(text.contains("__vect_entry_ecx"), "lost real input in {observe:?}:\n{text}");
    }
}
