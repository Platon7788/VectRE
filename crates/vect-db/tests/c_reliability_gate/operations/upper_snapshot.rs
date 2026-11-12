//! Context-specific recovery of immutable upper-word product snapshots.
use super::super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::high::{AliasClass, CallTarget, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return,
    Signature, Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, OpCode};
use vect_vir_interp::states::{DATA, states};

const ADDRESS: u64 = 0x406000;
#[derive(Clone, Copy, Debug)]
enum Case {
    Product,
    SavedLoad,
    Sign,
    Multiple,
    Forward,
    OtherBlock,
    Call,
    Phi,
    DirectLoad,
    MutatedOperand,
    Unresolved,
}

fn source(case: Case) -> Decompiled {
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    let mut inputs = Vec::new();
    for index in 0..2 {
        let var = high.intern_var(
            format!("input{index}"),
            TypeHint::Unsigned { size: 4 },
            VarOrigin::Param { index },
        );
        inputs.push(high.intern(ExprKind::Var(var)));
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + index as i64 * 4 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    let operand =
        high.intern_var("operand".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    let operand_expr = high.intern(ExprKind::Var(operand));
    let addr = high.intern(ExprKind::Const { value: DATA, size: 4 });
    let load = high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
    let first = match case {
        Case::SavedLoad | Case::MutatedOperand => operand_expr,
        Case::DirectLoad => load,
        _ => inputs[0],
    };
    let first_ext = high.intern(ExprKind::Op {
        code: if matches!(case, Case::Sign) { OpCode::IntSExt } else { OpCode::IntZExt },
        args: [first].into_iter().collect(),
        size: 8,
    });
    let second_ext = high.intern(ExprKind::Op {
        code: OpCode::IntZExt,
        args: [inputs[1]].into_iter().collect(),
        size: 8,
    });
    let product = if matches!(case, Case::Sign) {
        first_ext
    } else {
        high.intern(ExprKind::Op {
            code: OpCode::IntMult,
            args: [first_ext, second_ext].into_iter().collect(),
            size: 8,
        })
    };
    let snapshot = high.intern_var(
        "product_snapshot".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 8 },
    );
    if matches!(case, Case::Phi) {
        high.phi[snapshot.index()] = true;
    }
    let snapshot_expr = high.intern(ExprKind::Var(snapshot));
    let offset = high.intern(ExprKind::Const { value: 4, size: 1 });
    let upper = high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [snapshot_expr, offset].into_iter().collect(),
        size: 4,
    });
    let output = high.intern_var(
        "result".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let result = high.intern(ExprKind::Op {
        code: OpCode::IntZExt,
        args: [upper].into_iter().collect(),
        size: 8,
    });
    let definition = Stmt::Assign { dst: snapshot, src: product, addr: ADDRESS + 1 };
    let mut stmts = Vec::new();
    if matches!(case, Case::SavedLoad | Case::MutatedOperand) {
        stmts.push(Stmt::Assign { dst: operand, src: load, addr: ADDRESS });
    }
    if !matches!(case, Case::Forward | Case::Unresolved | Case::OtherBlock) {
        stmts.push(definition.clone());
    }
    if matches!(case, Case::Multiple) {
        stmts.push(definition.clone());
    }
    if matches!(case, Case::MutatedOperand) {
        stmts.push(Stmt::Assign { dst: operand, src: inputs[0], addr: ADDRESS + 2 });
    }
    if matches!(case, Case::SavedLoad) {
        let replacement = high.intern(ExprKind::Const { value: 0x12345678, size: 4 });
        stmts.push(Stmt::Store {
            addr,
            val: replacement,
            size: 4,
            class: AliasClass::Unknown,
            addr_insn: ADDRESS + 2,
        });
    }
    if matches!(case, Case::Call) {
        stmts.push(Stmt::Call {
            target: CallTarget::Direct(ADDRESS + 0x1000),
            args: vec![],
            ret: None,
            addr: ADDRESS + 2,
        });
    }
    stmts.push(Stmt::Assign { dst: output, src: result, addr: ADDRESS + 3 });
    if matches!(case, Case::Forward) {
        stmts.push(definition.clone());
    }
    stmts.push(Stmt::Return { val: None, addr: ADDRESS + 4 });
    let mut cfg = CfgBuilder::new(ADDRESS);
    let block = cfg.add_block(ADDRESS, ADDRESS + 5);
    let previous = cfg.add_block(ADDRESS + 0x100, ADDRESS + 0x101);
    high.entry = Some(if matches!(case, Case::OtherBlock) { previous } else { block });
    if matches!(case, Case::OtherBlock) {
        high.blocks.push(HighBlock {
            id: previous,
            start: ADDRESS + 0x100,
            end: ADDRESS + 0x101,
            preds: vec![],
            succs: vec![block],
            stmts: vec![definition],
        });
    }
    high.blocks.push(HighBlock {
        id: block,
        start: ADDRESS,
        end: ADDRESS + 5,
        preds: if matches!(case, Case::OtherBlock) { vec![previous] } else { vec![] },
        succs: vec![],
        stmts,
    });
    let mut st = Structured::empty();
    let mut regions = Vec::new();
    if matches!(case, Case::OtherBlock) {
        regions.push(st.intern(Region::Leaf(previous)));
    }
    regions.push(st.intern(Region::Leaf(block)));
    regions.push(st.intern(Region::Return { val: None }));
    st.root = Some(st.intern(Region::Seq(regions)));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    emit_c(&high, &st, &sig, ADDRESS, 32, None)
}

#[test]
fn upper_snapshot_requires_unique_earlier_immutable_same_block_evidence() {
    for case in [
        Case::Product,
        Case::SavedLoad,
        Case::Sign,
        Case::Multiple,
        Case::Forward,
        Case::OtherBlock,
        Case::Call,
        Case::Phi,
        Case::DirectLoad,
        Case::MutatedOperand,
        Case::Unresolved,
    ] {
        let c = source(case);
        let supported = matches!(case, Case::Product | Case::SavedLoad | Case::Sign);
        assert_eq!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            !supported,
            "{case:?}: {:?}\n{}",
            c.diagnostics,
            c.text
        );
        if supported {
            assert!(c.diagnostics.is_empty(), "{case:?}: {c:?}");
            // An unused unknown-return declaration belongs to the preamble;
            // only an actual call in this function indicates a boundary.
            let signature = format!("uint32_t {}(", emit_c_fn_name(ADDRESS));
            let body = c.text.split_once(&signature).unwrap().1.split_once('{').unwrap().1;
            assert!(!body.contains("__vect_unknown_"), "{case:?}: {}", c.text);
            assert!(
                body.contains(if matches!(case, Case::Sign) {
                    "0U - ((uint32_t)("
                } else {
                    "__vect_umulh("
                }),
                "{case:?}: {}",
                c.text
            );
        }
    }
}

#[test]
fn x86_snapshot_upper_word_matches_independent_arithmetic_and_loads_once() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("upper snapshot gate requires MSVC x86"));
        return;
    }
    for case in [Case::Product, Case::SavedLoad, Case::Sign] {
        let c = source(case);
        assert!(c.diagnostics.is_empty(), "{case:?}: {c:?}");
        let text = if matches!(case, Case::SavedLoad) {
            let load = format!("*(uint32_t *){DATA:#x}");
            assert_eq!(c.text.matches(&load).count(), 2, "{}", c.text);
            // Replace only the rvalue load; the other occurrence is the Store
            // destination. An observable counter catches accidental replay.
            let first_use = c.text.lines().find(|line| line.contains(&load)).unwrap();
            assert!(
                first_use.contains(" = ") && !first_use.trim_start().starts_with('*'),
                "the first use must be the saved rvalue load: {}",
                c.text
            );
            let prefix = format!(
                "#include <stdint.h>\n__declspec(noinline) static uint32_t observed_load(void) {{ volatile uint8_t *c = (volatile uint8_t *){}; *c = (uint8_t)(*c + 1); return *(uint32_t *){DATA}; }}\n",
                DATA + 8
            );
            prefix + &c.text.replacen(&load, "observed_load()", 1)
        } else {
            c.text
        };
        for opt in ["/Od", "/O2"] {
            let coff = load_coff(&compile_opt(&text, 32, opt).unwrap()).unwrap();
            let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
            for x in [0u32, 1, i32::MAX as u32, 0x80000000, u32::MAX] {
                for y in [0u32, 1, 7, 0x80000000, u32::MAX] {
                    let expected = if matches!(case, Case::Sign) {
                        if x & 0x80000000 == 0 { 0 } else { u32::MAX }
                    } else {
                        ((u64::from(x) * u64::from(y)) >> 32) as u32
                    };
                    let mut seed = states()[0].clone();
                    seed.gp[1] = u64::from(x);
                    seed.gp[2] = u64::from(y);
                    if matches!(case, Case::SavedLoad) {
                        seed.page[..4].copy_from_slice(&x.to_le_bytes());
                        seed.page[8] = 0;
                    }
                    let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                    assert_eq!(actual.0 as u32, expected, "{case:?} {opt} ({x:#x},{y:#x})\n{text}");
                    let mut expected_page = seed.page.clone();
                    if matches!(case, Case::SavedLoad) {
                        expected_page[..4].copy_from_slice(&0x12345678u32.to_le_bytes());
                        expected_page[8] = 1;
                    }
                    assert_eq!(
                        actual.1, expected_page,
                        "{case:?} {opt}: duplicated load or unintended writes"
                    );
                }
            }
        }
    }
}
