//! Independent controls for the zero-high unsigned division proof: an x86
//! 64-by-32 `div` whose upper word is a proven zero (a constant, `x ^ x` of
//! a defined `x`, or a variable whose single definition dominates its reads
//! — in this block or a dominating one, across calls: SSA values do not
//! change) is the 32-bit `/` or `%`.
use super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::high::{AliasClass, CallTarget, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return,
    Signature, Structured, ValueKind, emit_c,
};
use vect_ir::{CfgBuilder, OpCode};
use vect_vir_interp::states::{DATA, states};

#[derive(Clone, Copy, Debug)]
enum Case {
    Proven,
    ProvenIdentity,
    NonzeroHigh,
    EffectfulHigh,
    Forward,
    Multiple,
    UnknownZero,
    DivisorHigh,
    Call,
    BadExtension,
    BadCopy,
    BadSubpiece,
    BadNestedCopy,
    BadOffset,
    Phi,
    OtherBlock,
}
const ADDRESS: u64 = 0x403000;

fn emit_operation(case: Case, operation: OpCode) -> Decompiled {
    let mut high = HighFunc::empty();
    let input = high.intern_var(
        "input".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::Param { index: 0 },
    );
    let input_expr = high.intern(ExprKind::Var(input));
    let upper = high.intern_var("upper".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    if matches!(case, Case::Phi) {
        high.phi[upper.index()] = true;
    }
    let upper_expr = high.intern(ExprKind::Var(upper));
    let dividend =
        high.intern_var("dividend".into(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let dividend_expr = high.intern(ExprKind::Var(dividend));
    let divisor =
        high.intern_var("divisor".into(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let divisor_expr = high.intern(ExprKind::Var(divisor));
    let output = high.intern_var(
        "result".into(),
        TypeHint::Unknown { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    let offset = high.intern(ExprKind::Const {
        value: 0,
        size: if matches!(case, Case::BadOffset) { 3 } else { 1 },
    });
    let one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let three = high.intern(ExprKind::Const { value: 3, size: 4 });
    let mut upper_source = if matches!(case, Case::NonzeroHigh) { one } else { zero };
    if matches!(case, Case::ProvenIdentity) {
        upper_source = high.intern(ExprKind::Op {
            code: OpCode::IntXor,
            args: [input_expr, input_expr].into_iter().collect(),
            size: 4,
        });
    }
    if matches!(case, Case::EffectfulHigh) {
        let addr = high.intern(ExprKind::Const { value: DATA, size: 4 });
        upper_source = high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
    }
    let direct = matches!(
        case,
        Case::BadExtension
            | Case::BadCopy
            | Case::BadSubpiece
            | Case::BadNestedCopy
            | Case::BadOffset
    );
    if matches!(case, Case::BadExtension | Case::BadCopy) {
        let invalid = high.intern(ExprKind::Const {
            value: 0,
            size: if matches!(case, Case::BadExtension) { 16 } else { 3 },
        });
        upper_source = high.intern(ExprKind::Op {
            code: if matches!(case, Case::BadExtension) { OpCode::IntZExt } else { OpCode::Copy },
            args: [invalid].into_iter().collect(),
            size: 4,
        });
    }
    if matches!(case, Case::BadSubpiece) {
        let beyond = high.intern(ExprKind::Const { value: 5, size: 1 });
        upper_source = high.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [zero, beyond].into_iter().collect(),
            size: 4,
        });
    }
    let hi = if matches!(case, Case::UnknownZero) {
        high.intern(ExprKind::Op {
            code: OpCode::IntXor,
            args: [upper_expr, upper_expr].into_iter().collect(),
            size: 4,
        })
    } else if direct {
        upper_source
    } else {
        upper_expr
    };
    let whole = high.intern(ExprKind::Op {
        code: OpCode::Piece,
        args: [hi, input_expr].into_iter().collect(),
        size: 8,
    });
    let denom = if matches!(case, Case::BadNestedCopy) {
        let invalid = high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [three].into_iter().collect(),
            size: 16,
        });
        high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [invalid].into_iter().collect(),
            size: 8,
        })
    } else if matches!(case, Case::DivisorHigh) {
        high.intern(ExprKind::Op {
            code: OpCode::Piece,
            args: [one, three].into_iter().collect(),
            size: 8,
        })
    } else {
        high.intern(ExprKind::Op {
            code: OpCode::IntZExt,
            args: [three].into_iter().collect(),
            size: 8,
        })
    };
    let quotient = high.intern(ExprKind::Op {
        code: operation,
        args: [
            if direct { whole } else { dividend_expr },
            if direct { denom } else { divisor_expr },
        ]
        .into_iter()
        .collect(),
        size: 8,
    });
    let low = high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [quotient, offset].into_iter().collect(),
        size: 4,
    });
    let result = high.intern(ExprKind::Op {
        code: OpCode::Piece,
        args: [zero, low].into_iter().collect(),
        size: 8,
    });
    let assign_upper = Stmt::Assign { dst: upper, src: upper_source, addr: ADDRESS };
    let mut stmts = Vec::new();
    if !direct && !matches!(case, Case::Forward | Case::UnknownZero | Case::OtherBlock) {
        stmts.push(assign_upper.clone());
    }
    if !direct {
        stmts.push(Stmt::Assign { dst: dividend, src: whole, addr: ADDRESS + 1 });
        stmts.push(Stmt::Assign { dst: divisor, src: denom, addr: ADDRESS + 2 });
    }
    if matches!(case, Case::Forward | Case::Multiple) {
        stmts.push(assign_upper);
    }
    if matches!(case, Case::Call) {
        stmts.push(Stmt::Call {
            target: CallTarget::Direct(ADDRESS + 0x1000),
            args: vec![],
            ret: None,
            addr: ADDRESS + 3,
        });
    }
    stmts.push(Stmt::Assign { dst: output, src: result, addr: ADDRESS + 4 });
    stmts.push(Stmt::Return { val: None, addr: ADDRESS + 5 });
    let mut cfg = CfgBuilder::new(ADDRESS);
    let block = cfg.add_block(ADDRESS, ADDRESS + 6);
    let previous = cfg.add_block(ADDRESS + 0x100, ADDRESS + 0x101);
    high.entry = Some(if matches!(case, Case::OtherBlock) { previous } else { block });
    if matches!(case, Case::OtherBlock) {
        high.blocks.push(HighBlock {
            id: previous,
            start: ADDRESS + 0x100,
            end: ADDRESS + 0x101,
            preds: vec![],
            succs: vec![block],
            stmts: vec![Stmt::Assign { dst: upper, src: upper_source, addr: ADDRESS + 0x100 }],
        });
    }
    high.blocks.push(HighBlock {
        id: block,
        start: ADDRESS,
        end: ADDRESS + 6,
        preds: if matches!(case, Case::OtherBlock) { vec![previous] } else { vec![] },
        succs: vec![],
        stmts,
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(block));
    let ret = st.intern(Region::Return { val: None });
    let mut regions = Vec::new();
    if matches!(case, Case::OtherBlock) {
        regions.push(st.intern(Region::Leaf(previous)));
    }
    regions.extend([leaf, ret]);
    st.root = Some(st.intern(Region::Seq(regions)));
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    emit_c(&high, &st, &sig, ADDRESS, 32, None)
}

#[test]
fn only_dominating_zero_high_and_scalar_divisor_can_be_projected() {
    for operation in [OpCode::IntDiv, OpCode::IntRem] {
        for case in [
            Case::Proven,
            Case::ProvenIdentity,
            Case::NonzeroHigh,
            Case::EffectfulHigh,
            Case::Forward,
            Case::Multiple,
            Case::UnknownZero,
            Case::DivisorHigh,
            Case::Call,
            Case::BadExtension,
            Case::BadCopy,
            Case::BadSubpiece,
            Case::BadNestedCopy,
            Case::BadOffset,
            Case::Phi,
            Case::OtherBlock,
        ] {
            let c = emit_operation(case, operation);
            let refused = c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal);
            // The division narrows by its own operands; the slice above it
            // (`BadOffset`: a zero offset spelled in three bytes) reads its
            // low word either way.
            let proven = matches!(
                case,
                Case::Proven
                    | Case::ProvenIdentity
                    | Case::Call
                    | Case::OtherBlock
                    | Case::BadOffset
            );
            assert_eq!(refused, !proven, "{case:?}: {:?}\n{}", c.diagnostics, c.text);
            if proven {
                assert!(c.diagnostics.is_empty(), "{c:?}");
            }
            if matches!(case, Case::EffectfulHigh) {
                assert!(
                    c.text.contains(&format!("{DATA:#x}")),
                    "effectful upper load disappeared:\n{}",
                    c.text
                );
            }
        }
    }
}

#[test]
fn x86_proven_scalar_dividend_quotient_matches_independent_unsigned_division() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("local division proof requires MSVC x86"));
        return;
    }
    for operation in [OpCode::IntDiv, OpCode::IntRem] {
        let c = emit_operation(Case::ProvenIdentity, operation);
        assert!(c.diagnostics.is_empty(), "{c:?}");
        for opt in ["/Od", "/O2"] {
            let coff = load_coff(&compile_opt(&c.text, 32, opt).unwrap()).unwrap();
            let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
            for input in [0u32, 1, 2, 3, 4, i32::MAX as u32, 0x80000000, u32::MAX] {
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(input);
                let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                let expected = if operation == OpCode::IntDiv { input / 3 } else { input % 3 };
                assert_eq!(actual.0 as u32, expected, "{operation:?} {opt} {input:#x}\n{}", c.text);
                assert_eq!(actual.1, seed.page, "{opt}: unintended memory writes");
            }
        }
    }
}
