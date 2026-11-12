//! x86 high word of a 64-bit product: the direct unsigned 32x32 form keeps its
//! 32-bit helper, every other well-formed product prints as `uint64_t`
//! arithmetic; both are compiled and run against independent arithmetic.
use super::super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::high::{ExprKind, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, emit_c,
};
use vect_ir::OpCode;
use vect_vir_interp::states::states;

#[derive(Clone, Copy, Debug)]
enum Case {
    Unsigned32,
    Signed32,
    General64,
    Offset5,
    Offset5Byte,
    UnresolvedSnapshot,
}
const ADDRESS: u64 = 0x404000;

fn source(case: Case) -> vect_decomp::Decompiled {
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    let mut factors = Vec::new();
    for index in 0..2 {
        let size = if matches!(case, Case::General64) { 8 } else { 4 };
        let var = high.intern_var(
            format!("input{index}"),
            TypeHint::Signed { size },
            VarOrigin::Param { index },
        );
        let input = high.intern(ExprKind::Var(var));
        factors.push(if size == 8 {
            input
        } else {
            high.intern(ExprKind::Op {
                code: if matches!(case, Case::Signed32) {
                    OpCode::IntSExt
                } else {
                    OpCode::IntZExt
                },
                args: [input].into_iter().collect(),
                size: 8,
            })
        });
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 4 + index as i64 * 4 },
            kind: ValueKind::Int,
            size: 4,
            confidence: Confidence::Confirmed,
        });
    }
    let mut product = high.intern(ExprKind::Op {
        code: OpCode::IntMult,
        args: factors.into_iter().collect(),
        size: 8,
    });
    if matches!(case, Case::UnresolvedSnapshot) {
        let snapshot = high.intern_var(
            "product_snapshot".into(),
            TypeHint::Unknown { size: 8 },
            VarOrigin::Scratch,
        );
        product = high.intern(ExprKind::Var(snapshot));
    }
    let offset = high.intern(ExprKind::Const {
        value: if matches!(case, Case::Offset5 | Case::Offset5Byte) { 5 } else { 4 },
        size: 1,
    });
    let value = high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [product, offset].into_iter().collect(),
        size: if matches!(case, Case::Offset5Byte) { 1 } else { 4 },
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    emit_c(&high, &st, &sig, ADDRESS, 32, None)
}

#[test]
fn high_product_prints_every_well_formed_word_and_keeps_the_unsigned_helper() {
    for case in [
        Case::Unsigned32,
        Case::Signed32,
        Case::General64,
        Case::Offset5,
        Case::Offset5Byte,
        Case::UnresolvedSnapshot,
    ] {
        let c = source(case);
        let positive = matches!(case, Case::Unsigned32);
        // A real 64-bit product prints on x86 (`uint64_t`); a word at byte 5
        // runs past the eight-byte product (a malformed slice, refused); an
        // undefined snapshot stays incomplete (an undefined read).
        let refused = matches!(case, Case::Offset5);
        assert_eq!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            refused,
            "{case:?}: {:?}\n{}",
            c.diagnostics,
            c.text
        );
        if matches!(case, Case::UnresolvedSnapshot) {
            assert!(!c.diagnostics.is_empty(), "{case:?}: {}", c.text);
            continue;
        }
        if refused {
            continue;
        }
        // The preamble also defines umulh; inspect the final function return.
        let returned =
            c.text.lines().rev().find(|line| line.trim_start().starts_with("return ")).unwrap();
        if positive {
            assert!(c.diagnostics.is_empty(), "{c:?}");
            assert!(returned.contains("__vect_umulh(a0, a1)"), "{}", c.text);
            assert_eq!(returned.matches("a0").count(), 1);
            assert_eq!(returned.matches("a1").count(), 1);
            assert!(!c.text.contains("__vect_unknown_"), "{}", c.text);
        } else {
            assert!(!c.text.contains("__vect_unknown_"), "{}", c.text);
        }
    }
}

#[test]
fn x86_signed_high_product_matches_independent_i64_multiplication() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("upper product gate requires MSVC x86"));
        return;
    }
    let c = source(Case::Signed32);
    assert!(c.diagnostics.is_empty(), "{c:?}");
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(&compile_opt(&c.text, 32, opt).unwrap()).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
        for x in [0u32, 1, 0xFFFF, i32::MAX as u32, 0x80000000, u32::MAX] {
            for y in [0u32, 1, 7, 0x10001, 0x80000000, u32::MAX] {
                let product = i64::from(x as i32) * i64::from(y as i32);
                let expected = (product >> 32) as u32;
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                seed.gp[2] = u64::from(y);
                let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                assert_eq!(actual.0 as u32, expected, "{opt} ({x:#x},{y:#x})\n{}", c.text);
                assert_eq!(actual.1, seed.page, "{opt}: unintended DATA writes");
            }
        }
    }
}

#[test]
fn x86_unsigned_high_product_matches_independent_u64_multiplication() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("upper product gate requires MSVC x86"));
        return;
    }
    let c = source(Case::Unsigned32);
    assert!(c.diagnostics.is_empty(), "{c:?}");
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(&compile_opt(&c.text, 32, opt).unwrap()).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
        for x in [0u32, 1, 0xFFFF, i32::MAX as u32, 0x80000000, u32::MAX] {
            for y in [0u32, 1, 7, 0x10001, 0x80000000, u32::MAX] {
                let expected = ((u64::from(x) * u64::from(y)) >> 32) as u32;
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                seed.gp[2] = u64::from(y);
                let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                assert_eq!(actual.0 as u32, expected, "{opt} ({x:#x},{y:#x})\n{}", c.text);
                assert_eq!(actual.1, seed.page, "{opt}: unintended DATA writes");
            }
        }
    }
}
