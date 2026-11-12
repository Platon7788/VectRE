//! Exact sign-extension high word with independent x86 runtime controls.
use super::super::oracle3::{compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff};
use vect_decomp::high::{AliasClass, ExprKind, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, HighFunc, Param, ParamLoc, Region, Return, Signature,
    Structured, ValueKind, emit_c,
};
use vect_ir::OpCode;
use vect_vir_interp::states::{DATA, states};

#[derive(Clone, Copy, Debug)]
enum Case {
    Parameter,
    Load,
    Source8,
    Source1,
    Source2,
    Extension16,
    NestedUnsupported,
    Snapshot,
    Offset5,
}
const ADDRESS: u64 = 0x405000;

fn source(case: Case) -> vect_decomp::Decompiled {
    let mut high = HighFunc::empty();
    let mut sig = Signature::bottom(&Abi::for_bits(32));
    let size = match case {
        Case::Source8 => 8,
        Case::Source1 => 1,
        Case::Source2 => 2,
        _ => 4,
    };
    let mut input = if matches!(case, Case::Load) {
        let addr = high.intern(ExprKind::Const { value: DATA, size: 4 });
        high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown })
    } else {
        let parameter = high.intern_var(
            "input".into(),
            TypeHint::Signed { size },
            VarOrigin::Param { index: 0 },
        );
        sig.params.push(Param {
            index: 0,
            loc: ParamLoc::Stack { offset: 4 },
            kind: ValueKind::Int,
            size,
            confidence: Confidence::Confirmed,
        });
        high.intern(ExprKind::Var(parameter))
    };
    if matches!(case, Case::NestedUnsupported) {
        let bad = high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [input].into_iter().collect(),
            size: 3,
        });
        input = high.intern(ExprKind::Op {
            code: OpCode::Copy,
            args: [bad].into_iter().collect(),
            size: 4,
        });
    }
    let mut extended = high.intern(ExprKind::Op {
        code: OpCode::IntSExt,
        args: [input].into_iter().collect(),
        size: if matches!(case, Case::Extension16) { 16 } else { 8 },
    });
    if matches!(case, Case::Snapshot) {
        let v = high.intern_var(
            "unresolved_extended".into(),
            TypeHint::Unknown { size: 8 },
            VarOrigin::Scratch,
        );
        extended = high.intern(ExprKind::Var(v));
    }
    let offset = high.intern(ExprKind::Const {
        value: if matches!(case, Case::Offset5) { 5 } else { 4 },
        size: 1,
    });
    let value = high.intern(ExprKind::Op {
        code: OpCode::SubPiece,
        args: [extended, offset].into_iter().collect(),
        size: if matches!(case, Case::Offset5) { 1 } else { 4 },
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    emit_c(&high, &st, &sig, ADDRESS, 32, None)
}

#[test]
fn signword_keeps_the_32bit_form_and_prints_other_sign_extensions_as_uint64() {
    for case in [
        Case::Parameter,
        Case::Load,
        Case::Source8,
        Case::Source1,
        Case::Source2,
        Case::Extension16,
        Case::NestedUnsupported,
        Case::Snapshot,
        Case::Offset5,
    ] {
        let c = source(case);
        let positive = matches!(case, Case::Parameter | Case::Load);
        // Only a 16-byte extension and a 3-byte copy have no C representation;
        // an undefined snapshot is an undefined read; any other high word of a
        // real 64-bit value prints as a `uint64_t` shift.
        let refused = matches!(case, Case::Extension16 | Case::NestedUnsupported);
        if matches!(case, Case::Snapshot) {
            assert!(!c.diagnostics.is_empty(), "{case:?}: {}", c.text);
        }
        assert_eq!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            refused,
            "{case:?}: {:?}\n{}",
            c.diagnostics,
            c.text
        );
        if positive {
            assert!(c.diagnostics.is_empty(), "{c:?}");
            assert!(!c.text.contains("__vect_unknown_"), "{}", c.text);
            assert!(!c.text.contains("uint64_t") && !c.text.contains("int64_t"), "{}", c.text);
            assert!(c.text.contains("0U - ((uint32_t)("), "{}", c.text);
            assert!(c.text.contains(">> 31"), "{}", c.text);
        }
        if matches!(case, Case::NestedUnsupported) {
            assert!(c.text.contains("__vect_unknown_405000_Copy_3"), "{}", c.text);
        }
    }
}

#[test]
fn x86_signword_matches_independent_bit_test_and_load_is_evaluated_once() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("signword gate requires MSVC x86"));
        return;
    }
    for case in [Case::Parameter, Case::Load] {
        let c = source(case);
        assert!(c.diagnostics.is_empty(), "{c:?}");
        let text = if matches!(case, Case::Load) {
            let load = format!("*(uint32_t *){DATA:#x}");
            assert_eq!(c.text.matches(&load).count(), 1, "{}", c.text);
            // Instrument only this retained input; its returned value is identical.
            let prefix = format!(
                r#"
#include <stdint.h>
__declspec(noinline) static uint32_t observed_load(void) {{
    volatile uint8_t *counter = (volatile uint8_t *){counter};
    *counter = (uint8_t)(*counter + 1);
    return *(uint32_t *){DATA};
}}
"#,
                counter = DATA + 8
            );
            prefix + &c.text.replace(&load, "observed_load()")
        } else {
            c.text
        };
        for opt in ["/Od", "/O2"] {
            let coff = load_coff(&compile_opt(&text, 32, opt).unwrap()).unwrap();
            let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
            for input in [0u32, 1, i32::MAX as u32, i32::MIN as u32, 0x80000001, u32::MAX] {
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(input);
                seed.page[..4].copy_from_slice(&input.to_le_bytes());
                seed.page[8] = 0;
                let expected = if input & 0x80000000 == 0 { 0 } else { u32::MAX };
                let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                assert_eq!(actual.0 as u32, expected, "{case:?} {opt} {input:#x}\n{text}");
                let mut expected_page = seed.page.clone();
                if matches!(case, Case::Load) {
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

#[test]
fn x86_narrow_sign_extension_high_word_matches_the_sign_bit() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("signword gate requires MSVC x86"));
        return;
    }
    for (case, bits) in [(Case::Source1, 8u32), (Case::Source2, 16)] {
        let c = source(case);
        assert!(c.diagnostics.is_empty(), "{case:?}: {c:?}");
        for opt in ["/Od", "/O2"] {
            let coff = load_coff(&compile_opt(&c.text, 32, opt).unwrap()).unwrap();
            let entry = coff.symbol(&emit_c_fn_name(ADDRESS)).unwrap();
            for x in [0u32, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x1234_5680] {
                let negative = (x >> (bits - 1)) & 1 == 1;
                let expected = if negative { u32::MAX } else { 0 };
                let mut seed = states()[0].clone();
                seed.gp[1] = u64::from(x);
                let actual = run_coff(&coff, entry, 32, &seed).unwrap();
                assert_eq!(actual.0 as u32, expected, "{case:?} {opt} {x:#x}\n{}", c.text);
            }
        }
    }
}
