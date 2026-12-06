//! The intrinsic source keeps the declared storage type of a real machine load.
//! An SSE sqrt consumes bits; it must not read a known float object through
//! an integer lvalue just because the intrinsic also has an integer-bit path.
mod common;

use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, Param, ParamLoc, Signature, ValueKind, analyze_frame, build_high,
    build_structure, emit_c, types_for_func, undefined_reads,
};
use vect_types::{Field, Prototype, Type, TypeStore};

const INPUT: i32 = 8;
const OUTPUT: i32 = 16;

fn declared_cell(bits: u32, width: u16, float: bool) -> (Decompiled, u64) {
    // All four machine fixtures have one memory read and one memory write.
    // The test changes only the declared prototype, not the instruction bytes.
    let ssa = build(bits, |a| {
        let (source, destination) = if bits == 32 {
            a.mov(ecx, dword_ptr(esp + 4))?;
            (ptr(ecx + INPUT), ptr(ecx + OUTPUT))
        } else {
            (ptr(rcx + INPUT), ptr(rcx + OUTPUT))
        };
        match width {
            4 => {
                a.sqrtss(xmm0, dword_ptr(source))?;
                a.movss(dword_ptr(destination), xmm0)?;
            }
            8 => {
                a.sqrtsd(xmm0, qword_ptr(source))?;
                a.movsd_2(qword_ptr(destination), xmm0)?;
            }
            _ => unreachable!("fixture scalar width"),
        }
        a.ret()
    });
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "fixture frame: {:?}", frame.diagnostics);
    let mut sig = Signature::bottom(&abi);
    sig.confidence = Confidence::Confirmed;
    sig.params.push(Param {
        index: 0,
        loc: if bits == 32 {
            ParamLoc::Stack { offset: 4 }
        } else {
            ParamLoc::Reg(abi.int_args[0])
        },
        kind: ValueKind::Int,
        size: (bits / 8) as u16,
        confidence: Confidence::Confirmed,
    });
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    assert!(high.done, "fixture High: {:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    assert!(st.done, "fixture structure: {:?}", st.diagnostics);

    let mut store = TypeStore::new();
    let t = store.intern(if float {
        Type::Float { size: width }
    } else {
        Type::Int { size: width, signed: false }
    });
    let aggregate = store.intern(Type::Struct {
        name: "sqrt_cell".into(),
        size: 24,
        fields: vec![
            Field { name: "value_in".into(), offset: INPUT as u32, ty: t },
            Field { name: "value_out".into(), offset: OUTPUT as u32, ty: t },
        ],
    });
    let ptr = store.intern(Type::Ptr { pointee: aggregate, size: (bits / 8) as u16 });
    // Unknown return metadata would also leave the hidden sret slot
    // unknown; this fixture's void return places the declared argument.
    let void = store.intern(Type::Void);
    let proto = Prototype { params: vec![ptr], ret: Some(void), ..Prototype::default() };
    let types = types_for_func(&high.value, &store, Some(&proto));
    (emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, Some(&types)), ssa.entry_addr)
}

fn target_body(code: &Decompiled, entry: u64, width: u16) -> &str {
    assert!(code.diagnostics.is_empty(), "{:?}\n{}", code.diagnostics, code.text);
    assert_eq!(undefined_reads(&code.text), Ok(Vec::new()), "{}", code.text);
    let (prefix, body) =
        code.text.split_once(&format!("sub_{entry:X}(")).expect("rendered function symbol");
    assert!(prefix.contains("#include <emmintrin.h>"), "{}", code.text);
    assert!(body.starts_with("struct sqrt_cell * a0)"), "{}", code.text);
    let sqrt = if width == 4 { "_mm_sqrt_ss(" } else { "_mm_sqrt_sd(" };
    assert_eq!(body.matches(sqrt).count(), 1, "{}", code.text);
    // The single source access also guards against an intrinsic wrapper
    // duplicating the load. Do not prescribe the final placement of a temp.
    assert_eq!(body.matches("a0->value_in").count(), 1, "{}", code.text);
    body
}

#[test]
fn sse_sqrt_loads_a_declared_float_as_its_float_field() {
    for bits in [32, 64] {
        for width in [4, 8] {
            let (c, entry) = declared_cell(bits, width, true);
            let name = if width == 4 { "float" } else { "double" };
            assert!(c.text.contains(&format!("{name} value_in;")), "{}", c.text);
            let body = target_body(&c, entry, width);
            assert!(body.contains("a0->value_out ="), "{}", c.text);
            assert!(
                !body.contains(&format!("*(uint{}_t *)", width * 8)),
                "declared {name} field cast to incompatible integer storage:\n{}",
                c.text
            );
        }
    }
}

#[test]
fn sse_sqrt_does_not_numerically_convert_a_declared_integer_payload() {
    for bits in [32, 64] {
        for width in [4, 8] {
            let (c, entry) = declared_cell(bits, width, false);
            assert!(c.text.contains(&format!("uint{}_t value_in;", width * 8)), "{}", c.text);
            let body = target_body(&c, entry, width);
            assert!(body.contains("a0->value_out ="), "{}", c.text);
            let cast = if width == 4 { "_mm_castsi128_ps(" } else { "_mm_castsi128_pd(" };
            assert!(body.contains(cast), "integer payload must enter XMM as bits:\n{}", c.text);
            assert!(
                !body.contains("*(float *)") && !body.contains("*(double *)"),
                "known integer input must not be retyped as a float object:\n{}",
                c.text
            );
        }
    }
}

#[test]
fn a_raw_word_store_does_not_choose_the_floating_arm_of_a_union() {
    let ssa = build(64, |a| {
        a.mov(qword_ptr(rcx), rdx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let mut sig = Signature::bottom(&abi);
    sig.confidence = Confidence::Confirmed;
    for (index, &reg) in abi.int_args.iter().take(2).enumerate() {
        sig.params.push(Param {
            index,
            loc: ParamLoc::Reg(reg),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
    }
    let high = build_high(&ssa, &frame.value, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    assert!(st.done, "{:?}", st.diagnostics);
    let mut store = TypeStore::new();
    let word = store.intern(Type::Int { size: 8, signed: false });
    let double = store.intern(Type::Float { size: 8 });
    let aggregate = store.intern(Type::Union {
        name: "bits_or_float".into(),
        size: 8,
        fields: vec![
            Field { name: "as_float".into(), offset: 0, ty: double },
            Field { name: "as_bits".into(), offset: 0, ty: word },
        ],
    });
    let ptr = store.intern(Type::Ptr { pointee: aggregate, size: 8 });
    let void = store.intern(Type::Void);
    let proto = Prototype { params: vec![ptr, word], ret: Some(void), ..Prototype::default() };
    let types = types_for_func(&high.value, &store, Some(&proto));
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 64, Some(&types));
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert_eq!(undefined_reads(&c.text), Ok(Vec::new()), "{}", c.text);
    assert!(c.text.contains("a0->as_bits ="), "{}", c.text);
    assert!(!c.text.contains("a0->as_float ="), "{}", c.text);
}
