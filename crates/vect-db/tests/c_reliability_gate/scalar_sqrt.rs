//! Scalar SSE square root, without a C floating-point calling convention.
//! The original and the recompiled leaf update the same typed bytes in DATA.
use super::oracle3::{
    CoffImage, compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_pe_function,
};
use super::{ENTRY, ENTRY32, pe_fixture};
use iced_x86::code_asm::*;
use iced_x86::{CpuidFeature, Decoder, DecoderOptions, FlowControl, Mnemonic};
use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionKind};
use vect_db::queries::Function;
use vect_db::{decompile, open};
use vect_decomp::{DiagnosticKind, undefined_reads};
use vect_vir_interp::states::{DATA, states};

const CELL: usize = 0x40;

#[derive(Clone, Copy, Debug)]
enum Width {
    Single,
    Double,
}

impl Width {
    fn size(self) -> usize {
        match self {
            Self::Single => 4,
            Self::Double => 8,
        }
    }

    fn instruction(self) -> Mnemonic {
        match self {
            Self::Single => Mnemonic::Sqrtss,
            Self::Double => Mnemonic::Sqrtsd,
        }
    }

    fn input_bits(self) -> &'static [u64] {
        match self {
            Self::Single => &[
                0,
                0x8000_0000, // -0
                1,           // least positive subnormal
                0x8000_0001, // negative subnormal
                0x4000_0000, // 2, non-exact square root
                0xc080_0000, // -4, invalid square root
                0x7f80_0000, // +infinity
                0x7fc0_0137, // positive qNaN with payload
                0xffc0_8246, // negative qNaN with payload
                0x7f80_1357, // positive sNaN with payload
                0xff80_2468, // negative sNaN with payload
            ],
            Self::Double => &[
                0,
                0x8000_0000_0000_0000,
                1,
                0x8000_0000_0000_0001,
                0x4000_0000_0000_0000,
                0xc010_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0x7ff8_0000_0000_0137,
                0xfff8_0000_0000_8246,
                0x7ff0_0000_0000_1357,
                0xfff0_0000_0000_2468,
            ],
        }
    }

    fn controls(self) -> [(u64, u64); 3] {
        match self {
            Self::Single => {
                [(0x8000_0000, 0x8000_0000), (1, 0x1a35_04f3), (0x4000_0000, 0x3fb5_04f3)]
            }
            Self::Double => [
                (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
                (1, 0x1e60_0000_0000_0000),
                (0x4000_0000_0000_0000, 0x3ff6_a09e_667f_3bcd),
            ],
        }
    }
}

fn leaf(bits: u32, width: Width) -> (Vec<u8>, u64) {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    let (ptr, entry) = if bits == 32 {
        a.mov(ecx, dword_ptr(esp + 4)).expect("cdecl pointer argument");
        (ptr(ecx), ENTRY32)
    } else {
        (ptr(rcx), ENTRY)
    };
    match width {
        Width::Single => {
            a.sqrtss(xmm0, dword_ptr(ptr)).expect("sqrtss m32");
            a.movss(dword_ptr(ptr), xmm0).expect("store low float");
        }
        Width::Double => {
            a.sqrtsd(xmm0, qword_ptr(ptr)).expect("sqrtsd m64");
            a.movsd_2(qword_ptr(ptr), xmm0).expect("store low double");
        }
    }
    a.ret().expect("return");
    let text = a.assemble(entry).expect("encode SSE leaf");
    let pe = if bits == 32 {
        pe_fixture::x86().with_text(text).build()
    } else {
        pe_fixture::x64().with_text(text).build()
    };
    (pe, entry)
}

/// An undefined declaration alone is not a call. Inspect relocations used by
/// the actual compiled text, before the harness resolves them. A local
/// definition in another COMDAT section is not an external dependency.
fn assert_closed_text(obj: &[u8], witness: &str) {
    let file = object::File::parse(obj).expect("witness COFF");
    let mut external = Vec::new();
    for sec in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        for (off, reloc) in sec.relocations() {
            let RelocationTarget::Symbol(id) = reloc.target() else { continue };
            let sym = file.symbol_by_index(id).expect("relocation symbol");
            if !sym.is_undefined() {
                continue;
            }
            let name = sym.name().expect("COFF symbol name");
            if !file.symbols().any(|d| d.is_definition() && d.name().ok() == Some(name)) {
                external.push(format!("{}+{off:#x} -> {name}", sec.name().unwrap_or("?")));
            }
        }
    }
    assert!(external.is_empty(), "{witness}: external text relocations: {external:?}");
}

/// Only the instructions reachable from the printed leaf entry count.
/// Metadata, literal bytes, and dead helpers cannot satisfy this witness.
fn assert_native_sse(coff: &CoffImage, entry: u64, bits: u32, want: Mnemonic, witness: &str) {
    let mut at = entry;
    let mut found = 0;
    for _ in 0..1024 {
        let bytes = coff
            .sections
            .iter()
            .filter(|s| s.name.split('$').next() == Some(".text"))
            .find_map(|s| {
                let offset = usize::try_from(at.checked_sub(s.va)?).ok()?;
                s.bytes.get(offset..).filter(|tail| !tail.is_empty())
            })
            .unwrap_or_else(|| panic!("{witness}: control outside COFF text at {at:#x}"));
        let i = Decoder::with_ip(bits, bytes, at, DecoderOptions::NONE).decode();
        assert!(!i.is_invalid(), "{witness}: invalid instruction at {at:#x}");
        let x87 = i.cpuid_features().iter().any(|f| {
            matches!(
                f,
                CpuidFeature::FPU
                    | CpuidFeature::FPU287
                    | CpuidFeature::FPU387
                    | CpuidFeature::FPU387SL_ONLY
                    | CpuidFeature::FPU287XL_ONLY
            )
        });
        assert!(!x87, "{witness}: unwanted x87 bridge in compiled SSE path: {:?}", i.code());
        if matches!(i.mnemonic(), Mnemonic::Sqrtss | Mnemonic::Sqrtsd) {
            assert_eq!(i.mnemonic(), want, "{witness}: wrong native scalar width");
            found += 1;
        }
        match i.flow_control() {
            FlowControl::Next => at = i.next_ip(),
            FlowControl::Return => {
                assert_eq!(found, 1, "{witness}: leaf must execute exactly one {want:?}");
                return;
            }
            flow => panic!("{witness}: unexpected {flow:?} in straight scalar leaf at {at:#x}"),
        }
    }
    panic!("{witness}: unexpectedly large emitted leaf");
}

fn witness(bits: u32, width: Width, opt: &str) {
    let name = format!("{bits}-bit {width:?} {opt}");
    let (pe, entry) = leaf(bits, width);
    let range = CELL..CELL + width.size();
    let mut cases = Vec::new();
    // Check the unchanged original PE and raw anchors before asking either
    // the C printer or MSVC to interpret it. No C error can hide this check.
    for &input in width.input_bits() {
        let mut seed = states()[0].clone();
        seed.gp[1] = DATA + CELL as u64;
        seed.page.fill(0x5a);
        seed.page[range.clone()].copy_from_slice(&input.to_le_bytes()[..width.size()]);
        let (_, original) = run_pe_function(&pe, entry, bits, &seed)
            .unwrap_or_else(|e| panic!("{name} original {input:#x}: {e}"));
        assert_eq!(&original[..CELL], &seed.page[..CELL], "{name}: original prefix");
        assert_eq!(&original[range.end..], &seed.page[range.end..], "{name}: original suffix");
        if let Some((_, expected)) = width.controls().into_iter().find(|&(key, _)| key == input) {
            assert_eq!(
                &original[range.clone()],
                &expected.to_le_bytes()[..width.size()],
                "{name}: original raw-bit anchor for {input:#x}"
            );
        }
        cases.push((input, seed, original));
    }
    if find_msvc(bits).is_none() {
        vect_image::test_input::missing(format_args!("SSE sqrt witness requires MSVC {bits}"));
        return;
    }
    // Fresh in-memory Salsa database from this test's own synthetic PE.
    let (db, img) = open(&pe).expect("open fixture");
    let query = decompile(&db, img, Function::new(&db, entry));
    let c = &query.value.text;
    assert!(query.done, "{name}: {:?}\n{c}", query.diagnostics);
    assert!(
        undefined_reads(c).expect("check emitted SQRT C").is_empty(),
        "{name}: undefined reads\n{c}"
    );
    let obj = compile_opt(c, bits, opt).unwrap_or_else(|e| panic!("{name}: {e}\n{c}"));
    assert_closed_text(&obj, &name);
    let coff = load_coff(&obj).unwrap_or_else(|e| panic!("{name}: {e}\n{c}"));
    let compiled = coff.symbol(&emit_c_fn_name(entry)).expect("witness entry");
    assert_native_sse(&coff, compiled, bits, width.instruction(), &name);
    for (input, seed, original) in &cases {
        let (_, actual) = run_coff(&coff, compiled, bits, seed)
            .unwrap_or_else(|e| panic!("{name} {input:#x}: {e}\n{c}"));
        assert_eq!(
            &actual[range.clone()],
            &original[range.clone()],
            "{name}: raw result bits for {input:#x}\n{c}"
        );
        assert_eq!(&actual[..CELL], &original[..CELL], "{name}: preceding bytes");
        assert_eq!(&actual[range.end..], &original[range.end..], "{name}: following bytes");
    }
    assert!(c.lines().any(|l| l.trim() == "#include <emmintrin.h>"), "{c}");
}

#[test]
fn x86_ss_od() {
    witness(32, Width::Single, "/Od");
}

#[test]
fn x86_ss_o2() {
    witness(32, Width::Single, "/O2");
}

#[test]
fn x86_sd_od() {
    witness(32, Width::Double, "/Od");
}

#[test]
fn x86_sd_o2() {
    witness(32, Width::Double, "/O2");
}

#[test]
fn x64_ss_od() {
    witness(64, Width::Single, "/Od");
}

#[test]
fn x64_ss_o2() {
    witness(64, Width::Single, "/O2");
}

#[test]
fn x64_sd_od() {
    witness(64, Width::Double, "/Od");
}

#[test]
fn x64_sd_o2() {
    witness(64, Width::Double, "/O2");
}

/// The checker must inspect the operand, even inside intrinsic calls or
/// a union initializer. Substituting the defined input is the green control.
fn check_nested_source(text: &str) {
    let reads = undefined_reads(text).expect("parse nested intrinsics");
    let [read] = reads.as_slice() else { panic!("expected exactly one read: {reads:?}") };
    assert_eq!(read.name, "v1");
    assert!(
        undefined_reads(&text.replace("(v1)", "(a0)")).expect("parse defined source").is_empty()
    );
}

#[test]
fn c_check_reads_the_operand_inside_typed_sqrt() {
    let text = "#include <emmintrin.h>\n\
        float sub_401000(float a0) {\n\
        \x20   float v1;\n\
        \x20   return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(v1)));\n\
        }\n";
    check_nested_source(text);
}

#[test]
fn c_check_reads_the_operand_inside_the_raw_vector_union() {
    let text = "#include <emmintrin.h>\n\
        union __vect_bits_pd { __m128i v; uint64_t u[2]; };\n\
        uint64_t sub_401000(uint64_t a0) {\n\
        \x20   uint64_t v1;\n\
        \x20   return ((union __vect_bits_pd) { .v = _mm_castpd_si128(_mm_sqrt_sd(_mm_setzero_pd(), _mm_castsi128_pd(((union __vect_bits_pd) {.u = {(v1), 0}}).v))) }).u[0];\n\
        }\n";
    check_nested_source(text);
}

#[test]
fn x87_fsqrt_keeps_its_precision_diagnostic_and_is_not_sse() {
    let mut a = CodeAssembler::new(32).expect("assembler");
    a.mov(ecx, dword_ptr(esp + 4)).expect("cdecl pointer argument");
    a.fld(qword_ptr(ecx)).expect("load x87 input");
    a.fsqrt().expect("x87 root");
    a.fstp(qword_ptr(ecx)).expect("store x87 result");
    a.ret().expect("return");
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).expect("encode x87 leaf")).build();
    let (db, img) = open(&pe).expect("open fixture");
    let query = decompile(&db, img, Function::new(&db, ENTRY32));
    let c = &query.value.text;
    assert!(query.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Precision), "{c}");
    assert!(!c.contains("_mm_sqrt_") && !c.contains("<emmintrin.h>"), "{c}");
}

#[test]
fn real_crt_sqrt_import_keeps_a_call_not_an_sse_intrinsic() {
    const LOOKUP: u32 = pe_fixture::EDATA_RVA + 0x40;
    const IAT: u32 = pe_fixture::EDATA_RVA + 0x50;
    const DLL: u32 = pe_fixture::EDATA_RVA + 0x60;
    const HINT_NAME: u32 = pe_fixture::EDATA_RVA + 0x80;
    const IAT_VA: u64 = pe_fixture::PREFERRED_BASE_64 + IAT as u64;
    let mut text = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp,40
        0xf2, 0x0f, 0x10, 0x01, // movsd xmm0,[rcx]: use a visible double argument
        0xff, 0x15, // call [rip+disp32]
    ];
    let disp = i32::try_from(IAT_VA - (ENTRY + 14)).expect("in-image displacement");
    text.extend(disp.to_le_bytes());
    text.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp,40; ret
    let mut pe = pe_fixture::x64().with_text(text).build();

    // Reuse the empty fixture .edata for one PE32+ import descriptor and its
    // zero terminator, INT, IAT, and genuine loader name. No SQRT instruction
    // occurs in the caller, and the imported code is never executed here.
    let nt = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let dirs = nt + 4 + 20 + 0x70;
    pe_fixture::write32(&mut pe, dirs + 8, pe_fixture::EDATA_RVA); // import directory
    pe_fixture::write32(&mut pe, dirs + 12, 40);
    pe_fixture::write32(&mut pe, dirs + 12 * 8, IAT); // IAT directory
    pe_fixture::write32(&mut pe, dirs + 12 * 8 + 4, 16);
    let data = (pe_fixture::SIZE_OF_HEADERS + 2 * pe_fixture::FILE_ALIGNMENT) as usize;
    pe_fixture::write32(&mut pe, data, LOOKUP);
    pe_fixture::write32(&mut pe, data + 12, DLL);
    pe_fixture::write32(&mut pe, data + 16, IAT);
    pe_fixture::write64(&mut pe, data + 0x40, u64::from(HINT_NAME));
    pe_fixture::write64(&mut pe, data + 0x50, u64::from(HINT_NAME));
    pe[data + 0x60..data + 0x6d].copy_from_slice(b"ucrtbase.dll\0");
    pe[data + 0x82..data + 0x87].copy_from_slice(b"sqrt\0");

    let (db, img) = open(&pe).expect("open imported-call fixture");
    assert!(
        img.parsed(&db).imports_slice().iter().any(|i| {
            i.iat_addr == IAT_VA && i.dll == "ucrtbase.dll" && i.name.as_deref() == Some("sqrt")
        }),
        "fixture must have a real named IAT slot"
    );
    let query = decompile(&db, img, Function::new(&db, ENTRY));
    let c = &query.value.text;
    let body = c.split_once("sub_140001000(").expect("caller in emitted C").1;
    assert!(body.contains("sqrt("), "explicit CRT call must remain in the body:\n{c}");
    assert!(!c.contains("_mm_sqrt_") && !c.contains("<emmintrin.h>"), "{c}");
}
