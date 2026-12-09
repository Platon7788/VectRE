//! Original machine code versus compiled emitted C on permanent audit witnesses.
//! Synthetic PE bytes are self-contained; both /Od and /O2 must agree.
mod calls;
#[path = "../helpers/cxx_fixture.rs"]
mod cxx_fixture;
mod division_trap;
mod eh_proven;
mod guard_calls;
mod indexed_frame;
mod operations;
#[path = "../oracle3/mod.rs"]
mod oracle3;
mod param_names;
mod partial_registers;
mod pe32_double_tail;
#[path = "../helpers/pe_fixture.rs"]
mod pe_fixture;
mod scalar_fp;
mod scalar_sqrt;
mod table_dispatch;
mod wide_return;
mod x87;
mod x87_memory_width;
mod zero_high_division;

use iced_x86::code_asm::*;
use oracle3::coff::link;
use oracle3::{
    CoffImage, compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_pe_function,
};
use vect_db::queries::Function;
use vect_db::{decompile, open, signature};
use vect_decomp::{DiagnosticKind, ValueKind};
use vect_vir_interp::states::{DATA, State, states};

const ENTRY: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
const CALLEE: u64 = ENTRY + 0x100;
const ENTRY32: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;

#[test]
fn x86_al_ah_updates_preserve_all_other_eax_bytes() {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("AL/AH witness requires MSVC x86"));
        return;
    }
    let mut a = CodeAssembler::new(32).unwrap();
    a.mov(eax, ecx).unwrap();
    a.mov(al, 0xAAu32).unwrap();
    a.mov(ah, 0x55u32).unwrap();
    // Observe the whole EAX value: a final AH write alone only establishes
    // a two-byte inferred return contract, which cannot promise upper EAX.
    a.mov(eax, eax).unwrap();
    a.ret().unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY32).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let function = Function::new(&db, ENTRY32);
    let sig = signature(&db, img, function);
    assert!(sig.done, "{:?}", sig.diagnostics);
    let query = decompile(&db, img, function);
    assert!(query.done, "{:?}\n{}", query.diagnostics, query.value.text);
    let c = &query.value.text;
    assert!(!c.contains("__vect_unknown_"), "{c}");
    for opt in ["/Od", "/O2"] {
        let coff =
            load_coff(&compile_opt(c, 32, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}")))
                .unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY32)).unwrap();
        for input in [0u32, 1, 0x12345678, 0xFFFF0000, 0x80000000, u32::MAX] {
            let mut seed = states()[0].clone();
            seed.gp[1] = u64::from(input);
            let expected = (input & 0xFFFF0000) | 0x55AA;
            let original = run_pe_function(&pe, ENTRY32, 32, &seed).unwrap();
            assert_eq!(original.0 as u32, expected, "original {input:#x}");
            let compiled = oracle3::run_coff(&coff, entry, 32, &seed)
                .unwrap_or_else(|e| panic!("{opt} {input:#x}: {e}\n{c}"));
            assert_eq!(compiled.0 as u32, expected, "{opt} {input:#x}\n{c}");
            assert_eq!(compiled.1, original.1, "{opt} {input:#x}: DATA changed");
        }
    }
}

fn has_compiler() -> bool {
    if find_msvc(64).is_some() {
        return true;
    }
    vect_image::test_input::missing(format_args!("c_reliability_gate requires MSVC x64"));
    false
}

fn machine(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(64).unwrap();
    f(&mut assembler).unwrap();
    pe_fixture::x64().with_text(assembler.assemble(ENTRY).unwrap()).build()
}

/// The printed C of each function. Every text is compiled alone, as a reader
/// compiles it: in one file the callee's definition would declare it for the
/// caller.
fn sources(pe: &[u8], entries: &[u64]) -> Vec<String> {
    let (db, img) = open(pe).unwrap();
    let mut texts = Vec::new();
    for &entry in entries {
        let f = Function::new(&db, entry);
        let s = signature(&db, img, f);
        assert!(s.done, "signature {entry:#x}: {:?}", s.diagnostics);
        let c = decompile(&db, img, f);
        assert!(c.done, "C {entry:#x}: {:?}\n{}", c.diagnostics, c.value.text);
        assert!(!c.value.text.contains("__vect_unknown_"), "{}", c.value.text);
        texts.push(c.value.text.clone());
    }
    texts
}

/// Each text an object of its own, linked together.
fn build(texts: &[String], bits: u32, opt: &str) -> CoffImage {
    let compile =
        |c: &String| compile_opt(c, bits, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}"));
    let objects: Vec<Vec<u8>> = texts.iter().map(compile).collect();
    let objects: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    link(&objects, &|_| None).unwrap_or_else(|e| panic!("{opt}: {e}"))
}

fn compare(pe: &[u8], entries: &[u64], seeds: &[State], expected: impl Fn(&State) -> u32) {
    let texts = sources(pe, entries);
    let c = texts.join("\n");
    for opt in ["/Od", "/O2"] {
        let coff = build(&texts, 64, opt);
        let entry = coff.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for (index, seed) in seeds.iter().enumerate() {
            let original = run_pe_function(pe, ENTRY, 64, seed).unwrap();
            assert_eq!(original.0 as u32, expected(seed), "original #{index}");
            let compiled = run_coff(&coff, entry, 64, seed)
                .unwrap_or_else(|e| panic!("{opt} #{index}: {e}\n{c}"));
            assert_eq!(compiled.0 as u32, original.0 as u32, "{opt} #{index}\n{c}");
            assert_eq!(compiled.1, original.1, "{opt} #{index}: DATA changed");
        }
    }
}

#[test]
fn same_offset_and_shifted_byte_stores_preserve_all_other_bytes() {
    if !has_compiler() {
        return;
    }
    for (offset, expected) in [(0, 0x112233AA), (1, 0x1122AA44)] {
        let pe = machine(|a| {
            a.sub(rsp, 8)?;
            a.mov(dword_ptr(rsp), 0x11223344)?;
            a.mov(byte_ptr(rsp + offset), 0xAA)?;
            a.mov(eax, dword_ptr(rsp))?;
            a.add(rsp, 8)?;
            a.ret()
        });
        compare(&pe, &[ENTRY], &states(), |_| expected);
    }
}

#[test]
fn a_loaded_snapshot_does_not_change_when_its_memory_is_overwritten() {
    if !has_compiler() {
        return;
    }
    let pe = machine(|a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.mov(byte_ptr(rsp + 1), 0xAA)?;
        a.add(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    compare(&pe, &[ENTRY], &states(), |_| 0x2244DD88);
}

#[test]
fn a_same_width_overwrite_does_not_rebind_a_loaded_snapshot() {
    if !has_compiler() {
        return;
    }
    let pe = machine(|a| {
        a.sub(rsp, 8)?;
        a.mov(dword_ptr(rsp), 0x11223344)?;
        a.mov(eax, dword_ptr(rsp))?;
        a.mov(dword_ptr(rsp), 7)?;
        a.add(eax, dword_ptr(rsp))?;
        a.add(rsp, 8)?;
        a.ret()
    });
    compare(&pe, &[ENTRY], &states(), |_| 0x1122334B);
}

fn dividend_pe() -> Vec<u8> {
    machine(|a| {
        a.mov(eax, ecx)?;
        a.mov(ecx, r8d)?;
        a.div(ecx)?;
        a.ret()
    })
}

fn dividend_states() -> Vec<State> {
    [(0, 1, 2), (0xFFFFFFFE, 1, 3), (0x12345678, 0, 7), (17, 0, 5)]
        .into_iter()
        .map(|(low, high, divisor)| {
            let mut seed = states()[0].clone();
            seed.gp[1] = low;
            seed.gp[2] = high;
            seed.gp[8] = divisor;
            seed
        })
        .collect()
}

#[test]
fn piece_keeps_the_high_word_of_the_dividend() {
    if !has_compiler() {
        return;
    }
    compare(&dividend_pe(), &[ENTRY], &dividend_states(), |seed| {
        (((seed.gp[2] << 32) | seed.gp[1]) / seed.gp[8]) as u32
    });
}

#[test]
fn low_piece_sabotage_is_detected_by_the_original_machine_witness() {
    if !has_compiler() {
        return;
    }
    let wrong = "#include <stdint.h>\nuint32_t bad(uint32_t a0, uint32_t a1, uint32_t a2) { return a0 / a2; }";
    let seed = &dividend_states()[0];
    let original = run_pe_function(&dividend_pe(), ENTRY, 64, seed).unwrap();
    assert_eq!(original.0 as u32, 0x80000000);
    for opt in ["/Od", "/O2"] {
        let coff = load_coff(&compile_opt(wrong, 64, opt).unwrap()).unwrap();
        let compiled = run_coff(&coff, coff.symbol("bad").unwrap(), 64, seed).unwrap();
        assert_ne!(compiled.0 as u32, original.0 as u32, "{opt}: sabotage escaped the gate");
    }
}

#[test]
fn predecessor_fifth_argument_reaches_an_actual_compiled_callee() {
    if !has_compiler() {
        return;
    }
    let mut a = CodeAssembler::new(64).unwrap();
    let mut call = a.create_label();
    a.sub(rsp, 40).unwrap();
    a.mov(edx, 2).unwrap();
    a.mov(r8d, 3).unwrap();
    a.mov(r9d, 4).unwrap();
    a.mov(dword_ptr(rsp + 32), 7).unwrap();
    a.test(ecx, ecx).unwrap();
    a.jne(call).unwrap();
    a.nop().unwrap();
    a.set_label(&mut call).unwrap();
    a.call(CALLEE).unwrap();
    a.add(rsp, 40).unwrap();
    a.ret().unwrap();
    let mut text = a.assemble(ENTRY).unwrap();
    text.resize(0x100, 0xCC);
    let mut callee = CodeAssembler::new(64).unwrap();
    callee.mov(eax, dword_ptr(rsp + 40)).unwrap();
    callee.ret().unwrap();
    text.extend(callee.assemble(CALLEE).unwrap());
    let pe = pe_fixture::x64().with_text(text).build();
    // Both emitted bodies are compiled and linked. A constant-return
    // stub would conceal the wrong argument and is deliberately forbidden.
    compare(&pe, &[CALLEE, ENTRY], &states(), |_| 7);
}

#[test]
fn floating_return_preserves_xmm0_bits_instead_of_rax() {
    if !has_compiler() {
        return;
    }
    let pe = machine(|a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.ret()
    });
    let (db, img) = open(&pe).unwrap();
    let sig = signature(&db, img, Function::new(&db, ENTRY));
    assert!(sig.value.ret.is_some_and(|r| r.kind == ValueKind::Float && r.size == 8));
    let texts = sources(&pe, &[ENTRY]);
    let c = &texts[0];
    let bits = [
        0,
        (-0.0f64).to_bits(),
        1.25f64.to_bits(),
        (-3.5f64).to_bits(),
        f64::INFINITY.to_bits(),
        0x7FF8000000001234,
    ];
    for opt in ["/Od", "/O2"] {
        let coff = build(&texts, 64, opt);
        let entry = coff.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for input in bits {
            let mut seed = states()[0].clone();
            seed.gp[1] = DATA;
            seed.page[..8].copy_from_slice(&input.to_le_bytes());
            let original = oracle3::witness::run_pe(&pe, ENTRY, &seed).unwrap();
            assert_eq!(original.xmm0 as u64, input);
            let compiled = oracle3::witness::run_coff(&coff, entry, &seed).unwrap();
            assert_eq!(compiled.xmm0 as u64, input, "{opt}: actual floating return\n{c}");
            assert_eq!(compiled.data, original.data);
        }
    }
}

#[test]
fn shared_memory_and_float_helpers_link_in_one_translation_unit() {
    if !has_compiler() {
        return;
    }
    let entries = [ENTRY, ENTRY + 0x40, ENTRY + 0x80, ENTRY + 0xC0];
    let mut text = Vec::new();
    for (index, &entry) in entries.iter().enumerate() {
        text.resize(index * 0x40, 0xCC);
        let mut a = CodeAssembler::new(64).unwrap();
        if index < 2 {
            a.sub(rsp, 8).unwrap();
            a.mov(dword_ptr(rsp), 0x11223344).unwrap();
            a.mov(byte_ptr(rsp + index as i32), 0xAA).unwrap();
            a.mov(eax, dword_ptr(rsp)).unwrap();
            a.add(rsp, 8).unwrap();
        } else {
            a.movsd_2(xmm0, qword_ptr(rcx + ((index - 2) * 8) as i32)).unwrap();
        }
        a.ret().unwrap();
        text.extend(a.assemble(entry).unwrap());
    }
    let pe = pe_fixture::x64().with_text(text).build();
    // This checks helper linkage, using the public untyped emitter. Inferred
    // struct names are local to each function's TypeStore, not a shared C unit.
    let (db, img) = open(&pe).unwrap();
    let mut c = String::new();
    for entry in entries {
        let f = Function::new(&db, entry);
        let query = decompile(&db, img, f);
        assert!(query.done, "{entry:#x}: {:?}", query.diagnostics);
        let h = vect_db::high(&db, img, f);
        let st = vect_db::structure(&db, img, f);
        let sig = signature(&db, img, f);
        let emitted = vect_decomp::emit_c(&h.value, &st.value, &sig.value, entry, 64, None);
        assert!(emitted.diagnostics.is_empty(), "{entry:#x}: {:?}", emitted.diagnostics);
        c.push_str(&emitted.text);
        c.push('\n');
    }
    for opt in ["/Od", "/O2"] {
        let coff =
            load_coff(&compile_opt(&c, 64, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}")))
                .unwrap();
        for (index, &entry) in entries.iter().enumerate() {
            let compiled_entry = coff.symbol(&emit_c_fn_name(entry)).unwrap();
            for input in [0, (-0.0f64).to_bits(), 1.25f64.to_bits(), 0x7FF8000000001234] {
                let mut seed = states()[0].clone();
                seed.gp[1] = DATA;
                seed.page[..8].copy_from_slice(&input.to_le_bytes());
                seed.page[8..16].copy_from_slice(&input.rotate_left(17).to_le_bytes());
                let original = oracle3::witness::run_pe(&pe, entry, &seed).unwrap();
                let compiled = oracle3::witness::run_coff(&coff, compiled_entry, &seed).unwrap();
                if index < 2 {
                    let expected = [0x112233AA, 0x1122AA44][index];
                    assert_eq!(original.rax as u32, expected);
                    assert_eq!(compiled.rax as u32, expected, "{opt}: {entry:#x}\n{c}");
                } else {
                    let expected = if index == 2 { input } else { input.rotate_left(17) };
                    assert_eq!(original.xmm0 as u64, expected);
                    assert_eq!(compiled.xmm0 as u64, expected, "{opt}: {entry:#x}\n{c}");
                }
                assert_eq!(compiled.data, original.data, "{opt}: {entry:#x}: DATA changed");
            }
        }
    }
}

/// `movdqu xmm0, [rcx]; movdqu [rdx], xmm0`: a 16-byte value that is only
/// moved is two 8-byte copies. The parameters' inferred 16-byte types have
/// no C layout (byte storage), so the upper halves address raw bytes.
#[test]
fn a_vector_copy_prints_as_two_8_byte_copies() {
    let pe = machine(|a| {
        a.movdqu(xmm0, xmmword_ptr(rcx))?;
        a.movdqu(xmmword_ptr(rdx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let (db, img) = open(&pe).unwrap();
    let c = decompile(&db, img, Function::new(&db, ENTRY));
    let text = &c.value.text;
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
        "{:?}\n{text}",
        c.diagnostics
    );
    assert!(!text.contains("__vect_unknown_"), "{text}");
    assert_eq!(text.matches("*(uint64_t *)").count(), 4, "{text}");
    assert!(text.contains("(uint8_t *)a0 + 8") && text.contains("(uint8_t *)a1 + 8"), "{text}");
}

#[test]
fn unsupported_fp_and_cpuid_have_explicit_unknown_boundaries() {
    for name in ["fp", "cpuid", "vector"] {
        let pe = machine(|a| match name {
            // An approximation whose digits the processor chooses (scalar
            // arithmetic and conversions print: `scalar_fp`).
            "fp" => {
                a.movd(xmm1, ecx)?;
                a.rcpss(xmm0, xmm1)?;
                a.movd(eax, xmm0)?;
                a.ret()
            }
            "cpuid" => {
                a.push(rbx)?;
                a.mov(eax, 1)?;
                a.xor(ecx, ecx)?;
                a.cpuid()?;
                a.pop(rbx)?;
                a.ret()
            }
            // A lane shuffle: C has no 16-byte value to hold its result (a
            // plain copy splits into 8-byte halves:
            // `a_vector_copy_prints_as_two_8_byte_copies`).
            "vector" => {
                a.movdqu(xmm0, xmmword_ptr(rcx))?;
                a.pshufd(xmm0, xmm0, 0x1b)?;
                a.movdqu(xmmword_ptr(rdx), xmm0)?;
                a.xor(eax, eax)?;
                a.ret()
            }
            _ => unreachable!(),
        });
        let (db, img) = open(&pe).unwrap();
        let c = decompile(&db, img, Function::new(&db, ENTRY));
        assert!(!c.done, "{name}: unsupported operation claimed complete\n{}", c.value.text);
        assert!(
            c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal),
            "{name}: {:?}",
            c.diagnostics
        );
        assert!(
            c.value.text.contains("__vect_unknown_"),
            "{name}: missing explicit unknown\n{}",
            c.value.text
        );
    }
}
