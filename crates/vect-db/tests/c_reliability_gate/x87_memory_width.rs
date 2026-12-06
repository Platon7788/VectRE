//! x87 memory widening and narrowing: native PE and the unedited emitted C.
//! This is a byte-observation witness, not a claim about x87 exception state.

use super::oracle3::{
    compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_pe_function,
};
use super::{ENTRY, ENTRY32, pe_fixture};
use iced_x86::code_asm::*;
use vect_db::queries::Function;
use vect_db::{decompile, open};
use vect_decomp::DiagnosticKind;
use vect_vir_interp::states::{DATA, State, states};

const INPUT: usize = 0x20;
const SENTINEL: usize = 0x30;
const RESULT: usize = 0x50;
const AFTER_POP: usize = 0x68;
const CONTROL: usize = 0x80;
// A finite, unique second stack entry: it is stored after the tested pop.
const BELOW_TOP: u64 = 0xc002_0000_0000_0000; // -2.25
const TIE: u64 = 0x3ff0_0000_1000_0000; // 1 + 2^-24, halfway between float 1 and its successor.

const NARROW: &[(u64, u64)] = &[
    (0, 0),
    (0x8000_0000_0000_0000, 0x8000_0000),
    (1, 0),
    (0x8000_0000_0000_0001, 0x8000_0000),
    (0x36a0_0000_0000_0000, 1), // Smallest positive float subnormal.
    (0xb6a0_0000_0000_0000, 0x8000_0001),
    (TIE - 1, 0x3f80_0000),
    (TIE, 0x3f80_0000),
    (TIE + 1, 0x3f80_0001),
    (0x3ff0_0000_3000_0000, 0x3f80_0002), // Odd lower endpoint rounds up to even.
    (0x47ef_ffff_e000_0000, 0x7f7f_ffff), // Largest finite float.
    (0x47ef_ffff_f000_0000, 0x7f80_0000), // Overflow midpoint rounds to infinity.
    (0x7ff0_0000_0000_0000, 0x7f80_0000),
    (0xfff0_0000_0000_0000, 0xff80_0000),
    (0x7ff8_2468_a000_0001, 0x7fc1_2345), // Quiet; the bottom payload bit is truncated.
    (0xfff0_2468_a000_0001, 0xffc1_2345), // Signalling; quiet bit set, sign retained.
    (0x7ff0_0000_0000_0001, 0x7fc0_0000), // Only the quiet bit survives.
];

const WIDEN: &[(u64, u64)] = &[
    (0, 0),
    (0x8000_0000, 0x8000_0000_0000_0000),
    (1, 0x36a0_0000_0000_0000),
    (0x8000_0001, 0xb6a0_0000_0000_0000),
    (0x007f_ffff, 0x380f_ffff_c000_0000),
    (0x0080_0000, 0x3810_0000_0000_0000),
    (0x3f80_0001, 0x3ff0_0000_2000_0000),
    (0x7f7f_ffff, 0x47ef_ffff_e000_0000),
    (0x7f80_0000, 0x7ff0_0000_0000_0000),
    (0xff80_0000, 0xfff0_0000_0000_0000),
    (0x7fc1_2345, 0x7ff8_2468_a000_0000),
    (0xff81_2345, 0xfff8_2468_a000_0000),
    (0x7f80_0001, 0x7ff8_0000_2000_0000),
];

fn at(bits: u32, offset: usize) -> AsmMemoryOperand {
    if bits == 32 { eax + offset as i32 } else { rax + offset as i32 }
}

fn leaf(
    bits: u32,
    body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (Vec<u8>, u64) {
    let (fixture, entry) =
        if bits == 32 { (pe_fixture::x86(), ENTRY32) } else { (pe_fixture::x64(), ENTRY) };
    let mut a = CodeAssembler::new(bits).unwrap();
    // EAX also writes the full address in x64. These leaves have no
    // floating-point arguments or returns and no imported PE data.
    a.mov(eax, DATA as u32).unwrap();
    body(&mut a).unwrap();
    a.xor(eax, eax).unwrap();
    a.ret().unwrap();
    (fixture.with_text(a.assemble(entry).unwrap()).build(), entry)
}

fn seed() -> State {
    let mut state = states().remove(0);
    // Nonzero guard bytes before, between and after stores, not just at the
    // outputs. All runs start in the oracle's masked round-to-nearest state.
    state.page.fill(0xa5);
    state.page[SENTINEL..SENTINEL + 8].copy_from_slice(&BELOW_TOP.to_le_bytes());
    state
}

fn assert_page(actual: &[u8], expected: &[u8], context: &str) {
    assert_eq!(actual.len(), expected.len(), "{context}: DATA page length");
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!("{context}: DATA+{i:#x}: got {:#04x}, expected {:#04x}", actual[i], expected[i]);
    }
}

fn exact_moves(bits: u32, narrow: bool, cases: &[(u64, u64)]) {
    let (source_width, dest_width) = if narrow { (8, 4) } else { (4, 8) };
    let name = if narrow { "FLD m64; FSTP m32" } else { "FLD m32; FSTP m64" };
    let (pe, entry) = leaf(bits, |a| {
        a.fld(qword_ptr(at(bits, SENTINEL)))?;
        if narrow {
            a.fld(qword_ptr(at(bits, INPUT)))?;
            a.fstp(dword_ptr(at(bits, RESULT)))?;
        } else {
            a.fld(dword_ptr(at(bits, INPUT)))?;
            a.fstp(qword_ptr(at(bits, RESULT)))?;
        }
        // If the previous store did not pop, or popped twice, which
        // value is written here changes. No dependence on host fenv.
        a.fstp(qword_ptr(at(bits, AFTER_POP)))
    });

    let checks: Vec<_> = cases
        .iter()
        .map(|&(input, output)| {
            let mut initial = seed();
            initial.page[INPUT..INPUT + source_width]
                .copy_from_slice(&input.to_le_bytes()[..source_width]);
            let mut expected = initial.page.clone();
            expected[RESULT..RESULT + dest_width]
                .copy_from_slice(&output.to_le_bytes()[..dest_width]);
            expected[AFTER_POP..AFTER_POP + 8].copy_from_slice(&BELOW_TOP.to_le_bytes());
            let context = format!("x{bits} {name} input={input:#x}");
            let (_, original) = run_pe_function(&pe, entry, bits, &initial)
                .unwrap_or_else(|e| panic!("native {context}: {e}"));
            // Comparison against fixed bit patterns validates the native
            // oracle as well as preventing a canonical-NaN false green.
            assert_page(&original, &expected, &format!("native {context}"));
            (context, initial, expected)
        })
        .collect();

    // Always establish the native bit witness before asserting C completeness.
    let (db, img) = open(&pe).unwrap();
    let query = decompile(&db, img, Function::new(&db, entry));
    let c = &query.value.text;
    assert!(query.done, "x{bits} {name}: {:?}\n{c}", query.diagnostics);

    if find_msvc(bits).is_none() {
        vect_image::test_input::missing(format_args!("{name} requires MSVC x{bits}"));
        return;
    }
    for opt in ["/Od", "/O2"] {
        let object =
            compile_opt(c, bits, opt).unwrap_or_else(|e| panic!("x{bits} {name} {opt}: {e}\n{c}"));
        let image = load_coff(&object).unwrap();
        let symbol = image.symbol(&emit_c_fn_name(entry)).unwrap();
        for (context, initial, expected) in &checks {
            let (_, compiled) = run_coff(&image, symbol, bits, initial)
                .unwrap_or_else(|e| panic!("compiled {context} {opt}: {e}\n{c}"));
            assert_page(&compiled, expected, &format!("compiled {context} {opt}\n{c}"));
        }
    }
}

#[test]
fn x87_m32_store_and_pop_match_native_x86() {
    exact_moves(32, true, NARROW);
}

#[test]
fn x87_m32_store_and_pop_match_native_x64() {
    exact_moves(64, true, NARROW);
}

#[test]
fn x87_m32_load_and_wide_store_match_native_x86() {
    exact_moves(32, false, WIDEN);
}

#[test]
fn x87_m32_load_and_wide_store_match_native_x64() {
    exact_moves(64, false, WIDEN);
}

#[test]
fn x87_m32_store_does_not_certify_an_extended_arithmetic_result() {
    type Op = fn(&mut CodeAssembler, AsmMemoryOperand) -> Result<(), IcedError>;
    let ops: [(&str, Op, u32); 4] = [
        ("FADD", |a, m| a.fadd(m), 0x4100_0000),
        ("FSUB", |a, m| a.fsub(m), 0x4080_0000),
        ("FMUL", |a, m| a.fmul(m), 0x4140_0000),
        ("FDIV", |a, m| a.fdiv(m), 0x4040_0000),
    ];
    for bits in [32, 64] {
        for (name, op, expected) in ops {
            let (pe, entry) = leaf(bits, |a| {
                a.fld(qword_ptr(at(bits, INPUT)))?;
                op(a, qword_ptr(at(bits, SENTINEL)))?;
                a.fstp(dword_ptr(at(bits, RESULT)))
            });
            let mut initial = seed();
            initial.page[INPUT..INPUT + 8].copy_from_slice(&6.0f64.to_bits().to_le_bytes());
            initial.page[SENTINEL..SENTINEL + 8].copy_from_slice(&2.0f64.to_bits().to_le_bytes());
            let mut page = initial.page.clone();
            page[RESULT..RESULT + 4].copy_from_slice(&expected.to_le_bytes());
            let (_, original) = run_pe_function(&pe, entry, bits, &initial).unwrap();
            assert_page(&original, &page, &format!("native x{bits} {name}"));

            // These particular operands happen to give an exact double
            // answer too. That does not make the arithmetic an exact lift.
            let (db, img) = open(&pe).unwrap();
            let query = decompile(&db, img, Function::new(&db, entry));
            assert!(
                !query.done
                    && query.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Precision),
                "x{bits} {name}: {:?}\n{}",
                query.diagnostics,
                query.value.text
            );
        }
    }
}

#[test]
fn x87_m32_store_does_not_certify_unbound_entry_st0() {
    for bits in [32, 64] {
        let (pe, entry) = leaf(bits, |a| a.fstp(dword_ptr(at(bits, RESULT))));
        // The helper seeds no ST0 input. An empty stack is not evidence
        // about the numerical value of a caller-supplied 80-bit payload.
        let (db, img) = open(&pe).unwrap();
        let query = decompile(&db, img, Function::new(&db, entry));
        assert!(!query.done, "x{bits}: {:?}\n{}", query.diagnostics, query.value.text);
    }
}

#[test]
fn x87_m32_store_with_changed_control_word_is_not_a_plain_c_cast() {
    for bits in [32, 64] {
        let (pe, entry) = leaf(bits, |a| {
            a.fldcw(word_ptr(at(bits, CONTROL)))?;
            a.fld(qword_ptr(at(bits, INPUT)))?;
            a.fstp(dword_ptr(at(bits, RESULT)))
        });
        // Keep exception masks and precision fixed. Only x87 RC changes:
        // with round-up the same halfway double must not store float 1.
        for (cw, result) in [(0x027fu16, 0x3f80_0000u32), (0x0a7f, 0x3f80_0001)] {
            let mut initial = seed();
            initial.page[CONTROL..CONTROL + 2].copy_from_slice(&cw.to_le_bytes());
            initial.page[INPUT..INPUT + 8].copy_from_slice(&TIE.to_le_bytes());
            let mut expected = initial.page.clone();
            expected[RESULT..RESULT + 4].copy_from_slice(&result.to_le_bytes());
            let (_, original) = run_pe_function(&pe, entry, bits, &initial).unwrap();
            assert_page(&original, &expected, &format!("native x{bits} CW={cw:#x}"));
        }
        let (db, img) = open(&pe).unwrap();
        let query = decompile(&db, img, Function::new(&db, entry));
        assert!(!query.done, "x{bits}: {:?}\n{}", query.diagnostics, query.value.text);
    }
}
