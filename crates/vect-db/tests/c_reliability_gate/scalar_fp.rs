//! x64 scalar SSE floating point: each instruction through the whole pipeline
//! (signature, High, C with its `double` helper), compiled by `cl` at /Od and
//! /O2 and run, against the original machine code run on the same inputs.
//! Bit patterns move between integer and vector registers (`movq`), so the
//! functions take and return integers: the float ABI is not what is tested.
use super::ENTRY;
use super::oracle3::{
    compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_pe_function,
};
use super::pe_fixture;
use iced_x86::code_asm::*;
use vect_db::queries::Function;
use vect_db::{decompile, open};
use vect_vir_interp::states::states;

/// Doubles that separate the rounding, sign, NaN and range cases.
const DOUBLES: [f64; 16] = [
    0.0,
    -0.0,
    1.5,
    -2.25,
    3.0e9,
    -2147483648.5,
    2147483647.9,
    -2147483649.0,
    9.3e18,
    -9.3e18,
    1.0e308,
    4.9e-324,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
    0.1,
];

fn witness(
    name: &str,
    body: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    inputs: &[(u64, u64)],
    ret_mask: u64,
) {
    let mut a = CodeAssembler::new(64).unwrap();
    body(&mut a).unwrap();
    let pe = pe_fixture::x64().with_text(a.assemble(ENTRY).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let query = decompile(&db, img, Function::new(&db, ENTRY));
    let c = &query.value.text;
    assert!(query.done, "{name}: {:?}\n{c}", query.diagnostics);
    assert!(c.contains("__vect_fp_") && !c.contains("__vect_unknown_"), "{name}:\n{c}");
    for opt in ["/Od", "/O2"] {
        let obj = compile_opt(c, 64, opt).unwrap_or_else(|e| panic!("{name} {opt}: {e}\n{c}"));
        let coff = load_coff(&obj).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for &(x, y) in inputs {
            let mut seed = states()[0].clone();
            seed.gp[1] = x;
            seed.gp[2] = y;
            let original = run_pe_function(&pe, ENTRY, 64, &seed)
                .unwrap_or_else(|e| panic!("{name} original ({x:#x}, {y:#x}): {e}"));
            let (compiled, _) = run_coff(&coff, entry, 64, &seed)
                .unwrap_or_else(|e| panic!("{name} {opt} ({x:#x}, {y:#x}): {e}\n{c}"));
            assert_eq!(
                compiled & ret_mask,
                original.0 & ret_mask,
                "{name} {opt} ({x:#x}, {y:#x})\n{c}"
            );
        }
    }
}

fn pairs() -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &x in &DOUBLES {
        for &y in &DOUBLES {
            out.push((x.to_bits(), y.to_bits()));
        }
    }
    out
}

fn singles() -> Vec<(u64, u64)> {
    DOUBLES.iter().map(|d| (d.to_bits(), 0)).collect()
}

#[test]
fn x64_scalar_double_arithmetic_matches_the_machine() {
    if find_msvc(64).is_none() {
        vect_image::test_input::missing(format_args!("scalar FP witness requires MSVC x64"));
        return;
    }
    type Bin = fn(&mut CodeAssembler, AsmRegisterXmm, AsmRegisterXmm) -> Result<(), IcedError>;
    let ops: [(&str, Bin); 6] = [
        ("addsd", |a, x, y| a.addsd(x, y)),
        ("subsd", |a, x, y| a.subsd(x, y)),
        ("mulsd", |a, x, y| a.mulsd(x, y)),
        ("divsd", |a, x, y| a.divsd(x, y)),
        ("minsd", |a, x, y| a.minsd(x, y)),
        ("maxsd", |a, x, y| a.maxsd(x, y)),
    ];
    for (name, op) in ops {
        witness(
            name,
            |a| {
                a.movq(xmm0, rcx)?;
                a.movq(xmm1, rdx)?;
                op(a, xmm0, xmm1)?;
                a.movq(rax, xmm0)?;
                a.ret()
            },
            &pairs(),
            u64::MAX,
        );
    }
}

#[test]
fn x64_scalar_conversions_match_the_machine() {
    if find_msvc(64).is_none() {
        vect_image::test_input::missing(format_args!("scalar FP witness requires MSVC x64"));
        return;
    }
    let ints: Vec<(u64, u64)> =
        [0u64, 1, u64::MAX, 0x7FFF_FFFF, 0x8000_0000, 1 << 53 | 1, i64::MIN as u64, 12345]
            .into_iter()
            .map(|x| (x, 0))
            .collect();
    witness(
        "cvtsi2sd r32",
        |a| {
            a.cvtsi2sd(xmm0, ecx)?;
            a.movq(rax, xmm0)?;
            a.ret()
        },
        &ints,
        u64::MAX,
    );
    witness(
        "cvtsi2sd r64",
        |a| {
            a.cvtsi2sd(xmm0, rcx)?;
            a.movq(rax, xmm0)?;
            a.ret()
        },
        &ints,
        u64::MAX,
    );
    witness(
        "int -> double -> int",
        |a| {
            a.cvtsi2sd(xmm0, ecx)?;
            a.cvttsd2si(eax, xmm0)?;
            a.ret()
        },
        &ints,
        0xFFFF_FFFF,
    );
    witness(
        "cvttsd2si r32",
        |a| {
            a.movq(xmm0, rcx)?;
            a.cvttsd2si(eax, xmm0)?;
            a.ret()
        },
        &singles(),
        0xFFFF_FFFF,
    );
    witness(
        "cvttsd2si r64",
        |a| {
            a.movq(xmm0, rcx)?;
            a.cvttsd2si(rax, xmm0)?;
            a.ret()
        },
        &singles(),
        u64::MAX,
    );
    witness(
        "cvtsd2ss",
        |a| {
            a.movq(xmm1, rcx)?;
            a.cvtsd2ss(xmm0, xmm1)?;
            a.movd(eax, xmm0)?;
            a.ret()
        },
        &singles(),
        0xFFFF_FFFF,
    );
    let floats: Vec<(u64, u64)> =
        DOUBLES.iter().map(|&d| (u64::from((d as f32).to_bits()), 0)).collect();
    witness(
        "cvtss2sd",
        |a| {
            a.movd(xmm1, ecx)?;
            a.cvtss2sd(xmm0, xmm1)?;
            a.movq(rax, xmm0)?;
            a.ret()
        },
        &floats,
        u64::MAX,
    );
    let float_pairs: Vec<(u64, u64)> =
        floats.iter().flat_map(|&(x, _)| floats.iter().map(move |&(y, _)| (x, y))).collect();
    witness(
        "mulss",
        |a| {
            a.movd(xmm0, ecx)?;
            a.movd(xmm1, edx)?;
            a.mulss(xmm0, xmm1)?;
            a.movd(eax, xmm0)?;
            a.ret()
        },
        &float_pairs,
        0xFFFF_FFFF,
    );
}

#[test]
fn x64_scalar_compares_match_the_machine() {
    if find_msvc(64).is_none() {
        vect_image::test_input::missing(format_args!("scalar FP witness requires MSVC x64"));
        return;
    }
    // All three flags as bits of `eax`: CF | PF << 1 | ZF << 2.
    type Cmp = fn(&mut CodeAssembler, AsmRegisterXmm, AsmRegisterXmm) -> Result<(), IcedError>;
    let cmps: [(&str, Cmp); 2] =
        [("ucomisd", |a, x, y| a.ucomisd(x, y)), ("comisd", |a, x, y| a.comisd(x, y))];
    for (name, cmp) in cmps {
        witness(
            name,
            |a| {
                a.xor(eax, eax)?;
                a.xor(r8d, r8d)?;
                a.xor(r9d, r9d)?;
                a.movq(xmm0, rcx)?;
                a.movq(xmm1, rdx)?;
                cmp(a, xmm0, xmm1)?;
                a.setb(al)?;
                a.setp(r8b)?;
                a.sete(r9b)?;
                a.shl(r8d, 1)?;
                a.shl(r9d, 2)?;
                a.or(eax, r8d)?;
                a.or(eax, r9d)?;
                a.ret()
            },
            &pairs(),
            0xFFFF_FFFF,
        );
    }
    // `a > b` the way compilers branch on it: `ja` (CF = 0 and ZF = 0).
    witness(
        "ucomisd ja",
        |a| {
            let mut no = a.create_label();
            a.movq(xmm0, rcx)?;
            a.movq(xmm1, rdx)?;
            a.ucomisd(xmm0, xmm1)?;
            a.jbe(no)?;
            a.mov(eax, 1)?;
            a.ret()?;
            a.set_label(&mut no)?;
            a.xor(eax, eax)?;
            a.ret()
        },
        &pairs(),
        0xFFFF_FFFF,
    );
}

/// Win64 `double` parameters arrive in `xmm0`/`xmm1`: the C declares them
/// `double` (the caller puts them in the same registers) and takes their
/// bits at entry; NaN payloads and signed zeros pass unchanged.
#[test]
fn x64_double_parameters_arrive_in_their_vector_registers() {
    if find_msvc(64).is_none() {
        vect_image::test_input::missing(format_args!("scalar FP witness requires MSVC x64"));
        return;
    }
    let mut a = CodeAssembler::new(64).unwrap();
    a.mulsd(xmm0, xmm1).unwrap();
    a.movq(rax, xmm0).unwrap();
    a.ret().unwrap();
    let pe = pe_fixture::x64().with_text(a.assemble(ENTRY).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let query = decompile(&db, img, Function::new(&db, ENTRY));
    let c = &query.value.text;
    assert!(query.done, "{:?}\n{c}", query.diagnostics);
    assert!(c.contains("double a0_f") && c.contains("double a1_f"), "{c}");
    for opt in ["/Od", "/O2"] {
        let obj = compile_opt(c, 64, opt).unwrap_or_else(|e| panic!("{opt}: {e}\n{c}"));
        let coff = load_coff(&obj).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for (x, y) in pairs() {
            let mut seed = states()[0].clone();
            seed.xmm[0] = u128::from(x) | 0xDEAD_BEEF_u128 << 64;
            seed.xmm[1] = u128::from(y);
            let original = run_pe_function(&pe, ENTRY, 64, &seed).unwrap();
            let (compiled, _) = run_coff(&coff, entry, 64, &seed)
                .unwrap_or_else(|e| panic!("{opt} ({x:#x}, {y:#x}): {e}\n{c}"));
            assert_eq!(compiled, original.0, "{opt} ({x:#x}, {y:#x})\n{c}");
        }
    }
}
