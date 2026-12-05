//! 32-bit floating-point code through the whole pipeline: the printed C,
//! compiled by `cl` at /Od and /O2, against the machine code with the x87
//! control word Windows gives a process. The arguments are the doubles at
//! `[esp+4]` and `[esp+12]`; results leave in `eax`, so that no call in the
//! test itself has a floating-point convention.
use super::oracle3::{
    compile_opt, emit_c_fn_name, find_msvc, load_coff, run_coff, run_pe_function,
};
use super::pe_fixture;
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use vect_db::queries::Function;
use vect_db::{decompile, open};
use vect_decomp::DiagnosticKind;
use vect_vir_interp::states::states;

const ENTRY: u64 = super::ENTRY32;

const DOUBLES: [f64; 12] = [
    0.0,
    -0.0,
    1.5,
    -2.25,
    0.1,
    3.0,
    -7.0e8,
    1.0e300,
    4.9e-324,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::NAN,
];

type Code<'a> = &'a dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// `body` as C. `precise`: no digit may differ.
fn witness(name: &str, precise: bool, words: &[[u32; 4]], body: Code) {
    if find_msvc(32).is_none() {
        vect_image::test_input::missing(format_args!("x87 witness requires MSVC x86"));
        return;
    }
    let mut a = CodeAssembler::new(32).unwrap();
    body(&mut a).unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let query = decompile(&db, img, Function::new(&db, ENTRY));
    let c = &query.value.text;
    // Arithmetic is marked, and nothing but it.
    let kinds: Vec<_> = query.diagnostics.iter().map(|d| &d.kind).collect();
    let expected = [&DiagnosticKind::Precision];
    assert_eq!(kinds, expected[..usize::from(!precise)], "{name}: {:?}\n{c}", query.diagnostics);
    for opt in ["/Od", "/O2"] {
        let obj = compile_opt(c, 32, opt).unwrap_or_else(|e| panic!("{name} {opt}: {e}\n{c}"));
        let coff = load_coff(&obj).unwrap();
        let entry = coff.symbol(&emit_c_fn_name(ENTRY)).unwrap();
        for &words in words {
            let mut seed = states()[0].clone();
            for (slot, word) in [1, 2, 8, 9].into_iter().zip(words) {
                seed.gp[slot] = word.into();
            }
            let original = run_pe_function(&pe, ENTRY, 32, &seed).unwrap();
            let (compiled, _) = run_coff(&coff, entry, 32, &seed)
                .unwrap_or_else(|e| panic!("{name} {opt} {words:x?}: {e}\n{c}"));
            assert_eq!(compiled as u32, original.0 as u32, "{name} {opt} {words:x?}\n{c}");
        }
    }
}

fn pairs() -> Vec<[u32; 4]> {
    let words = |v: f64| [v.to_bits() as u32, (v.to_bits() >> 32) as u32];
    let pair = |x: f64, y: f64| [words(x), words(y)].concat().try_into().unwrap();
    DOUBLES.iter().flat_map(|&x| DOUBLES.iter().map(move |&y| pair(x, y))).collect()
}

/// `ST0` as the two halves of a double, folded into `eax`.
fn result(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.sub(esp, 8)?;
    a.fstp(qword_ptr(esp))?;
    a.pop(eax)?;
    a.pop(ecx)?;
    // Every bit counts, the sign too.
    a.rol(ecx, 1)?;
    a.add(eax, ecx)?;
    a.ret()
}

#[test]
fn x87_arithmetic_is_double_arithmetic() {
    type Operation = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let operations: [(&str, Operation); 8] = [
        ("fadd", |a| a.fadd(qword_ptr(esp + 12))),
        ("fsub", |a| a.fsub(qword_ptr(esp + 12))),
        ("fsubr", |a| a.fsubr(qword_ptr(esp + 12))),
        ("fmul", |a| a.fmul(qword_ptr(esp + 12))),
        ("fdiv", |a| a.fdiv(qword_ptr(esp + 12))),
        ("fdivr", |a| a.fdivr(qword_ptr(esp + 12))),
        ("fsubrp", |a| {
            a.fld(qword_ptr(esp + 12))?;
            a.fsubrp(st1, st0)
        }),
        ("x * y - y / x", |a| {
            a.fmul(qword_ptr(esp + 12))?;
            a.fld(qword_ptr(esp + 12))?;
            a.fdiv(qword_ptr(esp + 4))?;
            a.fsubp(st1, st0)
        }),
    ];
    for (name, operation) in operations {
        witness(name, false, &pairs(), &|a| {
            a.fld(qword_ptr(esp + 4))?;
            operation(a)?;
            result(a)
        });
    }
}

/// `fld`, `fchs` and `fabs` change no digit. A signalling NaN becomes quiet
/// where its bits can be seen.
#[test]
fn x87_moves_are_exact() {
    let mut values = pairs();
    values.push([1, 0x7FF0_0000, 0, 0]);
    witness("fld", true, &values, &|a| {
        a.fld(qword_ptr(esp + 4))?;
        result(a)
    });
    witness("fchs", true, &values, &|a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fchs()?;
        result(a)
    });
    // A `double` parameter in C: an x87 load makes the value quiet there too.
    witness("fld, arithmetic", false, &values, &|a| {
        a.fld(qword_ptr(esp + 4))?;
        a.fadd(qword_ptr(esp + 12))?;
        result(a)
    });
    let integers = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF].map(|n| [n, 0, 0, 0]);
    witness("fild", true, &integers, &|a| {
        a.fild(dword_ptr(esp + 4))?;
        result(a)
    });
}

/// `fistp` rounds as the control word says: no conversion of C does, so the
/// text names the instruction and is not complete.
#[test]
fn x87_rounding_to_an_integer_is_no_truncation() {
    let mut a = CodeAssembler::new(32).unwrap();
    a.fld(qword_ptr(esp + 4)).unwrap();
    a.push(ecx).unwrap();
    a.fistp(dword_ptr(esp)).unwrap();
    a.pop(eax).unwrap();
    a.ret().unwrap();
    let pe = pe_fixture::x86().with_text(a.assemble(ENTRY).unwrap()).build();
    let (db, img) = open(&pe).unwrap();
    let query = decompile(&db, img, Function::new(&db, ENTRY));
    let c = &query.value.text;
    assert!(!query.done && c.contains("__vect_unknown_fistp"), "{c}");
}

/// Every mask compilers test the condition codes with.
#[test]
fn x87_conditions_match_the_machine() {
    for mask in [0x01u32, 0x05, 0x40, 0x41, 0x44] {
        for parity in [false, true] {
            witness(&format!("test ah, {mask:#x}"), true, &pairs(), &|a| {
                let mut no = a.create_label();
                a.fld(qword_ptr(esp + 4))?;
                a.fcomp(qword_ptr(esp + 12))?;
                a.fnstsw(ax)?;
                a.test(ah, mask as i32)?;
                if parity {
                    a.jp(no)?
                } else {
                    a.jne(no)?
                }
                a.mov(eax, 1)?;
                a.ret()?;
                a.set_label(&mut no)?;
                a.mov(eax, 2)?;
                a.ret()
            });
        }
    }
}

/// MSVC keeps more digits than a `float` between operations of 32-bit code.
#[test]
fn x86_float_operations_round_one_by_one() {
    let floats = [0.1f32, 3.0, -7.3e8, 1.0e-30, 1.234_567_9, 16_777_217.0];
    let mut words = Vec::new();
    for x in floats {
        for y in floats {
            for z in floats {
                words.push([x.to_bits(), y.to_bits(), z.to_bits(), 0]);
            }
        }
    }
    witness("x * y + z", true, &words, &|a| {
        a.movss(xmm0, dword_ptr(esp + 4))?;
        a.mulss(xmm0, dword_ptr(esp + 8))?;
        a.addss(xmm0, dword_ptr(esp + 12))?;
        a.movd(eax, xmm0)?;
        a.ret()
    });
}
