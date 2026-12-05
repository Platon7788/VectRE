//! The x87 forms the lifter calls exact, against remu64's 80-bit stack.
//!
//! Every form runs under each control word the owner's programs may run with
//! ([`CONTROL_WORDS`]), and its result is read from memory, which the oracle
//! compares whole. The programs keep to a stack that neither overflows nor
//! underflows and to masked exceptions: the model assumes both.

mod oracle;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use oracle::Oracle;

/// Precision 24, 53 and 64 bits; rounding to nearest, down and toward zero.
/// All exceptions masked. `0x027F` is what a Windows process starts with.
const CONTROL_WORDS: [u16; 7] = [0x007F, 0x027F, 0x037F, 0x047F, 0x0C7F, 0x0E7F, 0x0F7F];

fn exact(what: &str, build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) {
    for control in CONTROL_WORDS {
        Oracle::with_x87_control(32, control)
            .check(&build)
            .unwrap_or_else(|e| panic!("{what}, control word {control:#06x}: {e:?}"));
    }
}

/// Doubles an exact form must carry unchanged, and the two kinds of NaN.
const DOUBLES: [u64; 12] = [
    0x0000_0000_0000_0000, // 0
    0x8000_0000_0000_0000, // -0
    0x3FF0_0000_0000_0000, // 1
    0xBFF8_0000_0000_0000, // -1.5
    0x3FB9_9999_9999_999A, // 0.1: 53 significant bits
    0x7FEF_FFFF_FFFF_FFFF, // the greatest
    0x0000_0000_0000_0001, // the smallest denormal
    0x7FF0_0000_0000_0000, // infinity
    0xFFF0_0000_0000_0000, // -infinity
    0x7FF8_0000_0000_0000, // a quiet NaN
    0x7FF0_0000_0000_0001, // a signalling NaN
    0xFFF4_0000_DEAD_BEEF, // a negative signalling NaN with a payload
];

/// Put `bits` at `[esp + at]`.
fn double(a: &mut CodeAssembler, at: i32, bits: u64) -> Result<(), IcedError> {
    a.mov(dword_ptr(esp + at), bits as u32)?;
    a.mov(dword_ptr(esp + at + 4), (bits >> 32) as u32)
}

#[test]
fn double_moves_agree_with_the_80_bit_stack() {
    exact("fld m64; fstp m64", |a| {
        a.fld(qword_ptr(esp + 8))?;
        a.fstp(qword_ptr(esp + 16))
    });
    exact("fldz; fld1", |a| {
        a.fldz()?;
        a.fst(qword_ptr(esp))?;
        a.fld1()?;
        a.fstp(qword_ptr(esp + 8))?;
        a.fstp(qword_ptr(esp + 16))
    });
    exact("fxch", |a| {
        a.fld(qword_ptr(esp))?;
        a.fld(qword_ptr(esp + 8))?;
        a.fxch(st0, st1)?;
        a.fstp(qword_ptr(esp + 16))?;
        a.fstp(qword_ptr(esp + 24))
    });
    exact("fld st(i); fstp st(i)", |a| {
        a.fld(qword_ptr(esp))?;
        a.fld(st0)?;
        a.fld(qword_ptr(esp + 8))?;
        a.fstp(st2)?;
        a.fstp(qword_ptr(esp + 16))?;
        a.fstp(qword_ptr(esp + 24))
    });
    exact("fchs; fabs", |a| {
        a.fld(qword_ptr(esp))?;
        a.fchs()?;
        a.fstp(qword_ptr(esp + 8))?;
        a.fld(qword_ptr(esp))?;
        a.fabs()?;
        a.fstp(qword_ptr(esp + 16))
    });
}

/// `fld m64` quiets a signalling NaN; everything else passes unchanged.
#[test]
fn every_kind_of_double_survives_a_move() {
    for bits in DOUBLES {
        exact(&format!("{bits:#018x}"), |a| {
            double(a, 8, bits)?;
            a.fld(qword_ptr(esp + 8))?;
            a.fst(qword_ptr(esp + 16))?;
            a.fchs()?;
            a.fstp(qword_ptr(esp + 24))
        });
    }
}

/// Eight values fill the stack; each comes back from its own position.
#[test]
fn a_full_stack_gives_every_value_back() {
    exact("eight values", |a| {
        for k in 0..8 {
            a.fld(qword_ptr(esp + k * 8))?;
        }
        a.fxch(st0, st7)?;
        for k in 0..8 {
            a.fstp(qword_ptr(esp + 64 + k * 8))?;
        }
        Ok(())
    });
}

/// Every pair of doubles, by each way to read the result of a compare.
#[test]
fn compares_agree() {
    for (n, &x) in DOUBLES.iter().enumerate() {
        for &y in &DOUBLES[n / 2..] {
            let load = |a: &mut CodeAssembler| {
                double(a, 8, x)?;
                double(a, 16, y)?;
                a.fld(qword_ptr(esp + 16))?;
                a.fld(qword_ptr(esp + 8))
            };
            let what = format!("{x:#018x} {y:#018x}");
            exact(&format!("fcompp {what}"), |a| {
                load(a)?;
                a.fcompp()?;
                a.fnstsw(ax)?;
                a.and(eax, 0x4500)
            });
            exact(&format!("fucomip {what}"), |a| {
                load(a)?;
                a.fucomip(st0, st1)?;
                a.fstp(st0)
            });
            exact(&format!("fcomp m64; sahf {what}"), |a| {
                load(a)?;
                a.fcomp(qword_ptr(esp + 16))?;
                a.fnstsw(ax)?;
                a.fstp(st0)?;
                a.sahf()?;
                a.setb(byte_ptr(esp + 24))?;
                a.setp(byte_ptr(esp + 25))?;
                a.sete(byte_ptr(esp + 26))?;
                a.test(eax, 0)?;
                a.mov(eax, 0)
            });
        }
    }
    exact("ftst", |a| {
        a.fld(qword_ptr(esp))?;
        a.ftst()?;
        a.fnstsw(ax)?;
        a.fstp(st0)?;
        a.and(eax, 0x4500)
    });
}

#[test]
fn integers_agree() {
    for n in [0, 1, -1, 7, i32::MAX, i32::MIN, 0x1234_8765] {
        exact(&format!("fild {n}"), |a| {
            a.mov(dword_ptr(esp), n)?;
            a.fild(dword_ptr(esp))?;
            a.fstp(qword_ptr(esp + 8))?;
            a.fild(word_ptr(esp))?;
            a.fst(qword_ptr(esp + 16))?;
            a.ficomp(dword_ptr(esp))?;
            a.fnstsw(ax)?;
            a.and(eax, 0x4500)
        });
    }
    let near = [1.5f64, -1.5, 2147483647.9, -2147483648.9, 2147483648.0, 1e18, 1e19, -1e19];
    for bits in near.map(f64::to_bits).into_iter().chain(DOUBLES) {
        exact(&format!("fisttp {bits:#018x}"), |a| {
            double(a, 8, bits)?;
            a.fld(qword_ptr(esp + 8))?;
            a.fld(st0)?;
            a.fisttp(dword_ptr(esp + 16))?;
            a.fisttp(qword_ptr(esp + 24))
        });
    }
}

#[test]
fn a_float_is_widened_exactly() {
    for bits in
        [0u32, 1, 0x8000_0000, 0x3DCC_CCCD, 0x7F7F_FFFF, 0x7F80_0000, 0x7FC0_0001, 0xFFA0_0001]
    {
        exact(&format!("fld m32 {bits:#010x}"), |a| {
            a.mov(dword_ptr(esp), bits)?;
            a.fld(dword_ptr(esp))?;
            a.fst(qword_ptr(esp + 8))?;
            a.fstp(dword_ptr(esp + 16))
        });
    }
}

/// The control word of a Windows process: `double` precision.
const WINDOWS: u16 = 0x027F;

type Binary = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// Every encoding of the arithmetic, `x` in ST0 and `y` in ST1, `y` at
/// `[esp + 16]` and the rest of the stack known.
const ARITHMETIC: [(&str, Binary); 28] = [
    ("fadd m64", |a| a.fadd(qword_ptr(esp + 16))),
    ("fsub m64", |a| a.fsub(qword_ptr(esp + 16))),
    ("fsubr m64", |a| a.fsubr(qword_ptr(esp + 16))),
    ("fmul m64", |a| a.fmul(qword_ptr(esp + 16))),
    ("fdiv m64", |a| a.fdiv(qword_ptr(esp + 16))),
    ("fdivr m64", |a| a.fdivr(qword_ptr(esp + 16))),
    ("fadd m32", |a| a.fadd(dword_ptr(esp + 32))),
    ("fdivr m32", |a| a.fdivr(dword_ptr(esp + 32))),
    ("fisub m32", |a| a.fisub(dword_ptr(esp + 36))),
    ("fidivr m16", |a| a.fidivr(word_ptr(esp + 36))),
    ("fadd st0, st1", |a| a.fadd_2(st0, st1)),
    ("fsub st0, st1", |a| a.fsub_2(st0, st1)),
    ("fsubr st0, st1", |a| a.fsubr_2(st0, st1)),
    ("fmul st0, st1", |a| a.fmul_2(st0, st1)),
    ("fdiv st0, st1", |a| a.fdiv_2(st0, st1)),
    ("fdivr st0, st1", |a| a.fdivr_2(st0, st1)),
    ("fadd st1, st0", |a| a.fadd_2(st1, st0)),
    ("fsub st1, st0", |a| a.fsub_2(st1, st0)),
    ("fsubr st1, st0", |a| a.fsubr_2(st1, st0)),
    ("fmul st1, st0", |a| a.fmul_2(st1, st0)),
    ("fdiv st1, st0", |a| a.fdiv_2(st1, st0)),
    ("fdivr st1, st0", |a| a.fdivr_2(st1, st0)),
    ("faddp", |a| a.faddp(st1, st0)),
    ("fsubp", |a| a.fsubp(st1, st0)),
    ("fsubrp", |a| a.fsubrp(st1, st0)),
    ("fmulp", |a| a.fmulp(st1, st0)),
    ("fdivp", |a| a.fdivp(st1, st0)),
    ("fdivrp", |a| a.fdivrp(st1, st0)),
];

/// Under the control word Windows uses, arithmetic is that of doubles.
#[test]
fn arithmetic_agrees_in_double_precision() {
    let pairs = [(0.1, 3.0), (-7.25, 0.1), (1e100, -3.5e-20), (1.0, 3.0), (2.0, f64::INFINITY)];
    for (x, y) in pairs.map(|(x, y): (f64, f64)| (x.to_bits(), y.to_bits())) {
        for (what, op) in ARITHMETIC {
            Oracle::with_x87_control(32, WINDOWS)
                .check(|a| {
                    double(a, 8, x)?;
                    double(a, 16, y)?;
                    a.mov(dword_ptr(esp + 32), 2.5f32.to_bits())?;
                    a.mov(dword_ptr(esp + 36), 1234)?;
                    a.fld(qword_ptr(esp + 16))?;
                    a.fld(qword_ptr(esp + 16))?;
                    a.fld(qword_ptr(esp + 8))?;
                    op(a)?;
                    a.fstp(qword_ptr(esp + 40))?;
                    a.fstp(qword_ptr(esp + 48))
                })
                .unwrap_or_else(|e| panic!("{what} {x:#018x} {y:#018x}: {e:?}"));
        }
    }
    for x in [2.0f64, 0.1, 1e300, 0.0, -0.0] {
        Oracle::with_x87_control(32, WINDOWS)
            .check(|a| {
                double(a, 8, x.to_bits())?;
                a.fld(qword_ptr(esp + 8))?;
                a.fsqrt()?;
                a.fstp(qword_ptr(esp + 16))
            })
            .unwrap_or_else(|e| panic!("fsqrt {x}: {e:?}"));
    }
}

/// Elsewhere the result may have other last digits: the nodes say so
/// (`scalar_fp::rounds_by_control_word`), and printed C carries a mark.
#[test]
fn arithmetic_depends_on_the_control_word() {
    let third = |control| {
        Oracle::with_x87_control(32, control).check(|a| {
            double(a, 8, 0.1f64.to_bits())?;
            double(a, 16, 3f64.to_bits())?;
            a.fld(qword_ptr(esp + 8))?;
            a.fmul(qword_ptr(esp + 16))?;
            a.fsub(qword_ptr(esp + 8))?;
            a.fstp(qword_ptr(esp + 24))
        })
    };
    assert!(third(WINDOWS).is_ok());
    assert!(third(0x007F).is_err(), "24 bits");
    assert!(third(0x037F).is_err(), "64 bits");
}
