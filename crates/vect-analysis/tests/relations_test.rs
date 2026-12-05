//! A condition over the flags of a floating-point compare becomes a relation
//! of the compared values, and stays true to the flags (oracle 2).

mod oracle2;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use oracle2::{Agreement, Oracle2};
use vect_analysis::run_passes;
use vect_ir::{OpCode, SsaFunc};
use vect_lift::x86::scalar_fp::{FpOp, Outcomes, scalar_fp};

type Jump = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;

const LESS: Outcomes = Outcomes::LESS;
const EQUAL: Outcomes = Outcomes::EQUAL;
const GREATER: Outcomes = Outcomes::GREATER;
const UNORDERED: Outcomes = Outcomes::UNORDERED;

/// The unsigned jumps and the outcomes of `ucomisd` that take them.
const JUMPS: [(&str, Jump, Outcomes); 8] = [
    ("jb", |a, l| a.jb(l), LESS.or(UNORDERED)),
    ("jae", |a, l| a.jae(l), EQUAL.or(GREATER)),
    ("je", |a, l| a.je(l), EQUAL.or(UNORDERED)),
    ("jne", |a, l| a.jne(l), LESS.or(GREATER)),
    ("jbe", |a, l| a.jbe(l), LESS.or(EQUAL).or(UNORDERED)),
    ("ja", |a, l| a.ja(l), GREATER),
    ("jp", |a, l| a.jp(l), UNORDERED),
    ("jnp", |a, l| a.jnp(l), LESS.or(EQUAL).or(GREATER)),
];

/// What the passed function asks about its compare.
fn asked(ssa: &SsaFunc) -> Vec<Outcomes> {
    let of = |code| match code {
        OpCode::Intrinsic(id) => match scalar_fp(id)? {
            FpOp::Compare { .. } => panic!("a compare is left"),
            FpOp::Relation { outcomes, .. } => Some(outcomes),
            _ => None,
        },
        _ => None,
    };
    ssa.blocks.iter().flat_map(|b| &b.ops).filter_map(|op| of(op.code)).collect()
}

/// The operands of [`JUMPS`]' compare: every pair of outcomes.
const PAIRS: [(f64, f64); 4] = [(1.0, 2.0), (2.0, 2.0), (3.0, 2.0), (f64::NAN, 2.0)];

#[test]
fn every_jump_after_a_compare_is_one_relation() {
    for (name, jump, outcomes) in JUMPS {
        for (x, y) in PAIRS {
            let mut ssa = None;
            let agreements = Oracle2::new(64).check(
                |a| {
                    let mut taken = a.create_label();
                    a.mov(rax, x.to_bits())?;
                    a.movq(xmm0, rax)?;
                    a.mov(rax, y.to_bits())?;
                    a.movq(xmm1, rax)?;
                    a.ucomisd(xmm0, xmm1)?;
                    jump(a, taken)?;
                    a.mov(rdx, 1i64)?;
                    a.ret()?;
                    a.set_label(&mut taken)?;
                    a.mov(rdx, 2i64)?;
                    a.ret()
                },
                |f| {
                    run_passes(f);
                    ssa = Some(f.clone());
                },
            );
            let agreements = agreements.unwrap_or_else(|d| panic!("{name} {x} {y}: {d}"));
            assert!(agreements.iter().all(|a| matches!(a, Agreement::Same(_))), "{name}");
            let asked = asked(&ssa.unwrap());
            assert!(
                asked.contains(&outcomes) || asked.contains(&outcomes.others()),
                "{name}: {asked:?}"
            );
        }
    }
}

/// `test ah, 5; jp` after `fcom; fnstsw ax`: the parity of two flags is one
/// outcome.
#[test]
fn a_parity_of_flags_is_a_relation() {
    let mut ssa = None;
    let result = Oracle2::new(64).check(
        |a| {
            a.ucomisd(xmm0, xmm1)?;
            a.setb(al)?;
            a.setp(cl)?;
            a.xor(al, cl)?;
            a.setnz(dl)?;
            a.ret()
        },
        |f| {
            run_passes(f);
            ssa = Some(f.clone());
        },
    );
    assert!(result.is_ok());
    assert!(asked(&ssa.unwrap()).contains(&LESS));
}

/// 32-bit code without `fucomi` compares SSE numbers this way.
#[test]
fn the_flags_in_ah_are_a_relation() {
    let mut ssa = None;
    let agreements = Oracle2::new(32).check(
        |a| {
            let mut equal = a.create_label();
            a.movsd_2(xmm0, qword_ptr(esp - 8))?;
            a.ucomisd(xmm0, qword_ptr(esp - 16))?;
            a.lahf()?;
            a.test(ah, 0x44)?;
            a.jnp(equal)?;
            a.mov(eax, 1)?;
            a.ret()?;
            a.set_label(&mut equal)?;
            a.mov(eax, 2)?;
            a.ret()
        },
        |f| {
            run_passes(f);
            ssa = Some(f.clone());
        },
    );
    assert!(agreements.unwrap().iter().all(|a| matches!(a, Agreement::Same(_))));
    assert_eq!(asked(&ssa.unwrap()), [EQUAL]);
}

/// `x != y` of a compiler: a jump for a NaN and one for a difference.
#[test]
fn two_jumps_to_one_place_are_one_branch() {
    for (x, y) in PAIRS {
        for equal in [false, true] {
            let mut ssa = None;
            let result = Oracle2::new(64).check(
                |a| {
                    let (mut differ, mut same) = (a.create_label(), a.create_label());
                    a.mov(rax, x.to_bits())?;
                    a.movq(xmm0, rax)?;
                    a.mov(rax, y.to_bits())?;
                    a.movq(xmm1, rax)?;
                    a.ucomisd(xmm0, xmm1)?;
                    a.jp(differ)?;
                    if equal { a.je(same) } else { a.jne(differ) }?;
                    if !equal {
                        a.set_label(&mut same)?;
                        a.mov(rdx, 1i64)?;
                        a.ret()?;
                    }
                    a.set_label(&mut differ)?;
                    a.mov(rdx, 2i64)?;
                    a.ret()?;
                    if equal {
                        a.set_label(&mut same)?;
                        a.mov(rdx, 1i64)?;
                        a.ret()?;
                    }
                    Ok(())
                },
                |f| {
                    run_passes(f);
                    f.validate().unwrap();
                    ssa = Some(f.clone());
                },
            );
            let agreements = result.unwrap_or_else(|d| panic!("{x} {y} {equal}: {d}"));
            assert!(agreements.iter().all(|a| matches!(a, Agreement::Same(_))));
            let ssa = ssa.unwrap();
            let branches =
                ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| op.code == OpCode::CBranch);
            assert_eq!(branches.count(), 1);
            assert_eq!(asked(&ssa), [LESS.or(GREATER).or(UNORDERED)]);
        }
    }
}

/// The machine makes two jumps where SSA makes one; both still run out of
/// fuel at one place.
#[test]
fn an_endless_loop_with_a_joined_branch_agrees() {
    for (x, y) in PAIRS {
        let result = Oracle2::new(64).check(
            |a| {
                let (mut head, mut differ) = (a.create_label(), a.create_label());
                a.mov(rax, x.to_bits())?;
                a.movq(xmm0, rax)?;
                a.mov(rax, y.to_bits())?;
                a.movq(xmm1, rax)?;
                a.set_label(&mut head)?;
                a.inc(rcx)?;
                a.ucomisd(xmm0, xmm1)?;
                a.jp(differ)?;
                a.jne(differ)?;
                a.inc(rdx)?;
                a.set_label(&mut differ)?;
                a.inc(r8)?;
                a.jmp(head)
            },
            |f| drop(run_passes(f)),
        );
        let agreements = result.unwrap_or_else(|d| panic!("{x} {y}: {d}"));
        let fuel = |a: &Agreement| matches!(a, Agreement::SameError(e) if e.contains("fuel"));
        assert!(agreements.iter().all(fuel));
    }
}
