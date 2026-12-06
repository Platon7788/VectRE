//! Negative controls for actual writes in the VIR produced by the lift oracle.

mod oracle;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use oracle::mutation::LiftMutation;
use oracle::state::{AF, OF, RESERVED, State, states};
use oracle::{Oracle, OracleError};

fn assert_mutation(
    st: &State,
    mutation: LiftMutation,
    build: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
    target: &str,
    emulated: u128,
    lifted: u128,
) {
    let mut oracle = Oracle::new(64);
    oracle.check_on_state(st, &build).expect("the pristine lift must agree on this exact state");
    let comparison = oracle.check_against_wrong_lift_on_state(st, mutation, build);
    match comparison {
        Err(OracleError::Diverged(d)) => {
            assert_eq!(
                (d.what.as_str(), d.state, d.emulated, d.lifted),
                (target, 0, emulated, lifted)
            );
            println!("MUT-1: {d}");
        }
        other => panic!("expected a divergence on {target}, got {other:?}"),
    }
}

#[test]
fn add_mutant_cannot_keep_stale_auxiliary_carry() {
    let mut st = states().remove(0);
    st.gp[1] = 1;

    st.gp[0] = 0x0f;
    st.flags = RESERVED; // 0xf + 1 must set AF.
    assert_mutation(&st, LiftMutation::AddWithoutAf, |a| a.add(rax, rcx), "AF", 1, 0);

    st.gp[0] = 0x20;
    st.flags = RESERVED | AF; // 0x20 + 1 must clear an initially-set AF.
    assert_mutation(&st, LiftMutation::AddWithoutAf, |a| a.add(rax, rcx), "AF", 0, 1);
}

#[test]
fn rcl_cl_one_mutant_cannot_leave_overflow_unwritten() {
    let mut st = states().remove(0);
    st.gp[1] = 1;
    st.gp[2] = 0;
    let build = |a: &mut CodeAssembler| {
        a.rcl(eax, cl)?;
        // The general static mask cannot assume CL=1. Here CL is pinned and
        // SETO makes the defined OF visible through the ordinary DL compare.
        a.seto(dl)
    };

    st.gp[0] = 0x8000_0000;
    st.flags = RESERVED; // result sign 0 xor carry 1 must set OF.
    assert_mutation(&st, LiftMutation::RclWithoutOf, build, "rdx", 1, 0);

    st.gp[0] = 0xc000_0000;
    st.flags = RESERVED | OF; // result sign 1 xor carry 1 must clear OF.
    assert_mutation(&st, LiftMutation::RclWithoutOf, build, "rdx", 0, 1);
}

#[test]
fn rcl_mutation_rejects_a_different_count_or_observer() {
    let mut oracle = Oracle::new(64);
    let mut st = states().remove(0);
    for (count, observer) in [(0, dl), (1, bl)] {
        st.gp[1] = count;
        let result =
            oracle.check_against_wrong_lift_on_state(&st, LiftMutation::RclWithoutOf, |a| {
                a.rcl(eax, cl)?;
                a.seto(observer)
            });
        assert!(
            matches!(&result, Err(OracleError::Interpret(text)) if text.ends_with("unexpected fixture or CL value")),
            "the exact RCL witness was not enforced: {result:?}"
        );
    }
}

#[test]
fn r32_destination_mutant_cannot_keep_the_old_upper_half() {
    let mut st = states().remove(0);
    st.gp[0] = 0x1122_3344_5566_7788;
    st.gp[1] = 0xfedc_ba98_89ab_cdef;
    assert_mutation(
        &st,
        LiftMutation::MovWithoutUpperClear,
        |a| a.mov(eax, ecx),
        "rax",
        0x89ab_cdef,
        0x1122_3344_89ab_cdef,
    );
}
