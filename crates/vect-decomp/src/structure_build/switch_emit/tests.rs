//! Exit-copy policy may not move an ambient break/continue to another context.
use super::*;

#[test]
fn internally_bound_loop_and_switch_exits_do_not_escape_the_tail() {
    for terminal in [Region::Break, Region::Continue] {
        let mut st = Structured::empty();
        let inner = st.intern(terminal);
        for loop_region in [
            Region::While { cond: ExprId(0), body: inner },
            Region::DoWhile { cond: ExprId(0), body: inner },
            Region::For { init: None, cond: ExprId(0), step: None, body: inner },
        ] {
            let loop_body = st.intern(loop_region);
            let ret = st.intern(Region::Return { val: None });
            let tail = st.intern(Region::Seq(vec![loop_body, ret]));
            assert!(function_exit(&st, tail, &mut Vec::new()), "inner loop owns its exits");
        }
    }
    for (terminal, allowed) in [(Region::Break, true), (Region::Continue, false)] {
        let mut st = Structured::empty();
        let inner = st.intern(terminal);
        let switch = st.intern(Region::Switch {
            val: ExprId(0),
            cases: vec![(SwitchArm::Dense(0), inner)],
            default: Some(inner),
            dispatch: None,
        });
        let ret = st.intern(Region::Return { val: None });
        let tail = st.intern(Region::Seq(vec![switch, ret]));
        assert_eq!(function_exit(&st, tail, &mut Vec::new()), allowed);
    }
    let mut st = Structured::empty();
    let opaque = st.intern(Region::Opaque { blocks: vec![], reason: DiagnosticKind::Refusal });
    let loop_body = st.intern(Region::While { cond: ExprId(0), body: opaque });
    let ret = st.intern(Region::Return { val: None });
    let tail = st.intern(Region::Seq(vec![loop_body, ret]));
    assert!(
        !function_exit(&st, tail, &mut Vec::new()),
        "inner control cannot bind unknown effects"
    );
}

#[test]
fn an_earlier_conditional_loop_exit_is_not_hidden_by_a_final_return() {
    for terminal in [Region::Break, Region::Continue] {
        let mut st = Structured::empty();
        let contextual = st.intern(terminal);
        let fall = st.intern(Region::Seq(vec![]));
        let branch = st.intern(Region::If { cond: ExprId(0), then: contextual, els: Some(fall) });
        let ret = st.intern(Region::Return { val: None });
        let body = st.intern(Region::Seq(vec![branch, ret]));
        let mut proofs = Vec::new();
        assert!(
            !function_exit(&st, body, &mut proofs),
            "a conditional loop exit needs its enclosing context"
        );
        assert!(function_exit(&st, ret, &mut proofs));
    }
}

#[test]
fn many_shared_exit_checks_reuse_proofs_as_the_arena_grows() {
    let mut st = Structured::empty();
    let ret = st.intern(Region::Return { val: None });
    let mut proofs = Vec::new();
    for _ in 0..50_000 {
        let root = st.intern(Region::Seq(vec![ret]));
        assert!(function_exit(&st, root, &mut proofs));
        assert!(function_exit(&st, ret, &mut proofs));
        assert_eq!(proofs.len(), st.regions.len());
    }
    let stop = st.intern(Region::Break);
    let conditional = st.intern(Region::If { cond: ExprId(0), then: stop, els: Some(ret) });
    let root = st.intern(Region::Seq(vec![conditional, ret]));
    assert!(!function_exit(&st, root, &mut proofs));
    assert!(function_exit(&st, ret, &mut proofs));
}
