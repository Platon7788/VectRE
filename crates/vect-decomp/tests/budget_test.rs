use std::time::Duration;
use vect_decomp::{Budget, Diagnostic, DiagnosticKind, Exhausted, Meter, Partial, Profile};

#[test]
fn ops_budget_runs_out_exactly_at_the_limit() {
    let mut m = Meter::new(Budget {
        ops: 10,
        iterations: 1,
        egraph_nodes: 1,
        wall: Duration::from_secs(60),
    });
    assert!(m.spend_ops(10).is_ok());
    assert_eq!(m.spend_ops(1), Err(Exhausted::Ops(10)));
    assert_eq!(m.exhausted(), Some(Exhausted::Ops(10)));
}

#[test]
fn iteration_budget_counts_ticks() {
    let mut m = Meter::new(Budget {
        ops: 1,
        iterations: 2,
        egraph_nodes: 1,
        wall: Duration::from_secs(60),
    });
    assert!(m.tick().is_ok());
    assert!(m.tick().is_ok());
    assert_eq!(m.tick(), Err(Exhausted::Iterations(2)));
}

#[test]
fn profiles_are_ordered() {
    let f = Budget::for_profile(Profile::Fast);
    let d = Budget::for_profile(Profile::Default);
    let t = Budget::for_profile(Profile::Thorough);
    assert!(f.ops < d.ops && d.ops < t.ops);
    assert!(f.wall < d.wall && d.wall < t.wall);
}

#[test]
fn a_partial_result_carries_its_reason() {
    let p = Partial::partial(
        42u32,
        Diagnostic { kind: DiagnosticKind::BudgetExhausted, addr: 0x1000, message: "ops".into() },
    );
    assert!(!p.done);
    assert_eq!(p.diagnostics.len(), 1);
    assert!(Partial::complete(1u8).done);
}
