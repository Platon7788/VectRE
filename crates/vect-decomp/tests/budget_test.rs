use std::time::Duration;
use vect_decomp::{Budget, Diagnostic, DiagnosticKind, Exhausted, Meter, Partial, Profile};

#[test]
fn ops_budget_runs_out_exactly_at_the_limit() {
    let mut m = Meter::new(Budget {
        ops: 10,
        iterations: 1,
        egraph_nodes: 1,
        wall: Some(Duration::from_secs(60)),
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
        wall: Some(Duration::from_secs(60)),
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

/// R12: бюджет без стенных часов на время не смотрит вовсе.
///
/// Пара с одинаковыми лимитами операций различается только часами: нулевые
/// часы исчерпаны уже на первой трате, отсутствующие — не исчерпаются
/// никогда. Это и есть детерминизм мемоизированного запроса: ответ зависит
/// от входов, а не от того, насколько машина занята.
#[test]
fn a_budget_without_a_clock_never_runs_out_of_time() {
    let limits = Budget { ops: 10, iterations: 2, egraph_nodes: 1, wall: None };
    let mut timed = Meter::new(Budget { wall: Some(Duration::ZERO), ..limits });
    assert_eq!(timed.spend_ops(1), Err(Exhausted::Wall(Duration::ZERO)));

    let mut untimed = Meter::new(limits);
    assert!(untimed.spend_ops(1).is_ok());
    assert!(untimed.tick().is_ok());
    assert_eq!(untimed.exhausted(), None);
    // Лимиты по операциям и итерациям при этом остались прежними.
    assert_eq!(untimed.spend_ops(10), Err(Exhausted::Ops(10)));
}

/// Узлы e-графа: `spend_egraph(n)` сверх лимита — `Exhausted::Egraph(limit)`.
#[test]
fn spend_egraph_errors_with_the_node_limit_when_n_exceeds_it() {
    let mut m = Meter::new(Budget { ops: 10, iterations: 1, egraph_nodes: 7, wall: None });
    assert!(m.spend_egraph(7).is_ok());
    assert_eq!(m.spend_egraph(8), Err(Exhausted::Egraph(7)));
    assert_eq!(m.exhausted(), Some(Exhausted::Egraph(7)));
}

/// Детерминированный бюджет — те же лимиты профиля, но без часов.
#[test]
fn the_deterministic_budget_keeps_every_limit_but_the_clock() {
    for p in [Profile::Fast, Profile::Default, Profile::Thorough] {
        let timed = Budget::for_profile(p);
        let d = Budget::deterministic(p);
        assert_eq!(d.wall, None);
        assert_eq!(Budget { wall: timed.wall, ..d }, timed);
    }
}
