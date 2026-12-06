use std::sync::{Arc, Barrier};
use std::thread;

use super::{AttemptError, CallerBinding, CurrentSnapshot, OperatorPermit, Refused, Target};

// The permit treats the already-open snapshot as opaque. Neither its contents
// nor these test plans are interpreted or executed.
type Snapshot = Vec<u8>;
const TARGET: Target = Target { image_id: 7, entry: 0x401000 };
const GENERATION: u64 = 3;

fn snapshot() -> Arc<Snapshot> {
    Arc::new(b"authored PE".to_vec())
}

fn current(image: &Arc<Snapshot>, generation: u64) -> CurrentSnapshot<'_, Snapshot> {
    CurrentSnapshot { generation, image }
}

fn plan() -> Result<u32, &'static str> {
    Ok(42)
}

#[test]
fn default_disabled_even_for_an_authenticated_caller() {
    let gate = OperatorPermit::disabled();
    let caller = CallerBinding::new();
    let image = snapshot();
    assert!(matches!(
        gate.try_consume(Some(&caller), TARGET, Some(current(&image, GENERATION)), plan()),
        Err(AttemptError::Refused(Refused::Disabled))
    ));
}

#[test]
fn authentication_binding_target_and_prepared_budget_are_checked_before_spending() {
    let approved = CallerBinding::new();
    let foreign = CallerBinding::new();
    let image = snapshot();
    let selected = current(&image, GENERATION);
    let gate = OperatorPermit::authorize_at_startup(&approved, TARGET, selected);

    for (caller, target, reason) in [
        (None, TARGET, Refused::UnapprovedCaller),
        (Some(&foreign), TARGET, Refused::ForeignCaller),
        (Some(&approved), Target { image_id: 9, ..TARGET }, Refused::WrongImage),
        (Some(&approved), Target { entry: TARGET.entry + 1, ..TARGET }, Refused::WrongEntry),
    ] {
        assert!(matches!(
            gate.try_consume(caller, target, Some(selected), plan()),
            Err(AttemptError::Refused(e)) if e == reason
        ));
    }
    assert!(matches!(
        gate.try_consume(Some(&approved), TARGET, Some(selected), Err::<u32, _>("too large")),
        Err(AttemptError::InvalidOperation("too large"))
    ));

    let cloned_binding = approved.clone();
    let grant = gate.try_consume(Some(&cloned_binding), TARGET, Some(selected), plan()).unwrap();
    let (owned, target, operation, cancel) = grant.into_parts();
    assert!(Arc::ptr_eq(&owned, &image));
    assert_eq!(target, TARGET);
    assert_eq!(operation, 42);
    assert!(!cancel.is_cancelled());
    assert!(matches!(
        gate.try_consume(Some(&approved), TARGET, Some(selected), plan()),
        Err(AttemptError::Refused(Refused::AlreadyUsed))
    ));
}

#[test]
fn a_reopened_snapshot_can_never_revive_a_stale_approval() {
    let approved = CallerBinding::new();
    let origin = snapshot();
    let same_content = snapshot();
    assert_eq!(origin, same_content);
    let prior = current(&origin, GENERATION);
    for replacement in
        [None, Some(current(&same_content, GENERATION)), Some(current(&origin, GENERATION + 1))]
    {
        let gate = OperatorPermit::authorize_at_startup(&approved, TARGET, prior);
        assert!(matches!(
            gate.try_consume(Some(&approved), TARGET, replacement, plan()),
            Err(AttemptError::Refused(Refused::StaleSnapshot))
        ));
        assert!(matches!(
            gate.try_consume(Some(&approved), TARGET, Some(prior), plan()),
            Err(AttemptError::Refused(Refused::StaleSnapshot))
        ));
    }
}

#[test]
fn revoke_serializes_with_admission_and_cancels_an_issued_grant() {
    let caller = CallerBinding::new();
    let image = snapshot();
    let selected = current(&image, GENERATION);
    let blocked = OperatorPermit::authorize_at_startup(&caller, TARGET, selected);
    blocked.revoke();
    assert!(matches!(
        blocked.try_consume(Some(&caller), TARGET, Some(selected), plan()),
        Err(AttemptError::Refused(Refused::StaleSnapshot))
    ));

    let granted = OperatorPermit::authorize_at_startup(&caller, TARGET, selected);
    let (_, _, _, cancellation) =
        granted.try_consume(Some(&caller), TARGET, Some(selected), plan()).unwrap().into_parts();
    assert!(!cancellation.is_cancelled());
    granted.revoke();
    assert!(cancellation.is_cancelled());
    assert!(matches!(
        granted.try_consume(Some(&caller), TARGET, Some(selected), plan()),
        Err(AttemptError::Refused(Refused::AlreadyUsed))
    ));
}

#[test]
fn only_one_of_sixteen_concurrent_valid_attempts_receives_a_grant() {
    const CALLERS: usize = 16;
    let caller = CallerBinding::new();
    let image = snapshot();
    let current = current(&image, GENERATION);
    let gate = OperatorPermit::authorize_at_startup(&caller, TARGET, current);
    let barrier = Barrier::new(CALLERS);
    let winners = thread::scope(|scope| {
        let jobs: Vec<_> = (0..CALLERS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    match gate.try_consume(Some(&caller), TARGET, Some(current), plan()) {
                        Ok(_) => 1,
                        Err(AttemptError::Refused(Refused::AlreadyUsed)) => 0,
                        Err(error) => panic!("a valid contender was refused: {error:?}"),
                    }
                })
            })
            .collect();
        jobs.into_iter().map(|job| job.join().unwrap()).sum::<u32>()
    });
    assert_eq!(winners, 1);
}

#[test]
fn a_poisoned_gate_refuses_to_dispatch() {
    let caller = CallerBinding::new();
    let image = snapshot();
    let selected = current(&image, GENERATION);
    let gate = OperatorPermit::authorize_at_startup(&caller, TARGET, selected);
    assert!(
        std::panic::catch_unwind(|| {
            let _held = gate.phase.lock().unwrap();
            panic!("test-only poison");
        })
        .is_err()
    );
    assert!(matches!(
        gate.try_consume(Some(&caller), TARGET, Some(selected), plan()),
        Err(AttemptError::Refused(Refused::StatePoisoned))
    ));
}

#[test]
fn dropping_the_owner_withdraws_an_issued_grant() {
    let caller = CallerBinding::new();
    let image = snapshot();
    let selected = current(&image, GENERATION);
    let gate = OperatorPermit::authorize_at_startup(&caller, TARGET, selected);
    assert_eq!(Arc::strong_count(&image), 1, "unused approval must not retain the image");
    let (_, _, _, cancellation) =
        gate.try_consume(Some(&caller), TARGET, Some(selected), plan()).unwrap().into_parts();
    drop(gate);
    assert!(cancellation.is_cancelled());
}
