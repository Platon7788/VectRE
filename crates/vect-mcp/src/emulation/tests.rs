use super::*;
use vect_image::emulate::budget::RequestedLimits;
use vect_image::emulate::{Argument, BufferPreview, Report, Returned, Stop};

fn input() -> (Request, ValidatedLimits) {
    let limits =
        RequestedLimits { instructions: Some(50), wall_ms: Some(250), ..Default::default() }
            .validate()
            .unwrap();
    (
        Request {
            entry: 0x401000,
            abi: None,
            args: vec![Argument::Buffer(b"private-input".to_vec())],
            steps: limits.instructions(),
        },
        limits,
    )
}

fn returned() -> Result<Outcome, Refusal> {
    Ok(Outcome {
        returned: Some(Returned {
            register: "eax",
            value: 42,
            buffers: vec![BufferPreview { argument: 1, len: 512, bytes: vec![0xAA; 512] }],
        }),
        report: Box::new(Report::sample(Stop::Returned, 2)),
    })
}

#[test]
fn terminal_receipts_require_one_local_approval_and_never_accept_another_result() {
    let (request, limits) = input();
    let proposal = EmulationProposal::new(request, limits, "agent:owner".into());
    assert!(proposal.is_pending());
    assert!(!proposal.complete(returned()), "no completion before approval");
    assert!(proposal.mark_running());
    assert!(!proposal.mark_running(), "the proposal is single-use");
    assert!(!proposal.expire(), "running work retains the slot until a receipt");
    assert!(proposal.complete(returned()));
    assert!(!proposal.complete(Err(Refusal::Emulator)));
    let json = serde_json::to_value(proposal.decision()).unwrap();
    assert_eq!(json["decision"], "returned");
    assert_eq!(json["value"], "0x2a");
    assert_eq!(json["buffers"][0]["hex"].as_str().unwrap().len(), 256 * 2);
    assert_eq!(json["buffers"][0]["len"], 512);

    let text = format!("{proposal:?}");
    assert!(!text.contains("private-input") && !text.contains("401000") && !text.contains("0x2a"));
}

#[test]
fn expired_or_declined_proposals_cannot_be_approved() {
    let (request, limits) = input();
    let mut expired = EmulationProposal::new(request.clone(), limits, "agent:owner".into());
    expired.expires_at = Instant::now();
    assert!(!expired.mark_running());
    assert!(matches!(expired.decision(), Some(Decision::Expired)));
    let declined = EmulationProposal::new(request, limits, "agent:owner".into());
    assert!(declined.decline());
    assert!(!declined.mark_running());
    assert!(!declined.complete(returned()));
    assert!(matches!(declined.decision(), Some(Decision::Declined)));
}

#[test]
fn one_pending_or_running_proposal_and_a_caller_bound_previous_receipt() {
    let (request, limits) = input();
    let principal = Principal::Bridge;
    let mut book = Proposals::default();
    let (token, old) =
        book.add(principal.clone(), request.clone(), limits, "agent:owner".into()).unwrap();
    assert_eq!(token.len(), 32);
    assert!(book.get(&Principal::SharedToken, &token).is_none());
    assert!(book.get(&principal, "public-label-is-not-a-ticket").is_none());
    assert!(book.add(principal.clone(), request.clone(), limits, String::new()).is_none());
    assert!(old.mark_running());
    assert!(book.add(principal.clone(), request.clone(), limits, String::new()).is_none());
    assert!(old.complete(Err(Refusal::EnvironmentSetup)));
    let (next, _) = book.add(principal.clone(), request, limits, String::new()).unwrap();
    assert_ne!(token, next);
    assert!(matches!(book.get(&principal, &next), Some(Decision::Pending)));
    let json = serde_json::to_value(book.get(&principal, &token)).unwrap();
    assert_eq!(json["decision"], "refused");
    assert!(json.get("register").is_none());
    assert!(json.get("buffers").is_none());
    *old.phase() = Phase::Finished(Decision::Cancelled, Instant::now() - RECEIPT_TTL);
    assert!(book.get(&principal, &token).is_none(), "elapsed receipt is removed");
}
