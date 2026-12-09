use super::*;
use serde_json::json;
use vect_image::emulate::Report;
use vect_image::emulate::budget::RequestedLimits;

/// The receipt of a run that stopped at `stop` after `steps`, without its
/// diagnostics rows (tested on their own below).
fn stopped(stop: Stop, steps: u64, limits: ValidatedLimits) -> (Decision, serde_json::Value) {
    let report = Box::new(Report::sample(stop, steps));
    let decision = project(Ok(Outcome { returned: None, report }), limits);
    let mut receipt = serde_json::to_value(ReceiptOut::new(decision.clone())).unwrap();
    let rows = receipt["outcome"].as_object_mut().unwrap().remove("diagnostics");
    assert!(rows.is_some_and(|r| r.as_array().is_some_and(|a| !a.is_empty())));
    (decision, receipt)
}

fn limits() -> ValidatedLimits {
    RequestedLimits::default().validate().unwrap()
}

#[test]
fn each_observed_budget_stop_carries_exact_typed_measurements_and_no_return() {
    for (resource, kind, reason, unit) in [
        (BudgetResource::Instructions, "instructions", "instruction_limit", "instructions"),
        (BudgetResource::WallTime, "wall_time", "wall_limit", "ms"),
        (BudgetResource::Calls, "calls", "call_limit", "calls"),
        (BudgetResource::HostMemory, "host_memory", "host_memory_limit", "bytes"),
    ] {
        let stop = Stop::Budget { resource, limit: 17, spent: 13, at: 0x140001030 };
        let (decision, receipt) = stopped(stop, 4, limits());
        assert!(decision.is_budget());
        assert_eq!(
            receipt,
            json!({
                "decision": "stopped",
                "outcome": {
                    "decision": "stopped",
                    "reason": reason,
                    "steps": 4,
                    "detail": {
                        "resource": kind,
                        "used": 13,
                        "allowed": 17,
                        "unit": unit,
                        "stop_va": 0x140001030u64,
                    },
                },
            })
        );
    }
}

#[test]
fn direct_step_limit_without_a_reported_pc_does_not_invent_one() {
    let limits =
        RequestedLimits { instructions: Some(12), ..Default::default() }.validate().unwrap();
    let (_, receipt) = stopped(Stop::InstructionLimit { steps: 12 }, 12, limits);
    assert_eq!(
        receipt["outcome"]["detail"],
        json!({ "resource": "instructions", "used": 12, "allowed": 12, "unit": "instructions" })
    );
}

#[test]
fn setup_budget_refusal_has_typed_stage_and_does_not_imply_a_run() {
    let limits = RequestedLimits::default().validate().unwrap();
    for (stage, expected) in [
        ("environment_setup", "environment_setup"),
        ("call_setup", "call_setup"),
        ("ignored-internal-name", "setup"),
    ] {
        let decision = project(
            Err(Refusal::Budget {
                stage,
                resource: BudgetResource::HostMemory,
                limit: 1,
                spent: 0,
            }),
            limits,
        );
        assert!(decision.is_budget());
        let receipt = serde_json::to_value(ReceiptOut::new(decision)).unwrap();
        assert_eq!(
            receipt,
            json!({
                "decision": "refused",
                "outcome": {
                    "decision":"refused",
                    "reason": "host_memory_limit",
                    "detail": {
                        "stage":expected, "resource":"host_memory", "used":0, "allowed":1, "unit":"bytes"
                    },
                },
            })
        );
    }
}

#[test]
fn an_ordinary_stop_reports_only_its_observed_site_and_no_budget_or_return() {
    let stop = Stop::UnmappedAccess { at: 0x401000, address: 0x10, kind: "read" };
    let (decision, receipt) = stopped(stop, 3, limits());
    assert!(!decision.is_budget());
    assert_eq!(
        receipt,
        json!({
            "decision": "stopped",
            "outcome": {
                "decision": "stopped", "reason": "unmapped_access", "steps": 3,
                "detail": {"stop_va": 0x401000}
            }
        })
    );
}

/// Every row of the report reaches the receipt, in order, with its quality.
#[test]
fn the_receipt_carries_every_report_row() {
    let report = Report::sample(Stop::FastFail { code: 7, at: 0x401000 }, 20);
    let rows = report.rows();
    let decision = project(Ok(Outcome { returned: None, report: Box::new(report) }), limits());
    let receipt = serde_json::to_value(ReceiptOut::new(decision)).unwrap();
    assert_eq!(receipt["outcome"]["reason"], "fast_fail", "not folded into guest_exception");
    let out = receipt["outcome"]["diagnostics"].as_array().unwrap();
    assert_eq!(out.len(), rows.len());
    for (row, json) in rows.iter().zip(out) {
        assert_eq!(json["key"], row.key);
        assert_eq!(json["section"], row.section.name());
        assert_eq!(json["quality"], row.quality.name());
    }
    let speed = out.iter().find(|r| r["key"] == "speed.run").unwrap();
    assert_eq!((speed["value"].as_u64(), speed["unit"].as_str()), (Some(900), Some("us")));
    let limit = out.iter().find(|r| r["key"] == "limits.steps").unwrap();
    assert_eq!(limit["value"], json!({"used": 20, "limit": 1_000_000}));
}

/// Endings that the receipt once folded into `no_return` or a neighbour keep
/// their own reason.
#[test]
fn no_ending_is_folded_into_another() {
    let cases = [
        (Stop::Exited { code: 0 }, "exited"),
        (Stop::ReachedAddress { at: 1 }, "reached_address"),
        (Stop::WrittenCode { at: 1 }, "written_code"),
        (Stop::StackOutOfRange { at: 1, entry_sp: 2, requested: 3 }, "stack_out_of_range"),
        (Stop::FastFail { code: 1, at: 1 }, "fast_fail"),
        (Stop::GuestException { code: 1, at: 1, depth: 0 }, "guest_exception"),
        (
            Stop::UnboundSlot {
                iat_va: 1,
                original_target: 2,
                reason: "not_an_export",
                call_site: 3,
            },
            "unbound_import_slot",
        ),
        (Stop::Unrecognised, "unrecognised_ending"),
    ];
    for (stop, reason) in cases {
        let (_, receipt) = stopped(stop, 1, limits());
        assert_eq!(receipt["outcome"]["reason"], reason);
    }
}
