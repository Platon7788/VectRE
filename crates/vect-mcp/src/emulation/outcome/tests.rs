use super::*;
use serde_json::json;
use vect_image::emulate::budget::RequestedLimits;

#[test]
fn each_observed_budget_stop_carries_exact_typed_measurements_and_no_return() {
    for (resource, kind, reason, unit) in [
        (BudgetResource::Instructions, "instructions", "instruction_limit", "instructions"),
        (BudgetResource::WallTime, "wall_time", "wall_limit", "ms"),
        (BudgetResource::Calls, "calls", "call_limit", "calls"),
        (BudgetResource::HostMemory, "host_memory", "host_memory_limit", "bytes"),
    ] {
        let decision = budget_stop(resource, 13, 17, Some(0x140001030), 4);
        assert!(decision.is_budget());
        let receipt = serde_json::to_value(ReceiptOut::new(decision)).unwrap();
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
    let decision = budget_stop(BudgetResource::Instructions, 12, 12, None, 12);
    let receipt = serde_json::to_value(ReceiptOut::new(decision)).unwrap();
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
    let decision = stop_at("unmapped_access", 0x401000, 3);
    assert!(!decision.is_budget());
    let receipt = serde_json::to_value(ReceiptOut::new(decision)).unwrap();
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
