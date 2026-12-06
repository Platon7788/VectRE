//! Draft acceptance only: fixtures never execute natively or open network sockets.

#[path = "../../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use serde_json::json;

use super::*;

fn approved() -> ApprovedStdio {
    // Win64: mov eax,ecx; add eax,edx; ret.
    let bytes = pe_fixture::x64().with_text(vec![0x8b, 0xc1, 0x03, 0xc2, 0xc3]).build();
    let image = Image::open_bytes(&bytes).unwrap();
    let entry = image.base() + u64::from(pe_fixture::TEXT_RVA);
    ApprovedStdio::new(image, entry, CancellationToken::new()).unwrap()
}

fn arithmetic_input() -> OnceInput {
    serde_json::from_value(json!({"args": [
        {"kind": "word", "value": "19"}, {"kind": "word", "value": "23"}
    ]}))
    .unwrap()
}

#[test]
fn only_the_distinct_approved_handler_has_the_route_and_no_target_fields() {
    let ordinary = crate::VectServer::new(Arc::new(crate::Workspace::with_working_set(
        vect_db::INTERACTIVE_WORKING_SET,
    )));
    assert!(!ordinary.tool_router.list_all().iter().any(|tool| tool.name == "emulate_once"));
    let handler = approved();
    let tools = handler.tool_router.list_all();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "emulate_once");
    for bad in [json!({"addr": 0}), json!({"path": "anything.exe"}), json!({"image": "img1"})] {
        assert!(serde_json::from_value::<OnceInput>(bad).is_err());
    }
}

#[tokio::test]
async fn bad_budget_does_not_spend_but_a_real_return_does() {
    let handler = approved();
    let invalid = serde_json::from_value(json!({"budget": {"instructions": 0}})).unwrap();
    assert!(handler.dispatch_once(invalid, CancellationToken::new()).await.is_err());
    let returned =
        handler.dispatch_once(arithmetic_input(), CancellationToken::new()).await.unwrap();
    let result = returned.structured_content.unwrap();
    assert_eq!(result["decision"], "returned");
    assert_eq!(result["outcome"]["value"], "0x2a");
    assert!(handler.dispatch_once(arithmetic_input(), CancellationToken::new()).await.is_err());
}

#[tokio::test]
async fn a_real_instruction_stop_has_no_return_and_does_not_restore_the_permit() {
    let handler = approved();
    let interrupted = serde_json::from_value(json!({
        "args": [{"kind": "word", "value": "19"}, {"kind": "word", "value": "23"}],
        "budget": {"instructions": 2}
    }))
    .unwrap();
    let response = handler.dispatch_once(interrupted, CancellationToken::new()).await.unwrap();
    let result = response.structured_content.unwrap();
    assert_eq!(result["decision"], "stopped");
    for name in ["register", "value", "buffers"] {
        assert!(result["outcome"].get(name).is_none());
    }
    assert!(handler.dispatch_once(arithmetic_input(), CancellationToken::new()).await.is_err());
}
