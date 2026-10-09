//! HTTP open preserves the guest/native dump distinction and explicit refusal.
mod common;
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "../../vect-image/tests/common/wow64.rs"]
mod wow64;
use common::{call, start, text, try_call};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn dump_view_mode_and_refusal_survive_the_http_adapter() {
    let live = start().await;
    for bits in [32, 64] {
        let file = minidump::DumpFile::write(&wow64::fixture(bits, bits == 32));
        let result = call(&live, "open", json!({"path": file.0.display().to_string()})).await;
        assert_ne!(result.is_error, Some(true), "{}", text(&result));
        let out = result.structured_content.unwrap();
        assert_eq!(out["bits"], bits, "{out}");
        let bytes =
            call(&live, "bytes", json!({"image": out["image"], "addr":wow64::BASE,"len":4})).await;
        assert_eq!(bytes.structured_content.unwrap()["hex"], "48ffc0c3");
    }
    let file = minidump::DumpFile::write(&wow64::fixture(64, true));
    let refused = try_call(&live, "open", json!({"path":file.0.display().to_string()})).await;
    let message = match refused {
        Err(rmcp::ServiceError::McpError(e)) => {
            assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            e.message
        }
        other => panic!("expected a format refusal: {other:?}"),
    };
    assert!(message.contains("WoW64") && message.contains("32-bit"), "{message}");
    let list = call(&live, "images", json!({})).await;
    let out = list.structured_content.unwrap();
    assert_eq!(
        out["images"].as_array().unwrap().len(),
        2,
        "refusal must not install a half-open image: {out}"
    );
}
