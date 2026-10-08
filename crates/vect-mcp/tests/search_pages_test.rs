//! Independent byte/string address truth over the live HTTP search adapter.
mod common;
#[path = "../../vect-db/tests/helpers/pe_fixture.rs"]
mod pe_fixture;
#[path = "../../vect-db/tests/helpers/search_fixture.rs"]
mod search_fixture;
use common::{call, open, start, text, try_call};
use rmcp::ServiceError;
use rmcp::model::ErrorCode;
use serde_json::json;

const BASE: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;
struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        let stamp =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("vect-search-pages-{}-{stamp}-{seq}.exe", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn invalid(error: ServiceError) -> String {
    match error {
        ServiceError::McpError(e) => {
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
            e.message.into_owned()
        }
        other => panic!("expected invalid params: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hex_pattern_and_instruction_pages_cover_every_address_without_repeats() {
    let mut bytes = vec![0x90; 640];
    bytes.push(0xc3);
    let file = Fixture::new(&search_fixture::image(bytes));
    let live = start().await;
    let image = open(&live, &file.0.display().to_string()).await;
    for (mode, query) in [("hex", "90"), ("pattern", "90 ??"), ("insn", "nop")] {
        let mut cursor = None;
        let mut addresses = Vec::new();
        loop {
            let out = call(
                &live,
                "search",
                json!({"image":image,"mode":mode,"query":query,
                "addr":BASE,"cursor":cursor,"limit":97}),
            )
            .await;
            assert_ne!(out.is_error, Some(true), "{}", text(&out));
            let data = out.structured_content.unwrap();
            let items = data["items"].as_array().unwrap();
            assert_eq!(data["total"].as_u64().unwrap() as usize, items.len());
            addresses.extend(items.iter().map(|i| i["addr"].as_u64().unwrap()));
            cursor = data["next_cursor"].as_str().map(str::to_owned);
            assert_eq!(data["truncated"].as_bool().unwrap(), cursor.is_some());
            if cursor.is_none() {
                break;
            }
            assert_eq!(items.len(), 97);
            assert!(addresses.len() <= 640);
        }
        assert_eq!(addresses, (BASE..BASE + 640).collect::<Vec<_>>(), "{mode}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn string_pages_and_case_whole_scope_options_reach_the_http_boundary() {
    let mut bytes = vec![0; 640 * 12 + 1];
    bytes[0] = 0xc3;
    for i in 0..640 {
        bytes[1 + i * 12..11 + i * 12].copy_from_slice(b"NeedleText");
    }
    let file = Fixture::new(&search_fixture::image(bytes));
    let live = start().await;
    let image = open(&live, &file.0.display().to_string()).await;
    let mut cursor = None;
    let mut addresses = Vec::new();
    loop {
        let out = call(
            &live,
            "search",
            json!({"image":image,"mode":"string","query":"needle",
            "cursor":cursor,"limit":101}),
        )
        .await;
        let data = out.structured_content.unwrap();
        addresses
            .extend(data["items"].as_array().unwrap().iter().map(|i| i["addr"].as_u64().unwrap()));
        cursor = data["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
        assert!(addresses.len() <= 640);
    }
    assert_eq!(addresses, (0..640).map(|i| BASE + 1 + i * 12).collect::<Vec<_>>());
    for extra in [json!({"case_sensitive":true}), json!({"whole":true}), json!({"scope":BASE})] {
        let mut args = json!({"image":image,"mode":"string","query":"needle"});
        args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let data = call(&live, "search", args).await.structured_content.unwrap();
        assert!(data["items"].as_array().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_query_options_patch_or_foreign_image_cannot_reuse_a_search_cursor() {
    let mut bytes = vec![0x90; 640];
    bytes.push(0xc3);
    let file = Fixture::new(&search_fixture::image(bytes));
    let live = start().await;
    let image = open(&live, &file.0.display().to_string()).await;
    let args = json!({"image":image,"mode":"hex","query":"90","limit":1});
    let page = call(&live, "search", args.clone()).await.structured_content.unwrap();
    let cursor = page["next_cursor"].as_str().unwrap();
    for extra in [
        json!({"query":"c3"}),
        json!({"mode":"pattern"}),
        json!({"case_sensitive":true}),
        json!({"whole":true}),
        json!({"scope":BASE}),
        json!({"addr":BASE}),
    ] {
        let mut request = args.clone();
        request["cursor"] = json!(cursor);
        request.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let error = invalid(try_call(&live, "search", request).await.unwrap_err());
        assert!(error.contains("cursor was issued"), "{error}");
    }
    for limit in [0, 10001] {
        let mut request = args.clone();
        request["limit"] = json!(limit);
        assert!(invalid(try_call(&live, "search", request).await.unwrap_err()).contains("limit"));
    }
    let other_file = Fixture::new(&search_fixture::image(vec![0x90; 641]));
    let other_image = open(&live, &other_file.0.display().to_string()).await;
    let mut foreign = args.clone();
    foreign["image"] = json!(other_image);
    foreign["cursor"] = json!(cursor);
    assert!(
        invalid(try_call(&live, "search", foreign).await.unwrap_err())
            .contains("cursor was issued")
    );
    let patch = call(&live, "patch", json!({"image":image,"addr":BASE,"hex":"c3"})).await;
    assert_ne!(patch.is_error, Some(true), "{}", text(&patch));
    let mut request = args;
    request["cursor"] = json!(cursor);
    assert!(
        invalid(try_call(&live, "search", request).await.unwrap_err()).contains("stale cursor")
    );
}
