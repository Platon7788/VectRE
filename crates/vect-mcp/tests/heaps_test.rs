//! F17 (rdex K1): `heaps` через живой сервер — PE-файл отказ «не дамп»,
//! дамп обойдён (отказы rdex кодом и фразой), `addr` — место адреса,
//! списки `heaps` / `blocks` страницами с курсором, привязанным к запросу.
//! Тот же код у GUI-хоста (`gui_mirror_test` сверяет ответы хостов).

mod common;
#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "../../vect-db/tests/helpers/pe_fixture.rs"]
mod pe_fixture;

use common::{call, open, start, text, try_call};
use rmcp::ServiceError;
use rmcp::model::ErrorCode;
use serde_json::json;

/// Дамп без нитей: rdex не находит окружения процесса ни в одном мире.
fn bare_dump() -> minidump::DumpFile {
    let base = 0x7FF6_0000_0000u64;
    let page = vec![0u8; 0x1000];
    minidump::DumpFile::write(&minidump::minidump_with_modules(
        &[(base, &page)],
        &[(base, 0x1000, r"C:\app.exe")],
    ))
}

fn invalid_params(e: ServiceError) -> String {
    match e {
        ServiceError::McpError(e) => {
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{e:?}");
            e.message.into_owned()
        }
        other => panic!("not a tool error: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pe_file_is_refused_as_not_a_dump() {
    let live = start().await;
    let file = std::env::temp_dir().join(format!("vect-mcp-heaps-{}.exe", std::process::id()));
    std::fs::write(&file, pe_fixture::x64().build()).unwrap();
    let image = open(&live, &file.display().to_string()).await;
    let _ = std::fs::remove_file(&file);
    let got = call(&live, "heaps", json!({ "image": image })).await;
    assert_eq!(got.is_error, Some(true), "{}", text(&got));
    assert!(text(&got).contains("is not a minidump"), "{}", text(&got));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dump_is_walked_and_its_refusals_carry_rdex_codes() {
    let dump = bare_dump();
    let live = start().await;
    let image = open(&live, &dump.0.display().to_string()).await;

    let got = call(&live, "heaps", json!({ "image": image })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let s = got.structured_content.clone().unwrap();
    assert_eq!(s["heap_count"], 0, "{s}");
    assert_eq!(s["block_count"], 0);
    assert_eq!(s["list"], "heaps");
    assert_eq!(s["total"], 0);
    assert_eq!(s["heaps"], json!([]));
    assert_eq!(s["place"], json!(null));
    let refusals = s["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 2, "one per world: {s}");
    for (r, width) in refusals.iter().zip([32, 64]) {
        assert_eq!(r["width"], width, "{r}");
        assert_eq!(r["code"], "PE0158", "{r}");
        assert!(r["sentence"].as_str().unwrap().contains("TEB or PEB"), "{r}");
    }
    let t = text(&got);
    assert!(t.contains(": 0 heap(s), 0 block(s)\n"), "{t}");
    assert!(t.contains("refused 64-bit world: PE0158: "), "{t}");

    // Адрес — его место; без `list` списка нет.
    let addr = 0x7FF6_0000_0010u64;
    let s = call(&live, "heaps", json!({ "image": image, "addr": addr }))
        .await
        .structured_content
        .unwrap();
    assert_eq!(s["place"], json!({ "addr": addr, "kind": "outside" }), "{s}");
    assert_eq!(s["list"], "none");

    // Блоки — список, пустой; повтор обхода — тот же ответ (memo).
    let s = call(&live, "heaps", json!({ "image": image, "list": "blocks", "limit": 1 }))
        .await
        .structured_content
        .unwrap();
    assert_eq!((s["list"].clone(), s["total"].clone()), (json!("blocks"), json!(0)), "{s}");
    assert_eq!(s["next_cursor"], json!(null));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_paging_arguments_are_invalid_params() {
    let dump = bare_dump();
    let live = start().await;
    let image = open(&live, &dump.0.display().to_string()).await;
    let bad = |args: serde_json::Value| {
        let live = &live;
        async move { invalid_params(try_call(live, "heaps", args).await.unwrap_err()) }
    };
    let msg = bad(json!({ "image": image, "limit": 0 })).await;
    assert!(msg.contains("at least 1"), "{msg}");
    let msg = bad(json!({ "image": image, "list": "none", "cursor": "x" })).await;
    assert!(msg.contains("a cursor needs a list"), "{msg}");
    // Курсор другого запроса — отказ с тем, для чего он выдан: `strings`
    // того же образа и список куч для списка блоков.
    for (issued, list) in
        [(format!("strings/{image}"), "heaps"), (format!("heaps/{image}/heaps"), "blocks")]
    {
        let foreign = vect_mcp::tools::cursor::Cursor::at(&issued, 1, 0).encode();
        let msg = bad(json!({ "image": image, "list": list, "cursor": foreign })).await;
        assert!(
            msg.contains(&format!("issued for {issued}, not for heaps/{image}/{list}")),
            "{msg}"
        );
    }
    let msg = bad(json!({ "image": image, "list": "blocks", "cursor": "%%" })).await;
    assert!(msg.contains("bad cursor"), "{msg}");
}
