//! Инструменты каркаса через живой сервер: `open`/`close`/`images`, список
//! инструментов, ошибки как `invalid_params`.

mod common;

use rmcp::ServiceError;
use rmcp::model::ErrorCode;

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<&'static str> {
    std::path::Path::new(NOTEPAD).exists().then_some(NOTEPAD).or_else(|| {
        eprintln!("skipping {NOTEPAD}: not present on this host");
        None
    })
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
async fn the_server_lists_its_four_tools_each_with_an_output_schema() {
    let live = common::start().await;
    let tools = live.client.list_all_tools().await.unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(names, ["close", "functions", "images", "open"]);
    for t in &tools {
        assert!(t.output_schema.is_some(), "{} has no output schema", t.name);
        assert!(t.description.as_deref().is_some_and(|d| !d.is_empty()), "{}", t.name);
    }
    let info = live.client.peer_info().expect("server info");
    assert!(info.instructions.as_deref().is_some_and(|i| i.starts_with("VectRE")));
}

#[tokio::test(flavor = "multi_thread")]
async fn open_images_close_round_trip() {
    let Some(path) = notepad() else { return };
    let live = common::start().await;

    let empty = common::call(&live, "images", serde_json::json!({})).await;
    assert_eq!(common::text(&empty), "no images open\n");
    assert_eq!(empty.structured_content.unwrap()["images"].as_array().unwrap().len(), 0);

    let opened = common::call(&live, "open", serde_json::json!({ "path": path })).await;
    let o = opened.structured_content.clone().unwrap();
    assert_eq!(o["image"], "img1");
    assert_eq!(o["path"], path);
    assert_eq!(o["bits"], 64);
    assert!(o["base"].as_u64().unwrap() > 0);
    assert!(o["entry"].as_u64().unwrap() > o["base"].as_u64().unwrap());
    let sections = o["sections"].as_array().unwrap();
    assert!(sections.iter().any(|s| s["name"] == ".text" && s["executable"] == true));
    let text = common::text(&opened);
    assert!(text.starts_with(&format!("img1: {path}: 64-bit, base ")), "{text}");
    assert!(text.ends_with(&format!("{} sections", sections.len())), "{text}");

    // Тот же путь — тот же идентификатор.
    assert_eq!(common::open(&live, path).await, "img1");

    let listed = common::call(&live, "images", serde_json::json!({})).await;
    assert_eq!(common::text(&listed), format!("img1: {path}: 64-bit, 0 patches\n"));
    let l = listed.structured_content.unwrap();
    assert_eq!(l["images"][0]["image"], "img1");
    assert_eq!(l["images"][0]["patches"], 0);

    let closed = common::call(&live, "close", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(common::text(&closed), "closed img1");
    assert_eq!(closed.structured_content.unwrap(), serde_json::json!({}));

    let again = common::try_call(&live, "close", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(invalid_params(again.unwrap_err()), "no such image: img1");
    let gone = common::try_call(&live, "functions", serde_json::json!({ "image": "img1" })).await;
    assert_eq!(invalid_params(gone.unwrap_err()), "no such image: img1");

    // Заново открытый — под новым номером, сервер жив.
    assert_eq!(common::open(&live, path).await, "img2");
}

#[tokio::test(flavor = "multi_thread")]
async fn opening_what_is_not_a_pe_is_invalid_params_with_the_kernel_text() {
    let live = common::start().await;
    let missing = r"C:\definitely\not\here.exe";
    let e = common::try_call(&live, "open", serde_json::json!({ "path": missing })).await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with(&format!("reading {missing}: ")), "{msg}");

    let file = std::env::temp_dir().join("vect-mcp-tools-not-a-pe.bin");
    std::fs::write(&file, b"MZ but nothing else").unwrap();
    let shown = file.to_string_lossy().into_owned();
    let e = common::try_call(&live, "open", serde_json::json!({ "path": shown })).await;
    let msg = invalid_params(e.unwrap_err());
    assert!(msg.starts_with(&format!("parsing {shown}: not a usable PE image")), "{msg}");
    let _ = std::fs::remove_file(&file);

    // Сервер отвечает дальше.
    let empty = common::call(&live, "images", serde_json::json!({})).await;
    assert_eq!(common::text(&empty), "no images open\n");
}
