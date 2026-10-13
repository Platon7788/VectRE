//! RGN-3: файл сырого региона через живой сервер — по имени дампера без
//! аргументов, без имени — с `base`/`bits` (`code`), без них — отказ
//! `RGN0030`; тот же файл с другим ответом, пока открыт, — отказ.

mod common;

use common::{call, start, text, try_call};
use serde_json::json;
use vect_image::test_input::{REGION_CALLEE, region_code32};

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("vectre-mcp-rgn3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn a_named_region_opens_at_its_base_with_its_functions() {
    let d = dir("named");
    let path = d.join("region_0000000006CD0000_00001000_RX.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let live = start().await;
    let r = call(&live, "open", json!({ "path": path.display().to_string() })).await;
    let s = r.structured_content.clone().unwrap();
    assert_eq!((s["base"].as_u64(), s["bits"].as_u64()), (Some(0x6CD_0000), Some(32)), "{s}");
    assert_eq!(s["entry"].as_u64(), Some(0x6CD_0000));
    assert!(text(&r).contains("raw region (code): base and bitness from the file name"));
    assert!(text(&r).contains("RGN0035"), "bitness assumed: {}", text(&r));
    let image = s["image"].as_str().unwrap().to_owned();
    let f = call(&live, "functions", json!({ "image": image })).await;
    let all = f.structured_content.unwrap().to_string();
    assert!(all.contains(&(0x6CD_0000 + REGION_CALLEE).to_string()), "{all}");
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unnamed_region_needs_base_and_bits_and_one_answer_while_open() {
    let d = dir("unnamed");
    let path = d.join("piece.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let shown = path.display().to_string();
    let live = start().await;
    let refused = try_call(&live, "open", json!({ "path": shown })).await;
    let why = format!("{refused:?}");
    assert!(why.contains("RGN0030") && why.contains("base") && why.contains("bits"), "{why}");
    let half = try_call(&live, "open", json!({ "path": shown, "base": 0x1000_0000u64 })).await;
    assert!(format!("{half:?}").contains("needs both base and bits"), "{half:?}");

    let args = json!({ "path": shown, "base": 0x1000_0000u64, "bits": 32 });
    let r = call(&live, "open", args).await;
    let s = r.structured_content.clone().unwrap();
    assert_eq!(s["base"].as_u64(), Some(0x1000_0000), "{s}");
    assert!(text(&r).contains("from the answer"), "{}", text(&r));
    let other = try_call(
        &live,
        "open",
        json!({ "path": shown, "base": 0x2000_0000u64, "bits": 32, "code": false }),
    )
    .await;
    assert!(format!("{other:?}").contains("close it first"), "{other:?}");
    let _ = std::fs::remove_dir_all(&d);
}
