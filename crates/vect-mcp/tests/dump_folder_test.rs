//! RGN-1: папка дампа регионов через живой сервер — `open` по манифесту или
//! по папке даёт один образ, `bytes` читает регионы и метит дыру между
//! ними, `heaps` у папки — отказ с причиной, не паника.

mod common;

use common::{call, open, start, text};
use serde_json::json;

const RW: u64 = 0x0090_0000;
const RX: u64 = 0x0090_2000;

/// Папка без модулей: два региона по странице, между ними — дыра.
fn folder() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vectre-mcp-rgn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut regions = Vec::new();
    for (base, prot, fill) in [(RW, "RW", 0x11u8), (RX, "RX", 0xCC)] {
        let file = format!("region_{base:016X}_00001000_{prot}.bin");
        std::fs::write(dir.join(&file), vec![fill; 0x1000]).unwrap();
        regions.push(json!({"base": format!("{base:#x}"), "size": 0x1000, "protection": prot,
                            "category": "DataMemoryWritable", "file": file,
                            "non_resident_bytes": 0, "hints": []}));
    }
    let write = |name: &str, v: serde_json::Value| {
        std::fs::write(dir.join(name), serde_json::to_vec(&v).unwrap()).unwrap();
    };
    write("regions_manifest.json", json!({"schema_version": 1, "bitness": 32, "regions": regions}));
    write(
        "dump_manifest.json",
        json!({"schema_version": 1, "process": {"name": "app.exe", "bitness": 32},
               "sidecars": [], "loose_regions_manifest": "regions_manifest.json"}),
    );
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dump_folder_is_one_image_with_regions_and_holes() {
    let dir = folder();
    let live = start().await;
    let image = open(&live, &dir.join("dump_manifest.json").display().to_string()).await;
    let again = open(&live, &dir.display().to_string()).await;
    assert_eq!(image, again, "the folder and its manifest are one image");

    let r = call(&live, "bytes", json!({ "image": image, "addr": RW + 0xFF8, "len": 0x10 })).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let s = r.structured_content.unwrap();
    assert_eq!(s["hex"], format!("{}{}", "11".repeat(8), "??".repeat(8)), "{s}");
    assert_eq!(s["missing"], json!([{ "start": RW + 0x1000, "end": RW + 0x1008 }]));

    let r = call(&live, "heaps", json!({ "image": image })).await;
    assert!(text(&r).contains("dump folder"), "{}", text(&r));
    let _ = std::fs::remove_dir_all(&dir);
}
