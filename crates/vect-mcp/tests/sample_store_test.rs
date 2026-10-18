//! SCR-2: отдельный сервер без проекта — записи агента ложатся в хранилище
//! образца (тот же файл, что у вкладки GUI без проекта), новый сервер с тем
//! же каталогом читает их обратно с происхождением; без каталога — отказ
//! «нет проекта», как прежде.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{call, open, start_server, text, try_call};
use rmcp::model::ClientCapabilities;
use vect_mcp::{VectServer, Workspace};
use vect_project::{ItemKind, samples};

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

fn addr_of(exe: &Path, name: &str) -> u64 {
    let image = vect_image::Image::open(&std::fs::read(exe).unwrap()).unwrap();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {}", exe.display()))
        .addr
}

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("vect-mcp-store-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn server(samples: Option<PathBuf>) -> common::Live {
    let ws = Arc::new(Workspace::new());
    ws.set_sample_store(samples);
    let cfg = vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() };
    start_server(VectServer::new(ws), cfg, ClientCapabilities::default()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_project_agent_edits_go_to_the_sample_store_and_come_back() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let dir = temp_dir("store");
    let _g = Guard(dir.clone());
    let samples_dir = dir.join("samples");
    let path = exe.display().to_string();
    let sign = addr_of(&exe, "sign");
    let base = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap().base();
    let rva = vect_project::annotation_key(sign, base);

    let live = server(Some(samples_dir.clone())).await;
    let image = open(&live, &path).await;
    call(&live, "rename", serde_json::json!({ "image": image, "addr": sign, "name": "kept_sign" }))
        .await;
    call(&live, "set_comment", serde_json::json!({ "image": image, "addr": sign, "text": "why" }))
        .await;
    let listed = call(&live, "functions", serde_json::json!({ "image": image, "limit": 10_000 }));
    assert!(text(&listed.await).contains("kept_sign"), "the store's name is in `functions`");

    let sha = vect_project::hash_file(&exe).unwrap();
    let store = samples::store_path(&samples_dir, &sha);
    assert!(store.is_file(), "the first edit made the store");
    {
        let held = vect_project::Project::open_read(&store).unwrap();
        assert!(held.is_sample_store().unwrap());
        let id = held.sample_image_id().unwrap();
        assert_eq!(held.name_of(id, rva).unwrap().as_deref(), Some("kept_sign"));
        let owner = held.owner_of(ItemKind::Name, id, rva).unwrap().unwrap();
        assert!(vect_project::origin::is_agent(&owner.origin), "{}", owner.origin);
    }
    // `samples_recent` знает сохранённый анализ образца без проекта.
    let recent = call(&live, "samples_recent", serde_json::json!({ "scope": "projectless" })).await;
    let out = recent.structured_content.expect("a structure");
    let hex = vect_project::samples::store_path(Path::new(""), &sha);
    let hex = hex.file_stem().unwrap().to_string_lossy().into_owned();
    let row = out["samples"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sha256"].as_str() == Some(hex.as_str()))
        .unwrap_or_else(|| panic!("the stored sample is listed: {out}"));
    assert_eq!(row["stored"]["names"], 1, "{row}");
    assert_eq!(row["stored"]["comments"], 1, "{row}");
    assert!(out["note"].is_null(), "{out}");
    drop(live);

    // Новый сервер с тем же каталогом — те же знания, с происхождением.
    let again = server(Some(samples_dir.clone())).await;
    let image = open(&again, &path).await;
    let names = call(&again, "names", serde_json::json!({ "image": image })).await;
    let shown = text(&names);
    assert!(shown.contains("kept_sign") && shown.contains("agent"), "{shown}");
    let comments = call(&again, "comments", serde_json::json!({ "image": image })).await;
    assert!(text(&comments).contains("why"));
    // Свои правки без проекта откатываются по образу.
    let undone = call(&again, "undo_origin", serde_json::json!({ "image": image })).await;
    let out = undone.structured_content.expect("a structure");
    assert_eq!(out["reverted"], 2, "{out}");
    let names = call(&again, "names", serde_json::json!({ "image": image })).await;
    assert!(!text(&names).contains("kept_sign"), "{}", text(&names));
    drop(again);

    // Без каталога хранилищ — как прежде: записи без проекта нет.
    let bare = server(None).await;
    let image = open(&bare, &path).await;
    let e =
        try_call(&bare, "rename", serde_json::json!({ "image": image, "addr": sign, "name": "x" }))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("no project open"), "{e}");
}
