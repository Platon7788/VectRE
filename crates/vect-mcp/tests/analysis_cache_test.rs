//! CAS-1: отдельный сервер с кэшем анализа — `server_info` называет корень,
//! открытый образ пишет сегменты своей эпохи, второй сервер на том же корне
//! отвечает теми же функциями. Свой тест-бинарь: корень кэша — на процесс.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::{call, open, start_server, text};
use rmcp::model::ClientCapabilities;
use vect_mcp::{VectServer, Workspace};

fn corpus(name: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

async fn server(root: &std::path::Path) -> common::Live {
    let ws = Arc::new(Workspace::new());
    ws.set_analysis_cache(Some(root.to_path_buf()));
    let cfg = vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() };
    start_server(VectServer::new(ws), cfg, ClientCapabilities::default()).await
}

fn segments(root: &std::path::Path) -> usize {
    let mut n = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "vseg") {
                n += 1;
            }
        }
    }
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_the_cache_names_it_writes_segments_and_answers_the_same() {
    let exe = corpus("cond-x64-O2.exe");
    if !vect_image::test_input::present(&exe) {
        return;
    }
    let root = std::env::temp_dir().join(format!("vect-mcp-cas-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = exe.display().to_string();

    let live = server(&root).await;
    let info = call(&live, "server_info", serde_json::json!({})).await;
    let shown = text(&info);
    let out = info.structured_content.expect("a structure");
    assert_eq!(out["analysis_cache"]["path"], root.display().to_string(), "{out}");
    assert!(shown.contains("analysis cache:"), "{shown}");
    let image = open(&live, &path).await;
    let first = text(&call(&live, "functions", serde_json::json!({ "image": image })).await);
    drop(live);
    assert!(segments(&root) > 0, "the open image wrote its epoch's segments");

    let again = server(&root).await;
    let image = open(&again, &path).await;
    let second = text(&call(&again, "functions", serde_json::json!({ "image": image })).await);
    assert_eq!(first, second);
    drop(again);
    let _ = std::fs::remove_dir_all(&root);
}
