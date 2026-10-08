//! MCP-1: происхождение записей агента у отдельного сервера (дизайн
//! 2026-10-05 §4.4) — имена человека защищены (`human_owned`), `expect`
//! отказывает записи по устаревшему виду (`conflict`), `undo_origin`
//! откатывает свои правки, кольцо изменений (`changes`) называет, кто что
//! сделал, и будит длинный опрос.

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Live, text};
use rmcp::model::{CallToolRequestParams, ClientCapabilities};
use serde_json::{Value, json};
use vect_project::{ItemKind, Project};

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

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Сервер без двери; клиент называется агентом `name` (заголовок).
async fn agent(name: &str) -> Live {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-vectre-agent", name.parse().unwrap());
    let http = reqwest::Client::builder().default_headers(headers).build().unwrap();
    common::start_server_with_http(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new())),
        vect_mcp::HttpConfig::default(),
        ClientCapabilities::default(),
        http,
    )
    .await
}

async fn tool(live: &Live, name: &str, args: Value) -> rmcp::model::CallToolResult {
    let args = args.as_object().cloned().unwrap();
    live.client
        .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(args))
        .await
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn human_names_are_protected_expect_refuses_and_undo_origin_reverts() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let vectre = std::env::temp_dir().join(format!("vect-mcp-prov-{}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&vectre);
    let _g = Guard(vectre.clone());
    let image_id = {
        let p = Project::create(&vectre).unwrap();
        p.add_image(&exe, Some(&exe.with_extension("pdb"))).unwrap()
    };
    let sign = addr_of(&exe, "sign");
    let main = addr_of(&exe, "main");
    // Человек назвал `sign` (как F2 в GUI или `vectre`).
    {
        let ws = vect_mcp::Workspace::new();
        ws.project_open(&vectre).unwrap();
        ws.rename_overlay(image_id, sign, "human_sign").unwrap();
    }
    let live = agent("revr").await;
    tool(&live, "project_open", json!({ "path": vectre.display().to_string() })).await;
    let image = common::open(&live, &exe.display().to_string()).await;

    // Имя человека — не перезаписать.
    let r =
        tool(&live, "rename", json!({ "image": image, "addr": sign, "name": "agent_sign" })).await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
    assert!(text(&r).starts_with("human_owned:"), "{}", text(&r));

    // Своё — можно; кольцо называет агента.
    let before = tool(&live, "changes", json!({})).await.structured_content.unwrap();
    let since = before["next_seq"].as_u64().unwrap();
    let r =
        tool(&live, "rename", json!({ "image": image, "addr": main, "name": "entry_main" })).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let ch = tool(&live, "changes", json!({ "since": since })).await.structured_content.unwrap();
    let c = &ch["changes"][0];
    assert_eq!((c["kind"].as_str(), c["by"].as_str()), (Some("rename"), Some("revr")), "{ch}");
    assert_eq!(c["image"], image.as_str());
    assert_eq!(c["new"], "entry_main");
    assert_eq!(ch["resync"], false);

    // `expect` по устаревшему виду — отказ с тем, кто поставил текущее.
    let r = tool(
        &live,
        "rename",
        json!({ "image": image, "addr": main, "name": "x", "expect": "main" }),
    )
    .await;
    assert_eq!(r.is_error, Some(true));
    assert!(text(&r).starts_with("conflict:") && text(&r).contains("revr"), "{}", text(&r));
    let r = tool(
        &live,
        "rename",
        json!({ "image": image, "addr": main, "name": "entry2", "expect": "entry_main" }),
    )
    .await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    // Комментарий: свой и человеческий.
    tool(&live, "set_comment", json!({ "image": image, "addr": main, "text": "agent note" })).await;
    {
        let p = Project::open(&vectre).unwrap();
        let image = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
        let rva = vect_project::annotation_key(main, image.base());
        let owner = p.owner_of(ItemKind::Name, image_id, rva).unwrap().unwrap();
        assert_eq!(owner.origin, "agent:revr");
    }

    // Длинный опрос: ждёт следующего события и просыпается на нём.
    let next = tool(&live, "changes", json!({})).await.structured_content.unwrap()["next_seq"]
        .as_u64()
        .unwrap();
    let waiter = {
        let url = live.url.clone();
        tokio::spawn(async move {
            let mut c = vect_mcp::check::RawClient::new(&url, None);
            c.initialize("waiter", &[]).await.unwrap();
            let t0 = Instant::now();
            let r =
                c.tool("changes", json!({ "since": next, "timeout_ms": 20_000 })).await.unwrap();
            (t0.elapsed(), r.body.unwrap())
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    tool(&live, "make_function", json!({ "image": image, "addr": main + 1 })).await;
    let (waited, body) = waiter.await.unwrap();
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    let got = &body["result"]["structuredContent"]["changes"];
    assert_eq!(got[0]["kind"], "make_function", "{body}");

    // `undo_origin`: свои правки прочь, имя человека на месте.
    let r = tool(&live, "undo_origin", json!({})).await;
    let out = r.structured_content.unwrap();
    assert_eq!(out["agent"], "revr");
    assert_eq!(out["reverted"], 4, "{out}");
    let p = Project::open(&vectre).unwrap();
    let names = p.names_of_image(image_id).unwrap();
    assert_eq!(names.values().collect::<Vec<_>>(), [&"human_sign".to_owned()]);
    assert!(p.comments_of_image(image_id).unwrap().is_empty());
    assert!(p.user_functions_of_image(image_id).unwrap().is_empty());
}

/// `server_info` в одном вызове отвечает на «видишь ли ты GUI?» (сценарий
/// владельца): отдельный сервер, вкладок GUI не видит, кто зовёт.
#[tokio::test(flavor = "multi_thread")]
async fn server_info_answers_do_you_see_the_gui_in_one_call() {
    let live = agent("revr").await;
    let r = tool(&live, "server_info", json!({})).await;
    let info = r.structured_content.clone().unwrap();
    assert_eq!(info["host"], "headless");
    assert_eq!(info["sees_gui_tabs"], false);
    assert_eq!(info["caller"]["agent"], "revr");
    assert!(text(&r).contains("sees the GUI tabs: no"), "{}", text(&r));
    assert!(info["limits"]["sessions_max"].as_u64().unwrap() > 0);
    assert!(info["memory"]["pressure"].is_string());
}

/// Общим токеном не назваться именем чужого ключа агента: подпись
/// `agent:revr` (и `undo_origin` его правок) — только с секретом `revr`.
#[tokio::test(flavor = "multi_thread")]
async fn a_shared_token_cannot_claim_the_name_of_an_agent_key() {
    let dir = std::env::temp_dir().join(format!("vect-mcp-spoof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let keys = std::sync::Arc::new(vect_mcp::credentials::Credentials::load(
        &dir.join("credentials.json"),
    ));
    let secret = keys.add("revr").unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = vect_mcp::router(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new())),
        vect_mcp::HttpConfig {
            token: Some("shared".into()),
            keys: Some(keys),
            port,
            ..Default::default()
        },
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let _stop = stop.clone().drop_guard();
    tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await.unwrap();
    });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": { "name": "raw", "version": "0" } }
    });
    let post = |bearer: &str, claim: &str| {
        common::pooled()
            .post(&url)
            .header("Authorization", format!("Bearer {bearer}"))
            .header("Accept", "application/json, text/event-stream")
            .header("x-vectre-agent", claim)
            .header("Content-Type", "application/json")
            .body(init.to_string())
            .send()
    };
    let spoof = post("shared", "REVR").await.unwrap();
    assert_eq!(spoof.status(), reqwest::StatusCode::FORBIDDEN);
    let why = spoof.text().await.unwrap();
    assert!(why.contains("name of an agent key"), "{why}");
    assert!(post("shared", "helper").await.unwrap().status().is_success());
    assert!(post(&secret, "revr").await.unwrap().status().is_success());
    let _ = std::fs::remove_dir_all(&dir);
}
