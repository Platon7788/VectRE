//! MCP-1: мост `vectre-mcp --stdio` (дизайн 2026-10-05 §4.2) — одна
//! регистрация на оба случая.
//!
//! - есть живой GUI с хостом (файл обнаружения в своём каталоге приложения
//!   теста, pid — этот процесс) — `server_info` через мост отвечает GUI-хост,
//!   агент назван `--name`, мост — своим pid;
//! - файла нет — тот же бинарь отвечает отдельным сервером;
//! - GUI перезапустили (новый порт и ключ) — мост перечитывает файл и
//!   продолжает;
//! - EOF stdin — мост дописывает ответы на начатые вызовы, закрывает свою
//!   сессию у GUI (`DELETE`) и выходит;
//! - GUI закрыли посреди работы — следующий вызов отвечает отдельный сервер
//!   внутри моста (без «переподключите»), с заметкой о смене хоста; GUI
//!   запустили снова — следующий вызов уже у него.
//!
//! Каталог приложения ребёнка — свой (`VECTRE_APP_DIR`): GUI пользователя,
//! если он запущен, тест не видит и не трогает.

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::{ConfigureCommandExt as _, TokioChildProcess};
use serde_json::Value;
use tokio::process::Command;
use vect_mcp::credentials::APP_DIR_ENV;
use vect_mcp::discovery::{self, GuiHost};
use vect_mcp::sessions::{CloseReason, SessionBook};

fn corpus_exe() -> PathBuf {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-O2.exe");
    let path = std::fs::canonicalize(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    vect_project::canonical_path(&path).unwrap_or(path)
}

fn app_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-mcp-bridge-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// «GUI-хост» на поддельном GUI с ключом моста `key`; файл обнаружения в
/// `dir` называет его портом и этим процессом.
async fn gui_host(
    dir: &std::path::Path,
    key: &str,
) -> (Arc<SessionBook>, tokio_util::sync::DropGuard, u16) {
    let link = vect_mcp::testkit::FakeGuiLink::new();
    link.open_tab(&corpus_exe()).unwrap();
    let ws = Arc::new(vect_mcp::Workspace::gui(link));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let book = Arc::new(SessionBook::default());
    let host = vect_mcp::HostInfo {
        listen: Some(listener.local_addr().unwrap()),
        door: "token",
        sessions: Some(Arc::clone(&book)),
        ..vect_mcp::HostInfo::default()
    };
    let server = vect_mcp::VectServer::new(ws).with_host_info(host);
    let cfg = vect_mcp::HttpConfig {
        token: Some("gui-token".into()),
        port,
        bridge_key: Some(key.to_owned()),
        sessions: Some(Arc::clone(&book)),
        ..Default::default()
    };
    let app = vect_mcp::router(server, cfg);
    let ct = tokio_util::sync::CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await.unwrap();
    });
    let me = GuiHost::this_process("test", Some((port, key.to_owned())));
    discovery::write(&dir.join("gui-host.json"), &me).unwrap();
    (book, ct.drop_guard(), port)
}

async fn bridge_client(
    dir: &std::path::Path,
    name: Option<&str>,
) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    let transport =
        TokioChildProcess::new(Command::new(env!("CARGO_BIN_EXE_vectre-mcp")).configure(|cmd| {
            // Ребёнок не переживает тест: и SDK его убивает, и tokio.
            cmd.arg("--stdio").env(APP_DIR_ENV, dir).kill_on_drop(true);
            if let Some(n) = name {
                cmd.args(["--name", n]);
            }
        }))
        .expect("vectre-mcp spawns");
    ().serve(transport).await.expect("initialize over the bridge")
}

async fn server_info(c: &rmcp::service::RunningService<rmcp::RoleClient, ()>) -> Value {
    let r = c.call_tool(CallToolRequestParams::new("server_info")).await.expect("server_info");
    r.structured_content.expect("a structure")
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_gui_the_bridge_reaches_its_host_and_without_one_serves_alone() {
    let dir = app_dir("both");
    let (_book, _stop, port) = gui_host(&dir, "bk-1").await;
    let c = bridge_client(&dir, Some("revr")).await;
    let info = server_info(&c).await;
    assert_eq!(info["host"], "gui", "{info}");
    assert_eq!(info["sees_gui_tabs"], true);
    assert_eq!(info["caller"]["agent"], "revr");
    assert_eq!(info["caller"]["key"], "bridge");
    assert!(info["caller"]["bridge_pid"].as_u64().is_some(), "{info}");
    assert_eq!(info["listen"], format!("127.0.0.1:{port}"));
    assert!(info["text"].as_str().unwrap().starts_with("vectre-gui: gui host"), "{info}");
    c.cancel().await.unwrap();

    // Файла обнаружения нет — тот же бинарь — отдельный сервер.
    let alone = app_dir("alone");
    let c = bridge_client(&alone, None).await;
    let info = server_info(&c).await;
    assert_eq!(info["host"], "headless", "{info}");
    assert_eq!(info["sees_gui_tabs"], false);
    assert_eq!(info["gui"], Value::Null);
    assert!(info["hint"].as_str().unwrap().contains("no VectRE GUI is running"), "{info}");
    c.cancel().await.unwrap();

    // GUI запущен, хост выключен: отдельный сервер говорит, что включить.
    let off = GuiHost::this_process("test", None);
    discovery::write(&alone.join("gui-host.json"), &off).unwrap();
    let c = bridge_client(&alone, None).await;
    let info = server_info(&c).await;
    assert_eq!(info["host"], "headless");
    assert_eq!(info["gui"]["running"], true);
    assert_eq!(info["gui"]["host_enabled"], false);
    assert!(info["hint"].as_str().unwrap().contains("MCP host is off"), "{info}");
    c.cancel().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_gui_is_found_again() {
    let dir = app_dir("restart");
    let (_book, stop, first) = gui_host(&dir, "bk-a").await;
    let c = bridge_client(&dir, None).await;
    assert_eq!(server_info(&c).await["listen"], format!("127.0.0.1:{first}"));
    // «Перезапуск»: прежний хост остановлен, новый — другой порт, другой ключ.
    drop(stop);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_book2, _stop2, second) = gui_host(&dir, "bk-b").await;
    assert_ne!(first, second);
    let info = server_info(&c).await;
    assert_eq!(info["listen"], format!("127.0.0.1:{second}"), "{info}");
    c.cancel().await.unwrap();
}

/// Голые трубы, старый протокол: сессия моста у GUI закрывается на EOF
/// (`DELETE`), процесс выходит сам.
#[tokio::test(flavor = "multi_thread")]
async fn eof_closes_the_bridge_session_and_ends_the_process() {
    let dir = app_dir("eof");
    let (book, _stop, _) = gui_host(&dir, "bk-eof").await;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp"))
        .args(["--stdio", "--name", "pipes"])
        .env(APP_DIR_ENV, &dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("vectre-mcp spawns");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let lines = tokio::task::spawn_blocking(move || {
        let mut got = Vec::new();
        for line in BufReader::new(stdout).lines() {
            got.push(line.unwrap());
        }
        got
    });
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"server_info","arguments":{}}}"#,
    ];
    for r in requests {
        writeln!(stdin, "{r}").unwrap();
    }
    stdin.flush().unwrap();
    // Ждать ответа на `server_info`: сессия жива и названа.
    let deadline = Instant::now() + Duration::from_secs(30);
    while book.snapshot().live.iter().all(|s| s.calls == 0) {
        assert!(Instant::now() < deadline, "no call reached the GUI host: {:?}", book.snapshot());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let live = book.snapshot().live;
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0].key.as_deref(), Some("bridge"));
    assert_eq!(live[0].claimed.as_deref(), Some("pipes"));
    drop(stdin);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "the bridge did not exit on EOF");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(status.success(), "{status:?}");
    let out = lines.await.unwrap();
    assert_eq!(out.len(), 2, "two replies, nothing else on stdout: {out:?}");
    for l in &out {
        let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
        assert_eq!(v["jsonrpc"], "2.0");
    }
    let info: Value = serde_json::from_str(&out[1]).unwrap();
    assert_eq!(info["result"]["structuredContent"]["host"], "gui", "{info}");
    let snap = book.snapshot();
    assert!(snap.live.is_empty(), "{snap:?}");
    assert_eq!(snap.closed[0].closed.map(|c| c.1), Some(CloseReason::Deleted));
}

/// Текст всех блоков `content` ответа.
fn content_text(r: &rmcp::model::CallToolResult) -> String {
    r.content.iter().filter_map(|c| c.as_text().map(|t| t.text.clone())).collect::<Vec<_>>().join(
        "
",
    )
}

/// Владелец 17.2: GUI закрыли — агент работает с отдельным сервером, не
/// переподключаясь; GUI запустили — следующий вызов видит вкладки.
#[tokio::test(flavor = "multi_thread")]
async fn the_gui_going_away_hands_calls_to_a_standalone_server_and_back() {
    const NOTE: &str = "the VectRE host behind this MCP server changed";
    let dir = app_dir("flip");
    let (_book, stop, port) = gui_host(&dir, "bk-flip-1").await;
    let c = bridge_client(&dir, Some("flip")).await;
    let r = c.call_tool(CallToolRequestParams::new("server_info")).await.unwrap();
    let info = r.structured_content.clone().unwrap();
    assert_eq!(info["host"], "gui", "{info}");
    assert!(!content_text(&r).contains(NOTE));
    let tab = info["images"][0]["image"].as_str().expect("the GUI tab").to_owned();

    // GUI закрыт: хост остановлен, файла обнаружения нет.
    drop(stop);
    std::fs::remove_file(dir.join("gui-host.json")).unwrap();
    let r = c.call_tool(CallToolRequestParams::new("server_info")).await.expect("no reconnect");
    let info = r.structured_content.clone().unwrap();
    assert_eq!(info["host"], "headless", "{info}");
    assert_eq!(info["transport"], "stdio");
    assert_eq!(info["caller"]["agent"], "flip");
    assert!(content_text(&r).contains(NOTE), "{}", content_text(&r));
    // Вкладки GUI здесь нет — обычный отказ инструмента и та же заметка.
    let args = serde_json::json!({ "image": tab }).as_object().cloned().unwrap();
    let said = match c.call_tool(CallToolRequestParams::new("functions").with_arguments(args)).await
    {
        Ok(r) => {
            assert_eq!(r.is_error, Some(true), "{r:?}");
            content_text(&r)
        }
        Err(e) => e.to_string(),
    };
    assert!(said.contains(NOTE), "{said}");
    // Успешный вызов снимает заметку.
    c.call_tool(CallToolRequestParams::new("images")).await.unwrap();
    let r = c.call_tool(CallToolRequestParams::new("server_info")).await.unwrap();
    assert!(!content_text(&r).contains(NOTE), "{}", content_text(&r));

    // GUI запущен снова (другой порт, другой ключ) — следующий вызов у него.
    let (book2, _stop2, port2) = gui_host(&dir, "bk-flip-2").await;
    assert_ne!(port, port2);
    let r = c.call_tool(CallToolRequestParams::new("server_info")).await.unwrap();
    let info = r.structured_content.clone().unwrap();
    assert_eq!(info["host"], "gui", "{info}");
    assert_eq!(info["listen"], format!("127.0.0.1:{port2}"));
    assert_eq!(info["caller"]["agent"], "flip");
    assert!(content_text(&r).contains(NOTE), "{}", content_text(&r));
    // Рукопожатие повторено один раз: у нового GUI одна сессия моста.
    let live = book2.snapshot().live;
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0].key.as_deref(), Some("bridge"));
    c.cancel().await.unwrap();
}

/// Без GUI с самого начала — отдельный сервер в мосту; GUI появился —
/// вызовы к нему; конкурентные вызовы в момент перехода открывают у GUI
/// одну сессию моста, а не по одной на вызов.
#[tokio::test(flavor = "multi_thread")]
async fn a_gui_that_appears_later_takes_the_next_calls_with_one_session() {
    let dir = app_dir("appear");
    let c = std::sync::Arc::new(bridge_client(&dir, None).await);
    assert_eq!(server_info(&c).await["host"], "headless");
    let (book, _stop, _) = gui_host(&dir, "bk-appear").await;
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let c = std::sync::Arc::clone(&c);
            tokio::spawn(async move { server_info(&c).await })
        })
        .collect();
    for call in calls {
        assert_eq!(call.await.unwrap()["host"], "gui");
    }
    let live = book.snapshot().live;
    assert_eq!(live.len(), 1, "{live:?}");
    let c = std::sync::Arc::into_inner(c).expect("one owner");
    c.cancel().await.unwrap();
}

/// Клиент написал вызов и сразу закрыл stdin: ответ на вызов, начатый у
/// GUI до EOF, всё равно приходит, мост не обрывает его на выходе.
/// Вызов заведомо идёт во время EOF: `gui_context` с текущим `since` ждёт
/// у хоста `timeout_ms`, а stdin закрыт сразу после записи.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_flight_at_eof_still_gets_its_reply() {
    let dir = app_dir("eof-drain");
    let (_book, _stop, _) = gui_host(&dir, "bk-drain").await;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp"))
        .args(["--stdio", "--name", "pipes"])
        .env(APP_DIR_ENV, &dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("vectre-mcp spawns");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut reply = |want: u64| -> Value {
        loop {
            let mut l = String::new();
            assert_ne!(stdout.read_line(&mut l).unwrap(), 0, "stdout closed before reply {want}");
            let v: Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{l}: {e}"));
            if v["id"] == want {
                return v;
            }
        }
    };
    for r in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gui_context","arguments":{}}}"#,
    ] {
        writeln!(stdin, "{r}").unwrap();
    }
    stdin.flush().unwrap();
    let now = reply(2);
    let since = now["result"]["structuredContent"]["view_version"]
        .as_u64()
        .unwrap_or_else(|| panic!("view_version in {now}"));
    let wait = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"gui_context","arguments":{{"since":{since},"timeout_ms":1500}}}}}}"#
    );
    let sent = Instant::now();
    writeln!(stdin, "{wait}").unwrap();
    drop(stdin);
    let got = reply(3);
    assert!(sent.elapsed() >= Duration::from_millis(1000), "the call did not wait: {got}");
    assert!(got.get("result").is_some(), "{got}");
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}");
}
