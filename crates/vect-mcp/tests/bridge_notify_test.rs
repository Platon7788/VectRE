//! MCP-01 (MCP-2): мост `vectre-mcp --stdio` пересылает клиенту
//! уведомления GUI-хоста из потока сессии (`GET`: `resources/updated`
//! подписки на кольцо изменений, ход задач) и говорит клиенту
//! `notifications/tools/list_changed`, когда сменился хост за ним (GUI
//! закрыли, запустили, перезапустили другой сборкой) — клиент перечитывает
//! каталог инструментов, а не живёт с тем, что получил при подключении.
//! Оба хоста объявляют `tools.listChanged`.

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;
use vect_mcp::credentials::APP_DIR_ENV;
use vect_mcp::discovery::{self, GuiHost};
use vect_mcp::sessions::SessionBook;

fn corpus_exe() -> PathBuf {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/build/calls-x64-O2.exe");
    std::fs::canonicalize(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn app_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-mcp-notify-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// GUI-хост на поддельном GUI (как в `bridge_test`) — и его связь: тест пишет
/// в кольцо изменений, как писал бы `App`.
async fn gui_host(
    dir: &std::path::Path,
    key: &str,
) -> (Arc<vect_mcp::testkit::FakeGuiLink>, tokio_util::sync::DropGuard) {
    let link = vect_mcp::testkit::FakeGuiLink::new();
    link.open_tab(&corpus_exe()).unwrap();
    let ws = Arc::new(vect_mcp::Workspace::gui(link.clone()));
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
        sessions: Some(book),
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
    (link, ct.drop_guard())
}

/// Ждать строки stdout моста, для которой `want` — да.
fn wait_line(rx: &mpsc::Receiver<Value>, what: &str, want: impl Fn(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(v) if want(&v) => return v,
            Ok(_) => {}
            Err(_) => panic!("the bridge never wrote {what}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bridge_relays_gui_notifications_and_says_when_the_tool_list_changed() {
    let dir = app_dir("relay");
    let (link, stop) = gui_host(&dir, "bk-notify").await;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp"))
        .args(["--stdio", "--name", "notify"])
        .env(APP_DIR_ENV, &dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("vectre-mcp spawns");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let v: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{line}: {e}"));
            if tx.send(v).is_err() {
                return;
            }
        }
    });
    let mut send = |line: &str| {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    };
    send(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#,
    );
    let init = wait_line(&rx, "the initialize answer", |v| v["id"] == 1);
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], true, "{init}");
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    send(
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{"uri":"vectre://changes"}}"#,
    );
    wait_line(&rx, "the subscribe answer", |v| v["id"] == 2);
    // Изменение в GUI — уведомление идёт потоком сессии `GET` и мостом клиенту.
    let deadline = Instant::now() + Duration::from_secs(30);
    let updated = loop {
        link.ring().push(
            vect_mcp::changes::ChangeKind::Rename,
            None,
            Some(0x1000),
            None,
            Some("x".into()),
            "human",
        );
        if let Ok(v) = rx.recv_timeout(Duration::from_millis(500))
            && v["method"] == "notifications/resources/updated"
        {
            break v;
        }
        assert!(Instant::now() < deadline, "no resources/updated came through the bridge");
    };
    assert_eq!(updated["params"]["uri"], "vectre://changes", "{updated}");

    // GUI закрыт: следующий вызов отвечает отдельный сервер, а клиенту —
    // `tools/list_changed` (у отдельного сервера нет `gui_*`).
    drop(stop);
    std::fs::remove_file(dir.join("gui-host.json")).unwrap();
    send(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"server_info","arguments":{}}}"#,
    );
    wait_line(&rx, "tools/list_changed", |v| v["method"] == "notifications/tools/list_changed");
    let info = wait_line(&rx, "the server_info answer", |v| v["id"] == 3);
    assert_eq!(info["result"]["structuredContent"]["host"], "headless", "{info}");
    drop(stdin);
    let _ = child.wait();
}
