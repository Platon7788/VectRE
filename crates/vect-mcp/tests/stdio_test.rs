//! stdio-транспорт: `vectre-mcp --stdio` дочерним процессом, клиент —
//! `TokioChildProcess` того же SDK; `open` + `functions` notepad64 слово в
//! слово как у `vectre`. stdout ребёнка — протокол, и если бы туда попала
//! хоть одна строка журнала, клиент не разобрал бы ответ.

mod common;

use common::{text, vectre};
use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::{ConfigureCommandExt as _, TokioChildProcess};
use tokio::process::Command;

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

/// Инструментов у отдельного сервера (MCP-1: + `server_info`, `changes`, `undo_origin`).
const TOOLS: usize = 43;

/// Каталог приложения ребёнка (MCP-1): свой, пустой — мост `--stdio` не
/// найдёт там GUI пользователя и не присоединится к нему.
fn app_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-mcp-stdio-app-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn over_stdio_functions_prints_what_the_cli_prints() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let transport =
        TokioChildProcess::new(Command::new(env!("CARGO_BIN_EXE_vectre-mcp")).configure(|cmd| {
            cmd.args(["--stdio", "--no-token"]).env(vect_mcp::credentials::APP_DIR_ENV, app_dir());
        }))
        .expect("vectre-mcp spawns");
    let client = ().serve(transport).await.expect("initialize over stdio");
    let info = client.peer_info().expect("server info");
    assert_eq!(info.server_info.as_ref().map(|s| s.name.as_str()), Some("vect-mcp"));
    assert!(info.capabilities.supports_tasks());

    let tools = client.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), TOOLS);

    // MCP-2: сборка — коммит и отпечаток исходников бинаря, а не одна метка
    // HEAD; грязное дерево видно в `build`.
    let info = client
        .call_tool(CallToolRequestParams::new("server_info"))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let src = &info["build_source"];
    let fp = src["fingerprint"].as_str().unwrap();
    assert!(fp.len() == 16 && fp.bytes().all(|b| b.is_ascii_hexdigit()), "{info}");
    let build = info["build"].as_str().unwrap();
    assert!(build.starts_with(src["commit"].as_str().unwrap()), "{info}");
    if src["dirty"] == true {
        assert_eq!(build, format!("{}+dirty.{}", src["commit"].as_str().unwrap(), &fp[..8]));
    }

    let opened =
        client
            .call_tool(CallToolRequestParams::new("open").with_arguments(
                serde_json::json!({ "path": NOTEPAD }).as_object().cloned().unwrap(),
            ))
            .await
            .unwrap();
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    let got = client
        .call_tool(
            CallToolRequestParams::new("functions").with_arguments(
                serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT })
                    .as_object()
                    .cloned()
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(text(&got), vectre(&["functions", NOTEPAD]));

    client.cancel().await.unwrap();
}

/// Голые трубы: каждая строка stdout — JSON-RPC (журнал `debug` уходит
/// в stderr), а закрытие stdin завершает процесс с кодом 0 — клиенту не
/// нужно его убивать. Вызов инструмента — строка журнала вызовов (LOG-2)
/// в stderr.
#[test]
fn stdout_carries_only_the_protocol_and_eof_ends_the_server() {
    use std::io::{BufRead as _, BufReader, Write as _};
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp"))
        .args(["--stdio"])
        .env(vect_mcp::credentials::APP_DIR_ENV, app_dir())
        .env("RUST_LOG", "debug")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("vectre-mcp spawns");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    let stderr = child.stderr.take().unwrap();
    let drain = std::thread::spawn(move || {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut BufReader::new(stderr), &mut s).unwrap();
        s
    });
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"images","arguments":{}}}"#,
    ];
    for r in requests {
        writeln!(stdin, "{r}").unwrap();
    }
    stdin.flush().unwrap();
    let mut ids = Vec::new();
    while ids.len() < 3 {
        let line = stdout.next().expect("a reply line").unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!("stdout must be JSON-RPC only, got {line:?}: {e}");
        });
        assert_eq!(v["jsonrpc"], "2.0", "{line}");
        ids.push(v["id"].as_u64().unwrap());
        if v["id"] == 2 {
            assert_eq!(v["result"]["tools"].as_array().map(Vec::len), Some(TOOLS), "{line}");
        }
    }
    // Ответы на 2 и 3 могут прийти в любом порядке: обработчики конкурентны.
    ids.sort_unstable();
    assert_eq!(ids, [1, 2, 3]);
    drop(stdin);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(std::time::Instant::now() < deadline, "the server did not exit on EOF");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(status.success(), "{status:?}");
    assert!(stdout.next().is_none(), "nothing after EOF");
    let logged = drain.join().unwrap();
    assert!(!logged.is_empty(), "with RUST_LOG=debug the server logs to stderr");
    let journal: Vec<&str> =
        logged.lines().filter(|l| l.contains(vect_mcp::journal::TARGET)).collect();
    assert_eq!(journal.len(), 1, "one journal line per call:\n{logged}");
    assert!(
        journal[0].contains("images") && journal[0].contains("outcome=\"ok\""),
        "{}",
        journal[0]
    );
}
