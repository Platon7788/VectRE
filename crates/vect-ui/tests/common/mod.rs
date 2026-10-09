//! Каркас тестов GUI-хоста MCP (MG-3): App без окна
//! (`vect_ui::harness::GuiHarness`), клиент MCP тем же SDK по HTTP и — для
//! сравнения — отдельный хост (`vect_mcp::Workspace::new`) в этом же
//! процессе.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use rmcp::model::*;
use rmcp::service::RunningService;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt, RoleClient};

/// Предохранитель ожиданий — не мера скорости.
pub const HANG: Duration = Duration::from_secs(600);

pub type Client = RunningService<RoleClient, ClientConfig>;

/// Образ корпуса (канонический путь).
pub fn corpus(name: &str) -> Option<PathBuf> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return None;
    }
    Some(vect_project::canonical_path(&path).unwrap_or(path))
}

/// `reqwest` с пулом соединений и, если дан, `Authorization: Bearer`.
pub fn http(token: Option<&str>) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(t) = token {
        headers.insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {t}").parse().expect("a header value"),
        );
    }
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers)
        .build()
        .expect("a reqwest client")
}

/// Клиент MCP (протокол 2026-07-28, без сессий).
pub async fn connect(url: &str, token: Option<&str>) -> Client {
    try_connect(url, token).await.expect("the client connects")
}

/// MCP-1: клиент, назвавшийся агентом `name` (заголовок `x-vectre-agent`).
pub async fn connect_as(url: &str, token: Option<&str>, name: &str) -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(t) = token {
        headers.insert(reqwest::header::AUTHORIZATION, format!("Bearer {t}").parse().unwrap());
    }
    headers.insert("x-vectre-agent", name.parse().unwrap());
    let http = reqwest::Client::builder().default_headers(headers).build().unwrap();
    let transport = StreamableHttpClientTransport::with_client(
        http,
        StreamableHttpClientTransportConfig::with_uri(url.to_owned()),
    );
    ClientConfig::new(ClientCapabilities::default(), Implementation::new("vect-ui-test", "0"))
        .serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: None,
            },
        )
        .await
        .expect("the agent connects")
}

pub async fn try_connect(url: &str, token: Option<&str>) -> Result<Client, String> {
    let transport = StreamableHttpClientTransport::with_client(
        http(token),
        StreamableHttpClientTransportConfig::with_uri(url.to_owned()),
    );
    ClientConfig::new(ClientCapabilities::default(), Implementation::new("vect-ui-test", "0"))
        .serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: None,
            },
        )
        .await
        .map_err(|e| e.to_string())
}

/// Отдельный хост в этом процессе: `(url, остановка)`.
pub async fn headless() -> (String, tokio_util::sync::DropGuard) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new()));
    let app =
        vect_mcp::router(server, vect_mcp::HttpConfig { token: None, port, ..Default::default() });
    let ct = tokio_util::sync::CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}/mcp"), ct.drop_guard())
}

pub async fn try_call(
    client: &Client,
    name: &str,
    args: serde_json::Value,
) -> Result<CallToolResult, rmcp::ServiceError> {
    client
        .call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(args.as_object().cloned().unwrap_or_default()),
        )
        .await
}

pub async fn call(client: &Client, name: &str, args: serde_json::Value) -> CallToolResult {
    try_call(client, name, args).await.unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Первый текстовый блок ответа.
pub fn text(r: &CallToolResult) -> String {
    r.content.iter().find_map(|c| c.as_text().map(|t| t.text.clone())).expect("a text block")
}

/// Текст ошибки протокола.
pub fn protocol_error(r: Result<CallToolResult, rmcp::ServiceError>) -> String {
    match r {
        Err(rmcp::ServiceError::McpError(e)) => e.message.to_string(),
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

/// Ответ для сравнения хостов: `is_error`, текст и вся структура — или
/// текст ошибки протокола.
pub fn answer(r: Result<CallToolResult, rmcp::ServiceError>) -> (Option<bool>, String, String) {
    match r {
        Ok(r) => {
            (r.is_error, text(&r), r.structured_content.map(|s| s.to_string()).unwrap_or_default())
        }
        Err(e) => (None, String::new(), protocol_error(Err(e))),
    }
}

/// Отчёты LOG-1 о поиске функций в `_meta` ответа: `0` — список взят из
/// мемо (никто его здесь не считал).
pub fn discovery_reports(r: &CallToolResult) -> usize {
    r.meta
        .as_ref()
        .and_then(|m| m.0.get(vect_mcp::tools::PERF_META))
        .and_then(|v| v.as_array())
        .map_or(0, |a| a.iter().filter(|r| r["phase"] == "discovery").count())
}

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
}
