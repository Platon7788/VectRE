//! Тест-каркас: живой сервер на свободном порту loopback, клиент тем же
//! SDK по Streamable HTTP, и `vectre` — тот бинарь, с чьим stdout
//! сверяются тексты инструментов.
//!
//! Пять образов зеркала — `vect_mcp::testkit::SAMPLES` (те же, что у ворот
//! `vect-db/tests/incremental_gate.rs`).
//! Тест, которому нужен образ, пропускает отсутствующий на хосте — как и
//! там.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::OnceLock;

use rmcp::model::*;
use rmcp::service::RunningService;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt, RoleClient};

/// Живой сервер и подключённый клиент. Сервер гасится с падением `Live`.
pub struct Live {
    pub url: String,
    pub client: RunningService<RoleClient, ClientConfig>,
    _shutdown: tokio_util::sync::DropGuard,
}

/// Поднять сервер без токена на свободном порту и подключить клиента по
/// протоколу 2026-07-28 (без сессий).
pub async fn start() -> Live {
    start_with(vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() }).await
}

/// То же, но клиент объявляет расширение `tasks` (SEP-2663): переписи
/// приходят задачами.
pub async fn start_tasks() -> Live {
    start_full(
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        ClientCapabilities::builder().enable_tasks().build(),
    )
    .await
}

/// То же, с настройками HTTP; `port` в `cfg` заменяется на выданный.
pub async fn start_with(cfg: vect_mcp::HttpConfig) -> Live {
    start_full(cfg, ClientCapabilities::default()).await
}

/// Сервер с настройками HTTP и клиент с возможностями `caps`.
pub async fn start_full(cfg: vect_mcp::HttpConfig, caps: ClientCapabilities) -> Live {
    let ws = std::sync::Arc::new(vect_mcp::Workspace::new());
    start_server(vect_mcp::VectServer::new(ws), cfg, caps).await
}

/// Готовый обработчик (например, с коротким TTL задач), настройки HTTP и
/// клиент с возможностями `caps`.
pub async fn start_server(
    server: vect_mcp::VectServer,
    cfg: vect_mcp::HttpConfig,
    caps: ClientCapabilities,
) -> Live {
    start_server_with_http(server, cfg, caps, pooled()).await
}

/// То же, но клиент говорит своим `reqwest::Client` — например, с
/// `Authorization` в заголовках по умолчанию.
pub async fn start_server_with_http(
    server: vect_mcp::VectServer,
    mut cfg: vect_mcp::HttpConfig,
    caps: ClientCapabilities,
    http: reqwest::Client,
) -> Live {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    cfg.port = port;
    let ct = tokio_util::sync::CancellationToken::new();
    let app = vect_mcp::router(server, cfg);
    let ct2 = ct.clone();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { ct2.cancelled().await })
            .await
            .unwrap();
    });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let client = connect_with(&url, caps, http).await;
    Live { url, client, _shutdown: ct.drop_guard() }
}

/// Свой `reqwest::Client` с пулом: клиент SDK по умолчанию открывает TCP
/// на каждый запрос, а тестам их тысячи.
pub fn pooled() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a reqwest client")
}

/// Ещё один клиент к уже поднятому серверу — с другими возможностями
/// (например, без `tasks`, чтобы сравнить задачу с обычным ответом).
pub async fn connect(
    url: &str,
    caps: ClientCapabilities,
) -> RunningService<RoleClient, ClientConfig> {
    connect_with(url, caps, pooled()).await
}

/// Клиент через данный `reqwest::Client`.
pub async fn connect_with(
    url: &str,
    caps: ClientCapabilities,
    http: reqwest::Client,
) -> RunningService<RoleClient, ClientConfig> {
    let transport = StreamableHttpClientTransport::with_client(
        http,
        StreamableHttpClientTransportConfig::with_uri(url.to_owned()),
    );
    ClientConfig::new(caps, Implementation::new("vect-mcp-test", "0"))
        .serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: None,
            },
        )
        .await
        .unwrap()
}

/// Позвать инструмент; ошибка протокола — паника (ошибку инструмента
/// проверяют через [`try_call`]).
pub async fn call(live: &Live, name: &'static str, args: serde_json::Value) -> CallToolResult {
    try_call(live, name, args).await.unwrap()
}

pub async fn try_call(
    live: &Live,
    name: &'static str,
    args: serde_json::Value,
) -> Result<CallToolResult, rmcp::ServiceError> {
    live.client
        .call_tool(
            CallToolRequestParams::new(name)
                .with_arguments(args.as_object().cloned().unwrap_or_default()),
        )
        .await
}

/// Первый текстовый блок ответа.
pub fn text(r: &CallToolResult) -> String {
    r.content.iter().find_map(|c| c.as_text().map(|t| t.text.clone())).expect("a text block")
}

/// Открыть образ и вернуть его идентификатор.
pub async fn open(live: &Live, path: &str) -> String {
    let opened = call(live, "open", serde_json::json!({ "path": path })).await;
    opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned()
}

/// stdout подкоманды `vectre`. Бинарь собирается один раз на процесс тем же
/// `cargo` и тем же профилем, что этот тест, и берётся рядом с
/// `vectre-mcp` в каталоге сборки.
pub fn vectre(args: &[&str]) -> String {
    let (ok, stdout, stderr) = vectre_run(args);
    assert!(ok, "vectre {args:?}: {stderr}");
    stdout
}

/// Успех, stdout и stderr подкоманды `vectre` — для отказов, чей текст
/// сверяется с `is_error` инструмента.
///
/// Сервер в процессе теста PDB не скачивает (`set_symbol_download` зовёт только
/// `main`), значит, и подкоманда — нет: иначе образ Windows с PDB с сервера
/// символов дал бы CLI другие функции, чем серверу, — по состоянию сети.
pub fn vectre_run(args: &[&str]) -> (bool, String, String) {
    let out = vect_perf::app_dir::test_command(vectre_bin())
        .env(vect_db::SYMBOL_SERVER_ENV, "off")
        .args(args)
        .output()
        .expect("vectre runs");
    (
        out.status.success(),
        String::from_utf8(out.stdout).expect("vectre prints UTF-8"),
        String::from_utf8(out.stderr).expect("vectre prints UTF-8"),
    )
}

/// Адрес как аргумент `vectre`.
pub fn hex(addr: u64) -> String {
    format!("{addr:#x}")
}

/// Точка входа открытого образа.
pub async fn entry(live: &Live, image: &str) -> u64 {
    let r = call(live, "entry", serde_json::json!({ "image": image })).await;
    r.structured_content.unwrap()["addr"].as_u64().expect("the samples have an entry point")
}

fn vectre_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let ours = PathBuf::from(env!("CARGO_BIN_EXE_vectre-mcp"));
        let dir = ours.parent().expect("a binary lives in a directory");
        let mut build = std::process::Command::new(env!("CARGO"));
        build.args(["build", "--workspace", "--bin", "vectre", "--quiet"]);
        // Тем же профилем и выбором пакетов, что и `cargo xtask check|gates`
        // (TGT-1): `release` у ворот, иначе `test` — у него своя отладочная
        // информация, `dev` собрал бы в том же `target/debug` второй граф, с
        // полной; `-p vect-cli` — третий, со своим набором фич.
        let release = dir.file_name().is_some_and(|d| d == "release");
        build.args(["--profile", if release { "release" } else { "test" }]);
        let status = build.status().expect("cargo runs");
        assert!(status.success(), "building vectre");
        let bin = dir.join(format!("vectre{}", std::env::consts::EXE_SUFFIX));
        assert!(bin.exists(), "{} was not built", bin.display());
        bin
    })
}
