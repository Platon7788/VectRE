//! Дверь: токен `Bearer`, `Origin`/`Host` от SDK, только loopback.
//!
//! Коды — те, что отдают слой токена (`401`) и `StreamableHttpService`
//! (`403` на чужой `Origin` или `Host`); тест фиксирует их, чтобы смена
//! поведения SDK не прошла незамеченной.

mod common;

use common::{call, start_server_with_http, start_with, text};
use reqwest::header::{HeaderMap, HeaderValue};
use rmcp::model::ClientCapabilities;

const TOKEN: &str = "t";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#;

fn raw() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a reqwest client")
}

/// `initialize` голым `reqwest`, с заголовками `extra`, — статус ответа.
async fn initialize_status(url: &str, extra: &[(&str, &str)]) -> reqwest::StatusCode {
    let mut req = raw()
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(INITIALIZE);
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    req.send().await.expect("the server answers").status()
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_token_the_door_is_closed_with_it_the_tools_work() {
    // Клиент SDK, у которого `Authorization` — в заголовках по умолчанию.
    let mut headers = HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {TOKEN}")).unwrap(),
    );
    let live = start_server_with_http(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new())),
        vect_mcp::HttpConfig { token: Some(TOKEN.to_owned()), port: 0, ..Default::default() },
        ClientCapabilities::default(),
        reqwest::Client::builder().default_headers(headers).build().unwrap(),
    )
    .await;
    let images = call(&live, "images", serde_json::json!({})).await;
    assert_eq!(
        text(&images),
        "no images open
"
    );

    // Без заголовка — 401 с `WWW-Authenticate: Bearer`, до всякого MCP.
    let resp = raw()
        .post(&live.url)
        .header("Content-Type", "application/json")
        .body(INITIALIZE)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get("www-authenticate").and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    // Чужой токен и чужая схема — тоже 401.
    assert_eq!(
        initialize_status(&live.url, &[("Authorization", "Bearer nope")]).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        initialize_status(&live.url, &[("Authorization", "Basic dDp0")]).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    // Схема без учёта регистра.
    assert_eq!(
        initialize_status(&live.url, &[("Authorization", "bearer t")]).await,
        reqwest::StatusCode::OK
    );
    // GET без токена — тоже дверь, не `405` транспорта.
    let get = raw().get(&live.url).send().await.unwrap();
    assert_eq!(get.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_origin_or_host_is_forbidden_and_a_loopback_one_is_not() {
    let live =
        start_with(vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() }).await;
    let port = live.url.rsplit_once(':').unwrap().1.trim_end_matches("/mcp");
    assert_eq!(
        initialize_status(&live.url, &[("Origin", "http://evil.example")]).await,
        reqwest::StatusCode::FORBIDDEN
    );
    // Тот же хост, другой порт — другой origin; `null` (страница с
    // `file://`, песочница) — тоже чужой: ни один клиент его не шлёт.
    for bad in ["http://127.0.0.1:1", "null"] {
        assert_eq!(
            initialize_status(&live.url, &[("Origin", bad)]).await,
            reqwest::StatusCode::FORBIDDEN,
            "{bad}"
        );
    }
    for ok in [format!("http://127.0.0.1:{port}"), format!("http://localhost:{port}")] {
        assert_eq!(
            initialize_status(&live.url, &[("Origin", &ok)]).await,
            reqwest::StatusCode::OK,
            "{ok}"
        );
    }
    // `Host` — значение SDK по умолчанию: loopback, любой порт.
    assert_eq!(
        initialize_status(&live.url, &[("Host", "evil.example")]).await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        initialize_status(&live.url, &[("Host", "localhost:7391")]).await,
        reqwest::StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_the_token_is_told_to_authenticate() {
    // Клиент SDK без заголовка: транспорт видит `401` + `WWW-Authenticate`
    // и отдаёт `AuthRequired`, а не невнятный обрыв.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new()));
    let app = vect_mcp::router(
        server,
        vect_mcp::HttpConfig { token: Some(TOKEN.to_owned()), port, ..Default::default() },
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let transport = rmcp::transport::StreamableHttpClientTransport::with_client(
        raw(),
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(url),
    );
    let Err(err) = rmcp::ServiceExt::serve((), transport).await else {
        panic!("a client without the token got in");
    };
    let shown = format!("{err:?}");
    assert!(shown.contains("AuthRequired"), "{shown}");
    assert!(shown.contains("Bearer"), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_token_the_origin_check_comes_after_the_door() {
    let mut headers = HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {TOKEN}")).unwrap(),
    );
    let live = start_server_with_http(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new())),
        vect_mcp::HttpConfig { token: Some(TOKEN.to_owned()), port: 0, ..Default::default() },
        ClientCapabilities::default(),
        reqwest::Client::builder().default_headers(headers).build().unwrap(),
    )
    .await;
    // Чужой origin без токена — 401: дверь раньше проверки SDK.
    assert_eq!(
        initialize_status(&live.url, &[("Origin", "http://evil.example")]).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        initialize_status(
            &live.url,
            &[("Origin", "http://evil.example"), ("Authorization", "Bearer t")]
        )
        .await,
        reqwest::StatusCode::FORBIDDEN
    );
}

/// `vectre-mcp` с собственным каталогом приложения (MCP-1): ключи агентов
/// и файл обнаружения — во временном каталоге, файлы пользователя тест не
/// трогает никогда; каталог свежий — первый старт печатает ключ `default`.
fn server_command() -> std::process::Command {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vect-mcp-security-app-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the app dir");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_vectre-mcp"));
    cmd.env(vect_mcp::credentials::APP_DIR_ENV, dir);
    cmd
}

#[test]
fn a_non_loopback_listen_address_is_refused_at_start() {
    let out =
        server_command().args(["--listen", "0.0.0.0:7391"]).output().expect("vectre-mcp runs");
    assert!(!out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("only loopback"), "{stderr}");
    assert!(stderr.contains("0.0.0.0:7391"), "{stderr}");
    assert!(out.stdout.is_empty(), "stdout must stay silent: {:?}", out.stdout);
}

/// RV-H 35: `--token ""` прежде выключал проверку (пускал `Bearer ` с
/// пустым токеном); теперь пустой или с пробелом — отказ при старте, до
/// прослушивания. Выключить проверку — только `--no-token`.
#[test]
fn an_empty_token_is_refused_at_start() {
    for bad in ["", "   ", "two words"] {
        let mut child = server_command()
            .args(["--listen", "127.0.0.1:0", "--token", bad])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("vectre-mcp runs");
        // Принятый токен — сервер слушает и не выходит: не ждать его вечно.
        let started = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > std::time::Duration::from_secs(20) {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success(), "--token {bad:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--token"), "{stderr}");
        assert!(!stderr.contains("listening on"), "--token {bad:?} got served: {stderr}");
    }
}

/// Пустой токен, данный слою в обход `main`, закрывает дверь для всех, а
/// не открывает её.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_token_in_the_config_admits_nobody() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = vect_mcp::router(
        vect_mcp::VectServer::new(std::sync::Arc::new(vect_mcp::Workspace::new())),
        vect_mcp::HttpConfig { token: Some(String::new()), port, ..Default::default() },
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://127.0.0.1:{port}/mcp");
    for auth in [&[("Authorization", "Bearer ")][..], &[("Authorization", "Bearer")], &[]] {
        assert_eq!(
            initialize_status(&url, auth).await,
            reqwest::StatusCode::UNAUTHORIZED,
            "{auth:?}"
        );
    }
}

#[test]
fn a_generated_token_is_printed_at_start_and_is_32_hex_digits() {
    // Порт 0: ядро выдаёт свободный; сервер печатает адрес и токен и
    // ждёт — его убивают, прочитав stderr до второй строки.
    use std::io::{BufRead as _, BufReader};
    let mut child = server_command()
        .args(["--listen", "127.0.0.1:0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("vectre-mcp runs");
    // Строки stderr — через канал с пределом: сервер, не напечатавший
    // токена, не держит тест вечно.
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut listening = None;
    let mut token = None;
    while let Ok(line) = rx.recv_timeout(std::time::Duration::from_secs(60)) {
        if let Some(rest) = line.strip_prefix("vectre-mcp: listening on ") {
            listening = Some(rest.to_owned());
        } else if let Some(rest) = line.strip_prefix("vectre-mcp: token ") {
            token = Some(rest.to_owned());
        }
        if listening.is_some() && token.is_some() {
            break;
        }
    }
    child.kill().unwrap();
    let _ = child.wait();
    let listening = listening.expect("the address line");
    assert!(
        listening.starts_with("http://127.0.0.1:") && listening.ends_with("/mcp"),
        "{listening}"
    );
    let token = token.expect("the token line");
    assert_eq!(token.len(), 32, "{token}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");
}
