//! `vectre-mcp --check` проходит оба пути протокола (владелец 2026-12-02):
//! 2026-07-28 без сессий и старое рукопожатие `initialize`. Отказ любого —
//! провал проверки с именем пути. Отказ пути здесь — сервер за слоем,
//! который не пускает запросы этого пути (как сервер, который его не знает).

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use vect_mcp::check::{RawClient, Route, STATELESS_PROTOCOL, probe, probe_route, verdict};

/// Чем сервер за слоем плох.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// Не пускает запросы пути.
    Refuses(Route),
    /// Выдаёт `Mcp-Session-Id` и пути без сессий.
    IssuesSessions,
    /// Инструмент отказывает: HTTP 200, `result` с `isError: true`.
    ToolFails(&'static str),
}

/// Запрос пути без сессий — с заголовком `MCP-Protocol-Version: 2026-07-28`;
/// у старого пути заголовка нет (первый `initialize`) или он старше.
fn route_of(req: &Request) -> Route {
    let version = req.headers().get("mcp-protocol-version");
    if version.is_some_and(|v| v == STATELESS_PROTOCOL) { Route::Stateless } else { Route::Legacy }
}

async fn faulty(fault: Fault, req: Request, next: Next) -> Response {
    let route = route_of(&req);
    if fault == Fault::Refuses(route) {
        return (StatusCode::BAD_REQUEST, "path not served").into_response();
    }
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap();
    if let Fault::ToolFails(tool) = fault
        && let Ok(call) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && call["method"] == "tools/call"
        && call["params"]["name"] == tool
    {
        return axum::Json(serde_json::json!({
            "jsonrpc": "2.0", "id": call["id"],
            "result": { "content": [{ "type": "text", "text": "broken" }], "isError": true },
        }))
        .into_response();
    }
    let mut reply = next.run(Request::from_parts(parts, Body::from(bytes))).await;
    if fault == Fault::IssuesSessions && route == Route::Stateless {
        reply.headers_mut().insert("mcp-session-id", HeaderValue::from_static("s-1"));
    }
    reply
}

async fn serve(fault: Fault) -> (String, tokio_util::sync::DropGuard) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ws = std::sync::Arc::new(vect_mcp::Workspace::new());
    let server = vect_mcp::VectServer::new(ws);
    let cfg = vect_mcp::HttpConfig { token: None, port, ..Default::default() };
    let app = vect_mcp::router(server, cfg)
        .layer(middleware::from_fn(move |req: Request, next: Next| faulty(fault, req, next)));
    let ct = tokio_util::sync::CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}/mcp"), ct.drop_guard())
}

/// Отказавшие пути проверки сервера с изъяном `fault`; итог называет их — и
/// только их.
async fn failed_paths(fault: Fault) -> Vec<Route> {
    let (url, _guard) = serve(fault).await;
    let mut out = String::new();
    let failed = probe(&url, None, &mut out).await;
    let said = verdict(&failed);
    for route in Route::ALL {
        assert_eq!(said.contains(route.label()), failed.contains(&route), "{said}\n{out}");
    }
    failed
}

#[tokio::test(flavor = "multi_thread")]
async fn both_paths_pass_on_the_server() {
    assert_eq!(failed_paths(Fault::None).await, []);
}

/// Путь без сессий: ни рукопожатия, ни сессии — версия и возможности в
/// каждом запросе, и сервер отвечает на них.
#[tokio::test(flavor = "multi_thread")]
async fn the_stateless_path_carries_version_and_capabilities_in_every_request() {
    let (url, _guard) = serve(Fault::None).await;
    let mut c = RawClient::stateless(&url, None, "stateless-probe");
    let r = c.call("tools/list", serde_json::json!({}), &[]).await.unwrap();
    assert_eq!(r.status, 200, "{}", r.text);
    assert!(r.body.as_ref().is_some_and(|b| b["result"]["tools"].is_array()), "{}", r.text);
    assert_eq!(c.session(), None, "2026-07-28 has no session");
    let r = c.tool("server_info", serde_json::json!({})).await.unwrap();
    assert!(r.body.as_ref().is_some_and(|b| b["result"].is_object()), "{}", r.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_path_fails_the_check_and_the_other_one_does_not() {
    for route in Route::ALL {
        assert_eq!(failed_paths(Fault::Refuses(route)).await, [route]);
    }
}

/// Ни строки «ok» о пути, который ничего не ответил: проверенное печатается
/// после проверки.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_reported_ok_before_it_was_checked() {
    for route in Route::ALL {
        let (url, _guard) = serve(Fault::Refuses(route)).await;
        let mut out = String::new();
        assert!(!probe_route(route, &url, None, &mut out).await);
        assert!(out.lines().all(|l| !l.trim_start().starts_with("ok")), "{out}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_issued_without_a_handshake_fails_the_stateless_path() {
    assert_eq!(failed_paths(Fault::IssuesSessions).await, [Route::Stateless]);
}

/// Отказ инструмента приходит как `result` с `isError` — это не ответ.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_answers_with_an_error_fails_the_check() {
    for tool in ["server_info", "images"] {
        assert_eq!(failed_paths(Fault::ToolFails(tool)).await, Route::ALL);
    }
}
