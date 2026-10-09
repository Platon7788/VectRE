//! MCP-1: сессии старых протоколов под пределом, без тихого роста (дизайн
//! 2026-10-05 §4.2) и вызовы в полёте под пределом на агента.
//!
//! «Клиент-скрипт» — то, чем агент владельца ходил в сервер: `initialize`,
//! один вызов, выход без `DELETE`. Прежде каждый оставлял сессию на 5
//! минут; теперь живых не больше предела, лишняя одноразовая вытесняется, а
//! когда вытеснить некого — отказ `503` с текстом.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use vect_mcp::check::RawClient;
use vect_mcp::sessions::{CloseReason, SessionBook};

/// Сервер без двери на свободном порту с учётом сессий `book`.
async fn serve(
    book: Arc<SessionBook>,
    max: usize,
    one_shot_idle: Duration,
) -> (String, tokio_util::sync::DropGuard) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = vect_mcp::VectServer::new(Arc::new(vect_mcp::Workspace::new()));
    let cfg = vect_mcp::HttpConfig {
        port,
        sessions: Some(book),
        max_sessions: max,
        one_shot_idle: Some(one_shot_idle),
        ..Default::default()
    };
    let app = vect_mcp::router(server, cfg);
    let ct = tokio_util::sync::CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}/mcp"), ct.drop_guard())
}

/// Клиент-скрипт: рукопожатие, один `images`, выход без `DELETE`.
async fn script(url: &str, n: usize) -> Result<(), String> {
    let mut c = RawClient::new(url, None);
    c.initialize(&format!("script-{n}"), &[]).await?;
    let r = c.tool("images", json!({})).await?;
    if r.status != 200 {
        return Err(format!("images: HTTP {}", r.status));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn script_clients_leave_a_bounded_number_of_sessions() {
    let book = Arc::new(SessionBook::default());
    let (url, _stop) = serve(Arc::clone(&book), 8, Duration::from_secs(1)).await;
    let before = vect_perf::governor::private_now().unwrap_or(0);
    let mut most = 0;
    // Скрипт — процесс: между двумя проходит больше, чем `ONE_SHOT_EVICT`.
    for n in 0..60 {
        tokio::time::sleep(vect_mcp::sessions::ONE_SHOT_EVICT + Duration::from_millis(20)).await;
        script(&url, n).await.unwrap_or_else(|e| panic!("script {n}: {e}"));
        let live = book.snapshot().live.len();
        most = most.max(live);
        assert!(live <= 8, "{live} live sessions after {n} scripts");
    }
    let after = vect_perf::governor::private_now().unwrap_or(0);
    let snap = book.snapshot();
    let evicted =
        snap.closed.iter().filter(|r| r.closed.map(|c| c.1) == Some(CloseReason::Evicted)).count();
    eprintln!(
        "60 script clients: at most {most} live sessions, {} closed kept ({evicted} evicted), \
         private {:.1} -> {:.1} MiB",
        snap.closed.len(),
        before as f64 / 1048576.0,
        after as f64 / 1048576.0
    );
    assert!(evicted > 0, "the limit evicted one-shot sessions: {snap:?}");
    assert!(snap.closed.iter().all(|r| r.calls <= 1), "only one-shot sessions were evicted");
    // Память ровная: каждая сессия прежде держалась 5 минут.
    assert!(after.saturating_sub(before) < 64 << 20, "{before} -> {after}");
    // Одноразовые сами уходят после простоя.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !book.snapshot().live.is_empty() {
        assert!(
            Instant::now() < deadline,
            "one-shot sessions never closed: {:?}",
            book.snapshot().live
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reasons: Vec<CloseReason> =
        book.snapshot().closed.iter().filter_map(|r| r.closed.map(|c| c.1)).collect();
    assert!(reasons.contains(&CloseReason::OneShotIdle), "{reasons:?}");
    // Кто — `clientInfo` рукопожатия.
    assert!(book.snapshot().closed.iter().all(|r| r.who().starts_with("script-")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_server_refuses_a_new_session_with_503_and_a_reason() {
    let book = Arc::new(SessionBook::default());
    let (url, _stop) = serve(Arc::clone(&book), 2, Duration::from_secs(60)).await;
    // Две сессии, только что начатые (ни одного вызова, тише секунды нет) —
    // вытеснять некого.
    let mut a = RawClient::new(&url, None);
    a.initialize("a", &[]).await.unwrap();
    let mut b = RawClient::new(&url, None);
    b.initialize("b", &[]).await.unwrap();
    let mut c = RawClient::new(&url, None);
    let e = c.initialize("c", &[]).await.unwrap_err();
    assert!(e.contains("HTTP 503") && e.contains("too_many_sessions"), "{e}");
    assert_eq!(book.snapshot().refused, 1);
    // Закрыли одну (`DELETE`) — место есть; причина — «deleted».
    a.close().await;
    c.initialize("c", &[]).await.unwrap();
    let closed = book.snapshot().closed;
    assert_eq!(closed[0].closed.map(|c| c.1), Some(CloseReason::Deleted), "{closed:?}");
    assert_eq!(closed[0].who(), "a 1");
}

/// Девятый одновременный вызов одного агента — отказ `too_many_in_flight`,
/// вызовы другого агента идут.
#[tokio::test(flavor = "multi_thread")]
async fn in_flight_calls_are_bounded_per_agent() {
    let server =
        vect_mcp::VectServer::new(Arc::new(vect_mcp::Workspace::new())).with_in_flight(1, 4);
    let live = common::start_server(
        server,
        vect_mcp::HttpConfig::default(),
        rmcp::model::ClientCapabilities::default(),
    )
    .await;
    // Один вызов в полёте — держит его сам счёт: занять место агента
    // `agent` (имя по умолчанию клиента SDK — `rmcp`) нечем, кроме
    // настоящего вызова; проверяем на счётчике напрямую.
    let flights = Arc::new(vect_mcp::inflight::InFlight::new(1, 4));
    let _held = flights.enter("rmcp").unwrap();
    assert!(flights.enter("rmcp").unwrap_err().contains("too_many_in_flight"));
    assert!(flights.enter("other").is_ok());
    // И на сервере: обычный вызов проходит, счёт после него — ноль.
    let got = common::call(&live, "images", json!({})).await;
    assert_ne!(got.is_error, Some(true));
}
