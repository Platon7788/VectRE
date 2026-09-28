//! RV-H 21: отмена запроса (`notifications/cancelled`) доходит до самого
//! вычисления.
//!
//! Прежде токен запроса проверялся только перед попыткой `with_db`:
//! начавшийся запрос (первый поиск функций, `decompile` большой функции,
//! поиск по дампу) доживал до конца со снимком в руках, хотя ответа уже
//! никто не ждал, — и его мемо ложились в базу. Теперь отмена поднимает
//! флаг задания потока и локальную отмену salsa снимка: вычисление
//! раскручивается на ближайшем входе в запрос, ничего не запомнив.
//!
//! Без часов: засов `test-hooks` (`hold_next_read_until_stopped`) держит
//! чтение со взятым снимком до замыкания, пока его не остановят, — отмена
//! всегда приходит посреди работы. Мера того, что работа остановлена, —
//! мемо: поиск функций, остановленный отменой, не записан, и следующий
//! `functions` исполняет его заново (отчёт LOG-1 о поиске в `_meta`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::ServiceExt as _;
use rmcp::model::{CallToolRequest, CallToolRequestParams, CallToolResult, ClientRequest};
use rmcp::service::{PeerRequestOptions, RoleClient, RunningService};
use serde_json::json;

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

/// Предохранитель ожиданий по сигналу, не мера скорости.
const HANG: Duration = Duration::from_secs(60);

/// Сервер и клиент в одном процессе, по трубе (как stdio): уведомление
/// `notifications/cancelled` доходит до токена запроса.
async fn piped() -> (RunningService<RoleClient, ()>, Arc<vect_mcp::Workspace>) {
    let ws = Arc::new(vect_mcp::Workspace::new());
    let server = vect_mcp::VectServer::new(Arc::clone(&ws));
    let (to_server, from_client) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(from_client).await.expect("the server starts");
        let _ = running.waiting().await;
    });
    let client = ().serve(to_server).await.expect("the client connects");
    (client, ws)
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    args: serde_json::Value,
) -> CallToolResult {
    client
        .call_tool(
            CallToolRequestParams::new(name)
                .with_arguments(args.as_object().cloned().unwrap_or_default()),
        )
        .await
        .unwrap()
}

/// Отчёты LOG-1 о поиске функций в `_meta` ответа.
fn discovery_reports(r: &CallToolResult) -> usize {
    r.meta
        .as_ref()
        .and_then(|m| m.0.get(vect_mcp::tools::PERF_META))
        .and_then(|v| v.as_array())
        .map_or(0, |a| a.iter().filter(|r| r["phase"] == "discovery").count())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_stops_its_computation() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let (client, ws) = piped().await;
    let opened = call(&client, "open", json!({ "path": NOTEPAD })).await;
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();

    // `functions` на свежем образе — первый поиск функций. Чтение встаёт
    // со снимком до замыкания; отменяем запрос, пока оно стоит.
    let hold = slot.hold_next_read_until_stopped();
    let request = ClientRequest::CallToolRequest(CallToolRequest::new(
        CallToolRequestParams::new("functions")
            .with_arguments(json!({ "image": image }).as_object().cloned().unwrap()),
    ));
    let handle = client
        .peer()
        .send_cancellable_request(request, PeerRequestOptions::no_options())
        .await
        .unwrap();
    let reached = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_reached(HANG)).await.unwrap()
    };
    assert!(reached, "the read never took its snapshot");
    let asked = Instant::now();
    handle.cancel(Some("test".to_owned())).await.unwrap();

    // Отмена дошла до вычисления: засов видит остановку.
    let stopped = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_stopped(HANG)).await.unwrap()
    };
    assert_eq!(stopped, Some(true), "the cancellation never reached the computation");
    // И снимок отпущен сразу: остановленный поиск раскрутился.
    while slot.live_snapshots() > 0 {
        assert!(asked.elapsed() < HANG, "the cancelled read never released its snapshot");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    eprintln!("cancel → snapshot released: {:?}", asked.elapsed());

    // Работа не доделана тайком: поиск функций не запомнен, следующий
    // `functions` исполняет его сам (отчёт о поиске — в его `_meta`).
    let again = call(&client, "functions", json!({ "image": image, "limit": 1 })).await;
    assert_eq!(
        discovery_reports(&again),
        1,
        "the cancelled request finished discovery anyway: {:?}",
        again.meta
    );
    // Сервер жив: третий раз — из мемо.
    let third = call(&client, "functions", json!({ "image": image, "limit": 1 })).await;
    assert_eq!(discovery_reports(&third), 0);
    client.cancel().await.unwrap();
}

/// Будущее `with_db`, уроненное без ответа (задача, уроненная по TTL),
/// останавливает своё вычисление так же, как отмена запроса.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_read_stops_its_computation() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let ws = vect_mcp::Workspace::new();
    let (_, slot) = ws.open(std::path::Path::new(NOTEPAD)).unwrap();
    let hold = slot.hold_next_read_until_stopped();
    let mut read = Box::pin(slot.with_db(tokio_util::sync::CancellationToken::new(), |db, img| {
        vect_db::queries::functions(db, img).len()
    }));
    let first_poll =
        std::future::poll_fn(|cx| std::task::Poll::Ready(read.as_mut().poll(cx))).await;
    assert!(first_poll.is_pending());
    let reached = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_reached(HANG)).await.unwrap()
    };
    assert!(reached);
    drop(read);
    let stopped = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_stopped(HANG)).await.unwrap()
    };
    assert_eq!(stopped, Some(true), "a dropped read kept computing");
    let asked = Instant::now();
    while slot.live_snapshots() > 0 {
        assert!(asked.elapsed() < HANG, "the dropped read never released its snapshot");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Поиск функций не запомнен: следующий вызов исполняет его сам.
    let ran = slot
        .with_db(tokio_util::sync::CancellationToken::new(), |db, img| {
            vect_db::queries::functions_measured(db, img).1.is_some()
        })
        .await
        .unwrap();
    assert!(ran, "the dropped read finished discovery anyway");
}
