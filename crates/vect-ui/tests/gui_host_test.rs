//! GUI-хост MCP (MG-3, спек MG §4.3, §13, §14, §15) на настоящем `App` без
//! окна: жизненный цикл, дверь, идентичность вкладок.
//!
//! - выключен по умолчанию; включение — слушатель на `127.0.0.1` с токеном
//!   (сгенерированным), выключение — порт свободен;
//! - занятый порт — понятная ошибка в состоянии хоста, не паника; «
//!   Перезапустить» — повтор;
//! - токен: без него, с чужим, с пустым — `401`; чужой `Origin` — `403`;
//!   «Сгенерировать заново» — старый токен больше не открывает;
//! - вкладку закрыли — «no such image: imgN (closed in the GUI)»; открыли
//!   заново — тот же `imgN`, новая эпоха, свежая база;
//! - выключение хоста и выход из GUI посреди долгого вызова — клиент
//!   получает ошибку за секунды, не «успех» и не вечное ожидание.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::{HANG, call, connect, corpus, protocol_error, text, try_call, try_connect};
use serde_json::json;
use vect_ui::harness::{GuiHarness, HarnessOptions, HostState};

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}"#;

/// Предел ошибки клиенту после выключения / выхода (спек MG §16.2: < 3 с).
const CLOSE_BOUND: Duration = Duration::from_secs(3);

/// `initialize` голым `reqwest` с заголовками `extra` — статус.
async fn initialize_status(url: &str, extra: &[(&str, &str)]) -> reqwest::StatusCode {
    let mut req = common::http(None)
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(INITIALIZE);
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    req.send().await.expect("the server answers").status()
}

fn running(h: &GuiHarness) -> SocketAddr {
    match h.wait_host(HANG) {
        HostState::Running(addr) => addr,
        other => panic!("the host does not listen: {other:?}"),
    }
}

#[test]
fn the_host_is_off_by_default_and_frees_its_port_when_disabled() {
    let h = GuiHarness::start_with(HarnessOptions { host: false, ..HarnessOptions::default() });
    assert_eq!(h.wait_host(HANG), HostState::Off);
    assert_eq!(h.token(), None, "no token before the first enable");

    h.set_host(true);
    let addr = running(&h);
    assert!(addr.ip().is_loopback(), "{addr}");
    assert!(h.token().is_some(), "the first enable generates a token");

    h.set_host(false);
    // F27: «выключить» видно сразу — не прежнее «слушает», пока поток хоста
    // не дошёл до команды (`wait_host` принял бы его за итог).
    assert!(!matches!(h.host(), HostState::Running(_)), "{:?}", h.host());
    assert_eq!(h.wait_host(HANG), HostState::Off);
    std::net::TcpListener::bind(addr).expect("the port is free after disabling");
    assert!(h.shutdown());
}

#[test]
fn a_busy_port_is_a_clear_error_and_restart_retries() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let h = GuiHarness::start_with(HarnessOptions { port, ..HarnessOptions::default() });
    match h.wait_host(HANG) {
        HostState::Failed(err) => {
            assert!(err.contains(&format!("127.0.0.1:{port} is busy")), "{err}");
        }
        other => panic!("expected a failure on a busy port, got {other:?}"),
    }
    drop(taken);
    h.restart_host();
    assert_eq!(running(&h).port(), port, "«Restart» retries on the same port");
    assert!(h.shutdown());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_guards_the_door_and_a_new_one_locks_the_old_out() {
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).expect("the host listens");
    let token = h.token().expect("a token");
    assert_eq!(token.len(), 32, "128 bits in hex");

    let unauthorized = reqwest::StatusCode::UNAUTHORIZED;
    assert_eq!(initialize_status(&url, &[]).await, unauthorized);
    assert_eq!(initialize_status(&url, &[("Authorization", "Bearer nope")]).await, unauthorized);
    assert_eq!(initialize_status(&url, &[("Authorization", "Bearer ")]).await, unauthorized);
    let bearer = format!("Bearer {token}");
    assert_eq!(
        initialize_status(&url, &[("Authorization", &bearer), ("Origin", "http://evil.example")])
            .await,
        reqwest::StatusCode::FORBIDDEN,
        "a foreign Origin (DNS rebinding) is refused"
    );
    assert_eq!(
        initialize_status(&url, &[("Authorization", &bearer), ("Origin", "null")]).await,
        reqwest::StatusCode::FORBIDDEN
    );
    let client = connect(&url, Some(&token)).await;
    assert_eq!(text(&call(&client, "images", json!({})).await), "no images open\n");

    // «Сгенерировать заново»: слушатель перезапущен, старый токен — 401.
    tokio::task::block_in_place(|| h.regenerate_token());
    let url = tokio::task::block_in_place(|| {
        let deadline = Instant::now() + HANG;
        loop {
            if h.token().as_deref() != Some(token.as_str())
                && let HostState::Running(addr) = h.wait_host(HANG)
            {
                break format!("http://{addr}/mcp");
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let fresh = h.token().expect("a new token");
    assert_ne!(fresh, token);
    assert_eq!(initialize_status(&url, &[("Authorization", &bearer)]).await, unauthorized);
    assert!(try_connect(&url, Some(&token)).await.is_err());
    let client = connect(&url, Some(&fresh)).await;
    assert_eq!(text(&call(&client, "images", json!({})).await), "no images open\n");
    drop(client);
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}

/// Спек MG §4.3, §15: `imgN` — по пути файла; вкладку закрыли — отказ с
/// «closed in the GUI»; открыли заново — тот же `imgN` на новой эпохе.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_tab_is_named_closed_and_a_reopened_one_keeps_its_img_n() {
    let Some(path) = corpus("calls-x64-O2.exe") else { return };
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).unwrap();
    let client = connect(&url, h.token().as_deref()).await;
    let opened = call(&client, "open", json!({ "path": path.display().to_string() })).await;
    assert_eq!(opened.structured_content.unwrap()["image"], "calls-x64-O2.exe");
    let first = tokio::task::block_in_place(|| h.tab(&path)).expect("the tab");
    assert!(first.slot);

    tokio::task::block_in_place(|| h.close_tab(first.image_id));
    let e = protocol_error(try_call(&client, "entry", json!({ "image": "img1" })).await);
    assert_eq!(e, "no such image: img1 (closed in the GUI)");
    let listed = call(&client, "images", json!({})).await;
    assert_eq!(text(&listed), "no images open\n");

    tokio::task::block_in_place(|| {
        h.open(&path);
        assert!(h.wait_tab(&path, HANG).is_some());
    });
    let got = call(&client, "entry", json!({ "image": "img1" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let listed = call(&client, "images", json!({})).await;
    assert!(text(&listed).starts_with("calls-x64-O2.exe"), "{}", text(&listed));
    drop(client);
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}

/// Долгий вызов агента: перепись системного образа (в debug — десятки
/// секунд). `None` — образа нет на хосте.
fn long_sample() -> Option<String> {
    let p = r"C:\Windows\System32\kernel32.dll";
    if std::path::Path::new(p).is_file() {
        Some(p.to_owned())
    } else {
        vect_image::test_input::missing(format_args!("{p}: not present"));
        None
    }
}

/// Запустить долгий вызов и вернуть его задачу, когда он уже идёт.
async fn long_call(
    client: std::sync::Arc<common::Client>,
    image: &str,
) -> tokio::task::JoinHandle<(Result<rmcp::model::CallToolResult, rmcp::ServiceError>, Instant)> {
    let image = image.to_owned();
    let task = tokio::spawn(async move {
        let r = try_call(&client, "ssa_census", json!({ "image": image, "states": 2 })).await;
        (r, Instant::now())
    });
    // Вызов дошёл до пула и считает.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    task
}

fn describe(r: &Result<rmcp::model::CallToolResult, rmcp::ServiceError>) -> String {
    match r {
        Err(e) => format!("error: {e}"),
        Ok(r) => format!("is_error: {}", text(r)),
    }
}

fn is_clean_error(r: &Result<rmcp::model::CallToolResult, rmcp::ServiceError>) -> bool {
    match r {
        Err(_) => true,
        Ok(r) => r.is_error == Some(true),
    }
}

/// Спек MG §13: выключили хост посреди вызова — клиент получает ошибку за
/// секунды; GUI работает дальше, включение — снова слушает.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_the_host_mid_request_answers_with_an_error() {
    let Some(sample) = long_sample() else { return };
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).unwrap();
    let client = std::sync::Arc::new(connect(&url, h.token().as_deref()).await);
    let image = call(&client, "open", json!({ "path": sample })).await.structured_content.unwrap()
        ["image"]
        .as_str()
        .unwrap()
        .to_owned();
    let task = long_call(std::sync::Arc::clone(&client), &image).await;
    let t0 = Instant::now();
    tokio::task::block_in_place(|| h.set_host(false));
    let (result, at) =
        tokio::time::timeout(CLOSE_BOUND * 2, task).await.expect("an answer").unwrap();
    if at < t0 {
        println!("the census finished before the host stopped — nothing to check");
    } else {
        println!("MG-3: disabling mid-request answered the client in {:?}", at - t0);
        assert!(at - t0 < CLOSE_BOUND, "{:?}", at - t0);
        assert!(is_clean_error(&result), "{result:?}");
        println!("MG-3: the client saw {}", describe(&result));
    }
    assert_eq!(tokio::task::block_in_place(|| h.wait_host(HANG)), HostState::Off);
    tokio::task::block_in_place(|| h.set_host(true));
    let _ = tokio::task::block_in_place(|| running(&h));
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}

/// Спек MG §13: выход из GUI посреди вызова — ошибка клиенту за секунды,
/// пул и писатель остановлены в срок.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_gui_mid_request_answers_with_an_error() {
    let Some(sample) = long_sample() else { return };
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).unwrap();
    let client = std::sync::Arc::new(connect(&url, h.token().as_deref()).await);
    let image = call(&client, "open", json!({ "path": sample })).await.structured_content.unwrap()
        ["image"]
        .as_str()
        .unwrap()
        .to_owned();
    let task = long_call(std::sync::Arc::clone(&client), &image).await;
    let t0 = Instant::now();
    let stopped = tokio::task::block_in_place(|| h.shutdown());
    let exit = t0.elapsed();
    let (result, at) =
        tokio::time::timeout(CLOSE_BOUND * 2, task).await.expect("an answer").unwrap();
    println!("MG-3: GUI exit mid-request took {exit:?}");
    if at < t0 {
        println!("the census finished before the exit — nothing to check");
    } else {
        println!("MG-3: the client got its answer {:?} after the exit began", at - t0);
        assert!(at - t0 < CLOSE_BOUND, "{:?}", at - t0);
        assert!(is_clean_error(&result), "{result:?}");
        println!("MG-3: the client saw {}", describe(&result));
    }
    assert!(stopped, "the pool stopped in time");
}
