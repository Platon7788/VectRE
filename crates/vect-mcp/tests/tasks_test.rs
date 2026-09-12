//! Задачи MCP (SEP-2663): перепись как задача, отмена за полсекунды, ход в
//! `statusMessage`, результат задачи равен обычному ответу.

mod common;

use std::time::{Duration, Instant};

use common::{call, connect, open, start_tasks, text, try_call};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ClientCapabilities,
    ErrorCode, GetTaskParams, GetTaskResult, TaskPayload, TaskStatus,
};
use serde_json::json;

const KERNEL32: &str = r"C:\Windows\System32\kernel32.dll";
const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn sample(path: &'static str) -> Option<&'static str> {
    std::path::Path::new(path).exists().then_some(path).or_else(|| {
        eprintln!("skipping {path}: not present on this host");
        None
    })
}

/// `tools/call` одним запросом — без опроса задачи.
async fn call_once(live: &common::Live, name: &str, args: serde_json::Value) -> CallToolResponse {
    live.client
        .call_tool_once(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(args.as_object().cloned().unwrap_or_default()),
        )
        .await
        .unwrap()
}

fn task_id(response: CallToolResponse) -> String {
    match response {
        CallToolResponse::Task(create) => create.task.task_id,
        other => panic!("expected a task, got {other:?}"),
    }
}

async fn get_task(live: &common::Live, id: &str) -> GetTaskResult {
    live.client.get_task(GetTaskParams::new(id.to_owned())).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_task_frees_the_server() {
    let Some(path) = sample(KERNEL32) else { return };
    let live = start_tasks().await;
    let image = open(&live, path).await;

    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image })).await);
    let created = get_task(&live, &id).await;
    assert_eq!(created.task.status(), TaskStatus::Working);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = Instant::now();
    live.client.cancel_task(CancelTaskParams::new(id.clone())).await.unwrap();
    let mut status = get_task(&live, &id).await.task.status();
    while status != TaskStatus::Cancelled && asked.elapsed() < Duration::from_millis(500) {
        tokio::time::sleep(Duration::from_millis(10)).await;
        status = get_task(&live, &id).await.task.status();
    }
    let latency = asked.elapsed();
    assert_eq!(status, TaskStatus::Cancelled, "not cancelled within {latency:?}");
    assert!(latency <= Duration::from_millis(500), "cancellation took {latency:?}");
    eprintln!("cancel latency: {latency:?}");

    // Сервер жив и отвечает на следующий запрос.
    let r = call(&live, "functions", json!({ "image": image, "limit": 1 })).await;
    assert!(r.structured_content.unwrap()["total"].as_u64().unwrap() > 1000);

    // И снимок отпущен: патч, который ждёт живые снимки, ложится быстро.
    let e = common::entry(&live, &image).await;
    let byte = call(&live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let byte =
        u8::from_str_radix(byte.structured_content.unwrap()["hex"].as_str().unwrap(), 16).unwrap();
    let asked = Instant::now();
    call(&live, "patch", json!({ "image": image, "addr": e, "hex": format!("{:02x}", byte ^ 1) }))
        .await;
    let patch_wait = asked.elapsed();
    eprintln!("patch after cancel landed in {patch_wait:?}");
    assert!(
        patch_wait < Duration::from_secs(5),
        "the cancelled snapshot held the base {patch_wait:?}"
    );
}

/// `TaskManager` роняет будущее задачи по TTL (или на `shutdown`): обход
/// обязан остановиться и отпустить снимок, а ход — перестать писаться в
/// задачу, уже `failed`.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_dropped_by_its_ttl_stops_its_walk_and_releases_the_snapshot() {
    let Some(path) = sample(KERNEL32) else { return };
    // TTL с запасом: тест сначала дожидается первого шага хода (сто
    // вердиктов — треть секунды без нагрузки, секунды под чужой сборкой),
    // и только потом даёт TTL истечь — иначе нечем доказать, что ход
    // перестал писаться.
    let ttl = Duration::from_secs(10);
    let ws = std::sync::Arc::new(vect_mcp::Workspace::new());
    let server = vect_mcp::VectServer::new(ws).with_task_ttl_ms(ttl.as_millis() as u64);
    let live = common::start_server(
        server,
        vect_mcp::HttpConfig { token: None, port: 0 },
        ClientCapabilities::builder().enable_tasks().build(),
    )
    .await;
    let image = open(&live, path).await;
    // Прогрев `functions`: обход шагает с первой миллисекунды.
    call(&live, "functions", json!({ "image": image, "limit": 1 })).await;

    // `states: 1` — секунд восемь и больше: TTL истечёт посреди обхода.
    let created = Instant::now();
    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 1 })).await);
    loop {
        let info = get_task(&live, &id).await.task;
        assert_eq!(info.status(), TaskStatus::Working, "{info:?}");
        if info.task.status_message.as_deref().is_some_and(|m| m.contains('/')) {
            break;
        }
        assert!(created.elapsed() < ttl / 2, "no progress in {:?}", created.elapsed());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(ttl.saturating_sub(created.elapsed()) + Duration::from_millis(100)).await;
    // Первый же запрос к менеджеру после TTL — уборка: задача `failed`,
    // будущее уронено.
    let failed = get_task(&live, &id).await.task;
    assert_eq!(failed.status(), TaskStatus::Failed);
    let TaskPayload::Failed { error } = &failed.payload else { panic!("{failed:?}") };
    assert!(error["message"].as_str().unwrap_or_default().contains("TTL"), "{error:?}");
    let message = failed.task.status_message.clone();
    eprintln!("dropped by TTL at {message:?} after {:?}", created.elapsed());

    // Ход больше не пишется: сообщение то же, что в момент падения (обход,
    // не заметивший смерти будущего, шёл бы ещё секунды и писал бы каждые
    // сто функций). Проверяется до патча: патч сам отменил бы снимок через
    // salsa и скрыл бы обход, который никто не остановил.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let later = get_task(&live, &id).await.task;
    assert_eq!(later.status(), TaskStatus::Failed);
    assert_eq!(later.task.status_message, message, "progress written onto a failed task");

    // И снимок отпущен: патч, который ждёт живые снимки, ложится сразу.
    let e = common::entry(&live, &image).await;
    let byte = call(&live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let byte =
        u8::from_str_radix(byte.structured_content.unwrap()["hex"].as_str().unwrap(), 16).unwrap();
    let asked = Instant::now();
    call(&live, "patch", json!({ "image": image, "addr": e, "hex": format!("{:02x}", byte ^ 1) }))
        .await;
    let patch_wait = asked.elapsed();
    eprintln!("patch after the drop landed in {patch_wait:?}");
    assert!(patch_wait < Duration::from_secs(1), "the dropped walk held the base {patch_wait:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_task_carries_the_plain_answer_and_the_last_progress() {
    let Some(path) = sample(KERNEL32) else { return };
    let live = start_tasks().await;
    let image = open(&live, path).await;
    let total = call(&live, "functions", json!({ "image": image, "limit": 1 }))
        .await
        .structured_content
        .unwrap()["total"]
        .as_u64()
        .unwrap();

    let started = Instant::now();
    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 1 })).await);
    let mut messages: Vec<String> = Vec::new();
    let done = loop {
        let info = get_task(&live, &id).await;
        if let Some(m) = &info.task.task.status_message
            && messages.last() != Some(m)
        {
            messages.push(m.clone());
        }
        if info.task.status().is_terminal() {
            break info.task;
        }
        assert!(started.elapsed() < Duration::from_secs(300), "the task did not finish");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    eprintln!("task finished in {:?}; status messages: {messages:?}", started.elapsed());
    let TaskPayload::Completed { result } = &done.payload else {
        panic!("task ended as {:?}", done.status());
    };
    let from_task: CallToolResult =
        serde_json::from_value(serde_json::Value::Object(result.clone())).unwrap();
    assert_ne!(from_task.is_error, Some(true));
    assert_eq!(
        done.task.status_message.as_deref(),
        Some(format!("{total}/{total} функций").as_str())
    );
    assert!(messages.iter().all(|m| m.ends_with(" функций")), "{messages:?}");

    // Клиент без `tasks` получает обычный ответ тем же вычислением.
    let plain = connect(&live.url, ClientCapabilities::default()).await;
    let from_plain =
        plain
            .call_tool(CallToolRequestParams::new("ssa_census").with_arguments(
                json!({ "image": image, "states": 1 }).as_object().cloned().unwrap(),
            ))
            .await
            .unwrap();
    assert_eq!(text(&from_task), text(&from_plain));
    assert_eq!(from_task.structured_content, from_plain.structured_content);
    plain.cancel().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn census_is_a_task_only_past_the_threshold_and_a_bad_image_is_refused_at_once() {
    let live = start_tasks().await;
    if let Some(path) = sample(NOTEPAD) {
        let image = open(&live, path).await;
        // 451 функция — меньше порога: обычный ответ и клиенту с `tasks`.
        match call_once(&live, "census", json!({ "image": image })).await {
            CallToolResponse::Complete(r) => assert_ne!(r.is_error, Some(true)),
            other => panic!("notepad census should answer in place, got {other:?}"),
        }
        // А перепись SSA — задача всегда.
        let id =
            task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 1 })).await);
        let started = Instant::now();
        loop {
            let info = get_task(&live, &id).await;
            if info.task.status().is_terminal() {
                assert_eq!(info.task.status(), TaskStatus::Completed);
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(120));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    if let Some(path) = sample(KERNEL32) {
        let image = open(&live, path).await;
        let id = task_id(call_once(&live, "census", json!({ "image": image })).await);
        live.client.cancel_task(CancelTaskParams::new(id)).await.unwrap();
    }
    // Чужой образ — ошибка протокола сразу, а не задача, которая упадёт.
    let e = try_call(&live, "ssa_census", json!({ "image": "img99" })).await.unwrap_err();
    match e {
        rmcp::ServiceError::McpError(e) => {
            assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
            assert_eq!(e.message, "no such image: img99");
        }
        other => panic!("{other:?}"),
    }
    // Неизвестная задача — тоже ошибка, не тишина.
    assert!(live.client.get_task(GetTaskParams::new("nonsense")).await.is_err());
}
