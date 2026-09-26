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
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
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
    // TTL — не константа, а мера этой машины и этой сборки. Прежние 5 с
    // (RV-A, ревью 2026-09-26): первый шаг хода (сто вердиктов, первые
    // функции kernel32 — самые тяжёлые) приходил то за 3 с, то позже 4,5 с,
    // и тест падал и в одиночку. Поэтому сначала замер: `step` — сколько
    // до первого шага на сервере без TTL; весь обход kernel32 при
    // `states: 4` — порядка двенадцати таких шагов (37 с против 3 с в
    // debug). TTL = 3 шага: первый шаг обычно успевает до него, а обход —
    // заведомо нет, в debug и release, с нагрузкой и без.
    let step = {
        let live = start_tasks().await;
        let image = open(&live, path).await;
        call(&live, "functions", json!({ "image": image, "limit": 1 })).await;
        let started = Instant::now();
        let id =
            task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 4 })).await);
        loop {
            let info = get_task(&live, &id).await.task;
            assert_eq!(info.status(), TaskStatus::Working, "calibration: {info:?}");
            if info.task.status_message.as_deref().is_some_and(|m| m.contains('/')) {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(300), "calibration: no progress");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let step = started.elapsed();
        live.client.cancel_task(CancelTaskParams::new(id)).await.unwrap();
        step
    };
    let ttl = (step * 3).max(Duration::from_secs(1));
    eprintln!("first step of the walk {step:?}; TTL {ttl:?}");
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

    let created = Instant::now();
    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 4 })).await);
    // До истечения TTL задача только `working`. Первый шаг хода до TTL не
    // обязателен: проверка ниже ловит любую запись после падения, и «0
    // функций» → «100/…» — такая же запись.
    let mut first_progress = None;
    // Опрос — до трёх четвертей TTL: часы TTL на сервере пошли раньше
    // `created`, и запрос у самой границы мог бы застать уже `failed`.
    while created.elapsed() < ttl * 3 / 4 {
        let info = get_task(&live, &id).await.task;
        assert_eq!(info.status(), TaskStatus::Working, "{info:?}");
        if first_progress.is_none()
            && info.task.status_message.as_deref().is_some_and(|m| m.contains('/'))
        {
            first_progress = Some(created.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("first progress after {first_progress:?}");
    tokio::time::sleep(ttl.saturating_sub(created.elapsed()) + Duration::from_millis(100)).await;
    // Первый же запрос к менеджеру после TTL — уборка: задача `failed`,
    // будущее уронено.
    let failed = get_task(&live, &id).await.task;
    assert_eq!(failed.status(), TaskStatus::Failed, "{failed:?}");
    let TaskPayload::Failed { error } = &failed.payload else { panic!("{failed:?}") };
    assert!(error["message"].as_str().unwrap_or_default().contains("TTL"), "{error:?}");
    let message = failed.task.status_message.clone();
    eprintln!("dropped by TTL at {message:?} after {:?}", created.elapsed());

    // Ход больше не пишется: сообщение то же, что в момент падения (обход,
    // не заметивший смерти будущего, шёл бы ещё секунды и писал бы каждые
    // сто функций). Проверяется до патча: патч сам отменил бы снимок через
    // salsa и скрыл бы обход, который никто не остановил.
    // Окно — не меньше двух первых шагов: обход, который не остановился,
    // успел бы записать ход хотя бы раз.
    tokio::time::sleep((step * 2).max(Duration::from_millis(1500))).await;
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
    assert!(patch_wait < Duration::from_secs(5), "the dropped walk held the base {patch_wait:?}");
}

/// Ctrl-C в `main` гасит токен остановки сервера; перепись обычного
/// инструмента (клиент без `tasks`) смотрит на него между функциями и
/// останавливается, хотя токен её запроса без сессии к серверному не
/// привязан: вызов возвращается — ошибкой транспорта или отменой — а не
/// доживает обход до конца.
#[tokio::test(flavor = "multi_thread")]
async fn cancelling_the_shutdown_token_stops_a_plain_census_walk() {
    let Some(path) = sample(KERNEL32) else { return };
    let stop = tokio_util::sync::CancellationToken::new();
    let ws = std::sync::Arc::new(vect_mcp::Workspace::new());
    let server = vect_mcp::VectServer::new(ws.clone()).with_shutdown_token(stop.child_token());
    let live = std::sync::Arc::new(
        common::start_server(
            server,
            vect_mcp::HttpConfig { token: None, port: 0 },
            ClientCapabilities::default(),
        )
        .await,
    );
    let image = open(&live, path).await;
    call(&live, "functions", json!({ "image": image, "limit": 1 })).await;
    let e = common::entry(&live, &image).await;
    let byte = call(&live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let byte =
        u8::from_str_radix(byte.structured_content.unwrap()["hex"].as_str().unwrap(), 16).unwrap();

    let started = Instant::now();
    let walk = {
        let live = live.clone();
        let image = image.clone();
        tokio::spawn(async move {
            try_call(&live, "ssa_census", json!({ "image": image, "states": 1 })).await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.cancel();
    let outcome = tokio::time::timeout(Duration::from_secs(2), walk)
        .await
        .expect("the walk did not stop within 2 s of the shutdown token")
        .unwrap();
    let elapsed = started.elapsed();
    eprintln!("plain ssa_census under shutdown returned after {elapsed:?}: {outcome:?}");
    assert!(outcome.is_err(), "a census cut by shutdown must not look like an answer");

    // Вернулся ответ транспорта — но остановился ли обход? Снимок отпущен,
    // если патч (он ждёт живые снимки) ложится сразу; обход, не заметивший
    // остановки, держал бы базу до конца — секунды.
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();
    let asked = Instant::now();
    let patched = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::task::spawn_blocking(move || slot.patch(e, &[byte ^ 1])),
    )
    .await
    .expect("the walk kept its snapshot after the shutdown token")
    .unwrap()
    .unwrap();
    eprintln!("patch after shutdown landed in {:?}", asked.elapsed());
    assert_eq!(patched.applied, 1);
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
    // Чужой образ — ошибка протокола сразу, а не задача, которая упадёт;
    // `states: 0` — тоже, и тем же путём (`task_for`, не маршрутизатор).
    for (args, message) in [
        (json!({ "image": "img99" }), "no such image: img99"),
        (json!({ "image": "img1", "states": 0 }), "states must be at least 1, got 0"),
    ] {
        let e = try_call(&live, "ssa_census", args).await.unwrap_err();
        match e {
            rmcp::ServiceError::McpError(e) => {
                assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
                assert_eq!(e.message, message);
            }
            other => panic!("{other:?}"),
        }
    }
    // Неизвестная задача — тоже ошибка, не тишина.
    assert!(live.client.get_task(GetTaskParams::new("nonsense")).await.is_err());
}
