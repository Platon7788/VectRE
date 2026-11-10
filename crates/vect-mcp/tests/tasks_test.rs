//! Задачи MCP (SEP-2663): перепись как задача, отмена за полсекунды, ход в
//! `statusMessage`, результат задачи равен обычному ответу.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{call, connect, open, start_tasks, text, try_call};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ClientCapabilities,
    ErrorCode, GetTaskParams, GetTaskResult, TaskPayload, TaskStatus,
};
use serde_json::json;
use vect_mcp::test_hooks::WalkGate;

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

/// Предохранитель ожиданий по сигналу: не мера скорости, а граница, за
/// которой ожидание считается зависанием.
const HANG: Duration = Duration::from_secs(300);

/// Сервер задач с засовом в обходах переписи (`test-hooks`) и его
/// `Workspace` — тесту нужны слоты (счёт живых снимков, журнал патчей).
async fn start_gated(
    server: impl FnOnce(vect_mcp::VectServer) -> vect_mcp::VectServer,
    gate: &Arc<WalkGate>,
    caps: ClientCapabilities,
) -> (common::Live, Arc<vect_mcp::Workspace>) {
    let ws = Arc::new(vect_mcp::Workspace::new());
    let live = common::start_server(
        server(vect_mcp::VectServer::new(ws.clone()).with_walk_gate(gate.clone())),
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        caps,
    )
    .await;
    (live, ws)
}

/// Засов на двух шагах хода: к нему задача уже сообщила `200/…`.
fn gate() -> Arc<WalkGate> {
    WalkGate::after(2 * vect_mcp::PROGRESS_EVERY)
}

/// Ждать, пока обход дойдёт до засова: обход идёт, снимок взят.
async fn reached(gate: &Arc<WalkGate>) {
    let g = gate.clone();
    let hit = tokio::task::spawn_blocking(move || g.wait_reached(HANG)).await.unwrap();
    assert!(hit, "the walk never reached function {}", gate.at());
}

/// Патч точки входа до обхода: с него журнал слота считает каждый
/// исполненный `cfg`. Полный обход переписи исполняет `cfg` каждой функции
/// (kernel32: 2631 из 2631), остановленный — только пройденных. Возвращает
/// число функций.
async fn arm_ledger(live: &common::Live, image: &str) -> usize {
    let total = call(live, "functions", json!({ "image": image, "limit": 1 })).await;
    let total = total.structured_content.unwrap()["total"].as_u64().unwrap() as usize;
    let e = common::entry(live, image).await;
    let byte = call(live, "bytes", json!({ "image": image, "addr": e, "len": 1 })).await;
    let byte =
        u8::from_str_radix(byte.structured_content.unwrap()["hex"].as_str().unwrap(), 16).unwrap();
    call(live, "patch", json!({ "image": image, "addr": e, "hex": format!("{:02x}", byte ^ 1) }))
        .await;
    total
}

/// Ждать, пока слот отпустит все снимки; сколько `cfg` исполнилось с
/// патча [`arm_ledger`] — к этому моменту журнал уже записан.
async fn released(slot: &vect_mcp::ImageSlot) -> usize {
    let t = Instant::now();
    while slot.live_snapshots() > 0 {
        assert!(t.elapsed() < HANG, "the walk never released its snapshot");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    slot.patches()[0].reexecuted_since.cfg
}

/// Обход остановился сам, на проверке сразу за засовом: ни одной функции
/// после него, снимок отпущен, `cfg` исполнен не у всех.
async fn stopped_at_the_gate(slot: &vect_mcp::ImageSlot, gate: &WalkGate, total: usize) {
    let walked = released(slot).await;
    eprintln!("the walk computed the CFG of {walked} of {total} functions");
    assert_eq!(gate.furthest(), gate.at(), "the walk went past the gate after it was stopped");
    assert!(walked < total, "the walk went on to the end: {walked}/{total}");
}

/// Отмена задачи освобождает сервер: задача `cancelled`, обход остановился
/// посреди и отпустил снимок, сервер отвечает. RV-F2: обход держит засов
/// (`test-hooks`), пока задача не отменена, — «обход кончился раньше
/// отмены» невозможен, и счёт работы точен: ровно до засова.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_task_frees_the_server() {
    let Some(path) = sample(KERNEL32) else { return };
    let gate = gate();
    let (live, ws) =
        start_gated(|s| s, &gate, ClientCapabilities::builder().enable_tasks().build()).await;
    let image = open(&live, path).await;
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();
    let total = arm_ledger(&live, &image).await;

    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image })).await);
    reached(&gate).await;
    let asked = Instant::now();
    live.client.cancel_task(CancelTaskParams::new(id.clone())).await.unwrap();
    let mut status = get_task(&live, &id).await.task.status();
    while status == TaskStatus::Working {
        assert!(asked.elapsed() < HANG, "never cancelled");
        tokio::time::sleep(Duration::from_millis(10)).await;
        status = get_task(&live, &id).await.task.status();
    }
    assert_eq!(status, TaskStatus::Cancelled);
    eprintln!("cancel latency: {:?}", asked.elapsed());
    // Задача отменена, пока обход стоит: снимок ещё у него.
    assert!(slot.live_snapshots() > 0, "the held walk lost its snapshot");
    gate.release();
    stopped_at_the_gate(&slot, &gate, total).await;

    // Сервер жив и отвечает на следующий запрос; патч ложится.
    let r = call(&live, "functions", json!({ "image": image, "limit": 1 })).await;
    assert!(r.structured_content.unwrap()["total"].as_u64().unwrap() > 1000);
    let e = common::entry(&live, &image).await;
    call(&live, "patch", json!({ "image": image, "addr": e, "hex": "cc" })).await;
    assert_eq!(slot.patch_count(), 2);
}

/// Задача живёт после падения по TTL столько же, сколько TTL (`rmcp`
/// хранит итог ещё TTL); за это время тест дочитывает её итог после
/// отпускания засова — микросекунды работы. Это не мера скорости обхода:
/// обход держит засов, и истечь TTL обязан, пока задача `working`.
const TTL: Duration = Duration::from_secs(5);

/// `TaskManager` роняет будущее задачи по TTL: обход обязан остановиться и
/// отпустить снимок, а ход — перестать писаться в задачу, уже `failed`.
///
/// RV-F2: без часов. Прежние версии (RV-A, RV-F1) калибровали TTL по
/// первому шагу обхода и надеялись, что обход дольше трёх шагов, — под
/// нагрузкой kernel32 обходился за 25,5 с при TTL 26,6 с, и задача честно
/// становилась `completed`. Теперь обход стоит на засове (`test-hooks`),
/// пока тест не отпустит: к истечению TTL задача заведомо `working`.
/// TTL у `rmcp` проверяется лениво — на `tasks/get` / `tasks/cancel` /
/// создании задачи, — и до засова тест менеджер не спрашивает, так что
/// уронить задачу раньше, чем обход дошёл до засова, нечему.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_dropped_by_its_ttl_stops_its_walk_and_releases_the_snapshot() {
    let Some(path) = sample(KERNEL32) else { return };
    let gate = gate();
    let (live, ws) = start_gated(
        |s| s.with_task_ttl_ms(TTL.as_millis() as u64),
        &gate,
        ClientCapabilities::builder().enable_tasks().build(),
    )
    .await;
    let image = open(&live, path).await;
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();
    let total = arm_ledger(&live, &image).await;

    let created = Instant::now();
    let id = task_id(call_once(&live, "ssa_census", json!({ "image": image, "states": 4 })).await);
    reached(&gate).await;
    eprintln!("the walk reached function {} after {:?}", gate.at(), created.elapsed());
    // Часы TTL на сервере пошли раньше `created`: дождаться его здесь —
    // значит на сервере он точно истёк.
    tokio::time::sleep(TTL.saturating_sub(created.elapsed())).await;
    // Первый же запрос к менеджеру после TTL — уборка: задача `failed`,
    // будущее уронено, страж погасил токен обхода.
    let failed = get_task(&live, &id).await.task;
    assert_eq!(failed.status(), TaskStatus::Failed, "{failed:?}");
    let TaskPayload::Failed { error } = &failed.payload else { panic!("{failed:?}") };
    assert!(error["message"].as_str().unwrap_or_default().contains("TTL"), "{error:?}");
    let message = failed.task.status_message.clone();
    eprintln!("dropped by TTL at {message:?}");
    // Обход ещё стоит на засове, снимок у него: остановить его теперь
    // может только погашенный токен, не конец работы и не патч.
    assert!(slot.live_snapshots() > 0, "the held walk lost its snapshot");
    gate.release();
    stopped_at_the_gate(&slot, &gate, total).await;
    // Ход больше не пишется: сообщение — то же, что в момент падения.
    let later = get_task(&live, &id).await.task;
    assert_eq!(later.status(), TaskStatus::Failed);
    assert_eq!(later.task.status_message, message, "progress written onto a failed task");

    // Базу никто не держит: патч ложится.
    let e = common::entry(&live, &image).await;
    call(&live, "patch", json!({ "image": image, "addr": e, "hex": "cc" })).await;
    assert_eq!(slot.patch_count(), 2);
}

/// Ctrl-C в `main` гасит токен остановки сервера; перепись обычного
/// инструмента (клиент без `tasks`) смотрит на него между функциями и
/// останавливается, хотя токен её запроса без сессии к серверному не
/// привязан: вызов возвращается — ошибкой транспорта или отменой — а не
/// доживает обход до конца. RV-F2: токен гасится, пока обход стоит на
/// засове.
#[tokio::test(flavor = "multi_thread")]
async fn cancelling_the_shutdown_token_stops_a_plain_census_walk() {
    let Some(path) = sample(KERNEL32) else { return };
    let stop = tokio_util::sync::CancellationToken::new();
    let gate = gate();
    let (live, ws) =
        start_gated(|s| s.with_shutdown_token(stop.child_token()), &gate, Default::default()).await;
    let live = Arc::new(live);
    let image = open(&live, path).await;
    let slot = ws.get(&vect_mcp::ImageId(image.clone())).unwrap();
    let total = arm_ledger(&live, &image).await;
    let e = common::entry(&live, &image).await;

    let walk = {
        let live = live.clone();
        let image = image.clone();
        tokio::spawn(async move {
            try_call(&live, "ssa_census", json!({ "image": image, "states": 1 })).await
        })
    };
    reached(&gate).await;
    let t = Instant::now();
    stop.cancel();
    gate.release();
    let outcome = tokio::time::timeout(HANG, walk)
        .await
        .expect("the walk did not return after the shutdown token")
        .unwrap();
    eprintln!("plain ssa_census under shutdown returned after {:?}: {outcome:?}", t.elapsed());
    assert!(outcome.is_err(), "a census cut by shutdown must not look like an answer");

    // Вернулся ответ транспорта — но остановился ли обход? Снимок отпущен,
    // и за засов обход не прошёл.
    stopped_at_the_gate(&slot, &gate, total).await;
    let patched =
        tokio::task::spawn_blocking(move || slot.patch(e, &[0xcc])).await.unwrap().unwrap();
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
    // LOG-1: итог задачи и обычный ответ несут отчёт об обходе в `_meta`
    // (поиск функций уже был — его отчёта нет).
    for r in [&from_task, &from_plain] {
        let items = r.meta.as_ref().and_then(|m| m.0.get("vectre/perf")).expect("_meta perf");
        let items = items.as_array().expect("an array");
        assert_eq!(items.len(), 1, "{items:?}");
        let machine = items[0]["machine"].as_str().expect("machine line");
        assert!(machine.starts_with("perf v=5 phase=ssa_census image=kernel32.dll "), "{machine}");
        let done = format!(" done={total} failed=0 cancelled=0 total={total} ");
        assert!(machine.contains(&done), "{machine}");
    }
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
