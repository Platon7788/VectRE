//! Журнал вызовов (MG-2, спек MG §9.1–9.2): одна запись на каждый вызов при
//! любом исходе — ответ, отказ (`is_error`), ошибка протокола, сбой,
//! отмена, завершённая задача, чтение ресурса; сводка аргументов не несёт
//! больших данных; ожидание в очереди пула GUI — в записи.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Live, call, start_server, text, try_call};
use rmcp::ServiceExt as _;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, ClientCapabilities, ClientRequest,
    ReadResourceRequestParams,
};
use rmcp::service::PeerRequestOptions;
use serde_json::json;
use vect_mcp::journal::{CallKind, CallRecord, CallSink, Outcome, SUMMARY_MAX, WriteChange};
use vect_mcp::testkit::{FakeGuiLink, HoldUntil};
use vect_mcp::{VectServer, Workspace};

const HANG: Duration = Duration::from_secs(120);

/// Приёмник, копящий записи.
#[derive(Default)]
struct Collect(Mutex<Vec<CallRecord>>);

impl CallSink for Collect {
    fn record(&self, rec: CallRecord) {
        self.0.lock().unwrap().push(rec);
    }
}

impl Collect {
    fn all(&self) -> Vec<CallRecord> {
        self.0.lock().unwrap().clone()
    }

    fn last(&self) -> CallRecord {
        self.all().pop().expect("a record")
    }

    /// Ждать `n` записей (задача пишет свою по завершении, не к ответу).
    async fn wait_for(&self, n: usize) -> Vec<CallRecord> {
        let started = Instant::now();
        loop {
            let all = self.all();
            if all.len() >= n {
                return all;
            }
            assert!(started.elapsed() < HANG, "only {} of {n} records: {all:#?}", all.len());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn corpus(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    vect_project::canonical_path(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

async fn journaled(ws: Workspace, caps: ClientCapabilities) -> (Live, Arc<Collect>) {
    let sink = Arc::new(Collect::default());
    let server = VectServer::new(Arc::new(ws)).with_journal(sink.clone());
    let live = start_server(
        server,
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        caps,
    )
    .await;
    (live, sink)
}

#[tokio::test(flavor = "multi_thread")]
async fn every_outcome_leaves_exactly_one_record() {
    let (live, sink) = journaled(Workspace::new(), ClientCapabilities::default()).await;
    let exe = corpus("calls-x64-O2.exe").display().to_string();

    call(&live, "images", json!({})).await;
    let r = sink.last();
    assert_eq!(
        (r.kind, r.name.as_str(), r.outcome, r.seq),
        (CallKind::Tool, "images", Outcome::Ok, 1)
    );
    assert_eq!(r.args, "");
    assert!(r.result_bytes > 0);
    assert!(!r.write);
    assert!(r.error.is_empty() && r.change.is_none(), "{r:?}");

    let opened = call(&live, "open", json!({ "path": exe })).await;
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    let r = sink.last();
    assert_eq!(r.outcome, Outcome::Ok);
    assert!(r.args.starts_with("path=\""), "{}", r.args);
    assert!(!r.perf.is_empty(), "the open report from _meta: {r:?}");

    // Отказ образа: 0x10 — не код.
    let got = call(&live, "cfg", json!({ "image": image, "addr": 0x10 })).await;
    assert_eq!(got.is_error, Some(true), "{}", text(&got));
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome), ("cfg", Outcome::Refused));
    assert_eq!(r.image.as_deref(), Some(image.as_str()));
    assert_eq!(r.args, format!("image=\"{image}\" addr=0x10"));
    // MG-6: текст отказа — в записи, как его получил агент.
    assert_eq!(r.error, text(&got).trim_end(), "{r:?}");

    // Ошибка протокола по вине клиента.
    assert!(try_call(&live, "entry", json!({ "image": "img99" })).await.is_err());
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome), ("entry", Outcome::Invalid));
    assert!(r.error.contains("img99"), "the protocol error text: {r:?}");

    // Запись в проект помечена; без проекта — ошибка протокола.
    assert!(
        try_call(&live, "rename", json!({ "image": image, "addr": 0x10, "name": "n" }))
            .await
            .is_err()
    );
    let r = sink.last();
    assert!(r.write && r.outcome == Outcome::Invalid, "{r:?}");

    // Мегабайт hex не попадает в запись.
    let big = "90".repeat(1 << 19);
    assert!(
        try_call(&live, "patch", json!({ "image": image, "addr": 0x10, "hex": big }))
            .await
            .is_err()
    );
    let r = sink.last();
    assert!(r.args.chars().count() <= SUMMARY_MAX, "{}", r.args);
    assert!(r.args.contains("hex=<524288 bytes>"), "{}", r.args);

    // Чтение ресурса — запись с шаблоном.
    live.client
        .read_resource(ReadResourceRequestParams::new(format!("vectre://{image}")))
        .await
        .unwrap();
    let r = sink.last();
    assert_eq!(
        (r.kind, r.name.as_str(), r.outcome),
        (CallKind::Resource, "vectre://{image}", Outcome::Ok)
    );
    assert!(
        live.client
            .read_resource(ReadResourceRequestParams::new("vectre://img1/nope/0x1"))
            .await
            .is_err()
    );
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome), ("resource", Outcome::Invalid));

    let all = sink.all();
    let seqs: Vec<u64> = all.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, (1..=all.len() as u64).collect::<Vec<_>>(), "one record per call, in order");
    assert_eq!(all.len(), 8, "{all:#?}");
}

/// MG-6: запись агента в GUI-хосте несёт прежнее и новое значение (их знает
/// `App`); отказ — без значения, с текстом.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_write_records_the_old_and_the_new_value() {
    let link = FakeGuiLink::new();
    let (live, sink) = journaled(Workspace::gui(link.clone()), ClientCapabilities::default()).await;
    // MP-3: образ GUI-хоста — пара (проект, файл): проект открыт до того,
    // как агент увидел вкладку (вкладка без проекта и вкладка проекта —
    // разные образы).
    let dir = std::env::temp_dir().join(format!("vect-mcp-journal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let project = dir.join("gui.vectre");
    link.set_project(Some(vect_mcp::GuiProject { path: project, images: 1, ..Default::default() }));
    link.open_tab(&corpus("calls-x64-O2.exe")).unwrap();
    call(&live, "images", json!({})).await;
    let entry = call(&live, "entry", json!({ "image": "img1" })).await.structured_content.unwrap()
        ["addr"]
        .as_u64()
        .unwrap();

    call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "first" })).await;
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome, r.write), ("rename", Outcome::Ok, true));
    assert_eq!(r.change, Some(WriteChange::new("", "first")));
    call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "second" })).await;
    assert_eq!(sink.last().change, Some(WriteChange::new("first", "second")));

    // Записи на паузе: отказ с текстом, значения нет.
    link.reply_to_writes(Some(vect_mcp::AgentReply::Refused("agent writes are paused".into())));
    let got =
        call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "third" })).await;
    assert_eq!(got.is_error, Some(true));
    let r = sink.last();
    assert_eq!(r.outcome, Outcome::Refused);
    assert!(r.change.is_none() && r.error.contains("paused"), "{r:?}");
    // Чтение после записи — без значения.
    call(&live, "entry", json!({ "image": "img1" })).await;
    assert!(sink.last().change.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

/// Сбой сервера — `Internal`: GUI закрывается посреди вызова.
#[tokio::test(flavor = "multi_thread")]
async fn a_closing_gui_is_an_internal_record() {
    let link = FakeGuiLink::new();
    let (live, sink) = journaled(Workspace::gui(link.clone()), ClientCapabilities::default()).await;
    link.open_tab(&corpus("calls-x64-O2.exe")).unwrap();
    call(&live, "images", json!({})).await;
    link.set_gone(true);
    let e = try_call(&live, "functions", json!({ "image": "img1" })).await.unwrap_err();
    assert!(e.to_string().contains("VectRE GUI is closing"), "{e}");
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome), ("functions", Outcome::Internal));
    let e = try_call(
        &live,
        "open",
        json!({ "path": corpus("calls-x86-O2.exe").display().to_string() }),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("VectRE GUI is closing"), "{e}");
    assert_eq!(sink.last().outcome, Outcome::Internal);
}

/// Отменённый запрос — `Cancelled`; ожидание задания в очереди пула GUI —
/// в `queued` записи.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_call_and_the_queue_wait_are_recorded() {
    let link = FakeGuiLink::new();
    let sink = Arc::new(Collect::default());
    let server = VectServer::new(Arc::new(Workspace::gui(link.clone()))).with_journal(sink.clone());
    let (to_server, from_client) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(from_client).await.expect("the server starts");
        let _ = running.waiting().await;
    });
    let client = ().serve(to_server).await.expect("the client connects");
    link.open_tab(&corpus("calls-x64-O2.exe")).unwrap();
    let args = |v: serde_json::Value| v.as_object().cloned().unwrap();
    let peer = client.peer().clone();
    let call = move |name: &'static str, v: serde_json::Value| {
        let peer = peer.clone();
        async move { peer.call_tool(CallToolRequestParams::new(name).with_arguments(args(v))).await }
    };
    call("images", json!({})).await.unwrap();

    // Задание стоит в «очереди» не меньше 30 мс.
    let hold = link.hold_next_job(HoldUntil::Released);
    let reading = tokio::spawn(call("entry", json!({ "image": "img1" })));
    let h = Arc::clone(&hold);
    assert!(tokio::task::spawn_blocking(move || h.wait_reached(HANG)).await.unwrap());
    tokio::time::sleep(Duration::from_millis(30)).await;
    hold.release();
    reading.await.unwrap().unwrap();
    let r = sink.last();
    assert_eq!((r.name.as_str(), r.outcome), ("entry", Outcome::Ok));
    assert!(r.queued >= Duration::from_millis(30), "{r:?}");
    assert!(r.wall >= r.queued, "{r:?}");

    // Отмена посреди задания.
    let hold = link.hold_next_job(HoldUntil::Stopped);
    let request = ClientRequest::CallToolRequest(CallToolRequest::new(
        CallToolRequestParams::new("functions").with_arguments(args(json!({ "image": "img1" }))),
    ));
    let handle = client
        .peer()
        .send_cancellable_request(request, PeerRequestOptions::no_options())
        .await
        .unwrap();
    let h = Arc::clone(&hold);
    assert!(tokio::task::spawn_blocking(move || h.wait_reached(HANG)).await.unwrap());
    handle.cancel(Some("test".to_owned())).await.unwrap();
    let all = sink.wait_for(3).await;
    let r = &all[2];
    assert_eq!((r.name.as_str(), r.outcome), ("functions", Outcome::Cancelled), "{all:#?}");
    client.cancel().await.unwrap();
}

/// Перепись-задача: запись одна, по завершении, вид `Task`; `tools/call`,
/// создавший задачу, своей записи не оставляет.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_is_recorded_once_when_it_ends() {
    let (live, sink) =
        journaled(Workspace::new(), ClientCapabilities::builder().enable_tasks().build()).await;
    let exe = corpus("calls-x64-O2.exe").display().to_string();
    let opened = call(&live, "open", json!({ "path": exe })).await;
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    let created =
        live.client
            .call_tool_once(CallToolRequestParams::new("ssa_census").with_arguments(
                json!({ "image": image, "states": 1 }).as_object().cloned().unwrap(),
            ))
            .await
            .unwrap();
    assert!(matches!(created, rmcp::model::CallToolResponse::Task(_)), "{created:?}");
    let all = sink.wait_for(2).await;
    assert_eq!(all.len(), 2, "{all:#?}");
    let r = &all[1];
    assert_eq!((r.kind, r.name.as_str(), r.outcome), (CallKind::Task, "ssa_census", Outcome::Ok));
    assert_eq!(r.args, format!("image=\"{image}\" states=1"));
    assert!(r.result_bytes > 0);
}
