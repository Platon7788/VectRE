//! GUI-бэкенд рабочего пространства (MG-2) на поддельном GUI
//! (`testkit::FakeGuiLink`): вкладки — образы агента под теми же `imgN`,
//! чтение — задание в «пуле» GUI с тем же контрактом отмены и повтора, что
//! у отдельного сервера, записи и проект — команды `App` и семантика спека
//! MG §6.2; и ответы обоих хостов на сценариях зеркала
//! (`vect_mcp::testkit::scenarios`) на образах корпуса равны.
//!
//! Без часов: засов `FakeGuiLink::hold_next_job` держит задание со взятым
//! клоном слота, пока его не остановят, не отпустят или пока запись не
//! поднимет флаг ревизии.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{Live, call, start_server, text, try_call};
use rmcp::ServiceExt as _;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, ClientCapabilities, ClientRequest,
};
use rmcp::service::{PeerRequestOptions, RoleClient, RunningService};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use vect_mcp::testkit::{FakeGuiLink, HoldUntil};
use vect_mcp::{
    AgentCmd, AgentPriority, AgentReply, GuiLink as _, GuiProject, TabGone, VectServer, Workspace,
};

/// Предохранитель ожиданий по сигналу, не мера скорости.
const HANG: Duration = Duration::from_secs(60);

fn corpus(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::canonicalize(&path)
        .map(|p| vect_project::canonical_path(&p).unwrap_or(p))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn exe() -> PathBuf {
    corpus("calls-x64-O2.exe")
}

/// GUI-хост над поддельным GUI и клиент к нему по HTTP.
async fn gui_host() -> (Live, Arc<FakeGuiLink>, Arc<Workspace>) {
    let link = FakeGuiLink::new();
    let ws = Arc::new(Workspace::gui(link.clone()));
    let live = start_server(
        VectServer::new(Arc::clone(&ws)),
        vect_mcp::HttpConfig { token: None, port: 0 },
        ClientCapabilities::default(),
    )
    .await;
    (live, link, ws)
}

/// Тот же хост, клиент по трубе: `notifications/cancelled` доходит до
/// токена запроса.
async fn piped_gui_host() -> (RunningService<RoleClient, ()>, Arc<FakeGuiLink>) {
    let link = FakeGuiLink::new();
    let server = VectServer::new(Arc::new(Workspace::gui(link.clone())));
    let (to_server, from_client) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let running = server.serve(from_client).await.expect("the server starts");
        let _ = running.waiting().await;
    });
    (().serve(to_server).await.expect("the client connects"), link)
}

fn protocol_error(r: Result<CallToolResult, rmcp::ServiceError>) -> String {
    match r {
        Err(rmcp::ServiceError::McpError(e)) => e.message.to_string(),
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

async fn wait(hold: &Arc<vect_mcp::testkit::JobHold>) {
    let hold = Arc::clone(hold);
    let reached = tokio::task::spawn_blocking(move || hold.wait_reached(HANG)).await.unwrap();
    assert!(reached, "the job never reached the hold");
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
async fn the_tabs_of_the_gui_are_the_images_of_the_agent() {
    let (live, link, _) = gui_host().await;
    let path = exe();
    link.open_tab(&path).unwrap();

    let images = call(&live, "images", json!({})).await;
    let listed = images.structured_content.unwrap()["images"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["image"], "img1");
    assert_eq!(listed[0]["path"], path.display().to_string());
    assert_eq!(listed[0]["patches"], 0);

    // `open` того же файла — та же вкладка и тот же `imgN`, без команды GUI.
    let opened = call(&live, "open", json!({ "path": path.display().to_string() })).await;
    assert_eq!(opened.structured_content.unwrap()["image"], "img1");
    assert!(link.commands().is_empty(), "{:?}", link.commands());

    // Файл без вкладки — GUI открывает его новой вкладкой.
    let other = corpus("calls-x86-O2.exe");
    let opened = call(&live, "open", json!({ "path": other.display().to_string() })).await;
    assert_eq!(opened.structured_content.unwrap()["image"], "img2");
    assert!(matches!(&link.commands()[..], [AgentCmd::Open { .. }]), "{:?}", link.commands());

    // Чтение идёт заданием в пул GUI.
    let got = call(&live, "functions", json!({ "image": "img1", "limit": 3 })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert!(link.ran() >= 1);
    assert_eq!(link.jobs()[0], AgentPriority::Interactive);

    // `close` — агент забывает `imgN`, вкладка остаётся.
    call(&live, "close", json!({ "image": "img1" })).await;
    let e = protocol_error(try_call(&live, "entry", json!({ "image": "img1" })).await);
    assert_eq!(e, "no such image: img1");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tab_closed_in_the_gui_is_named_in_the_refusal() {
    let (live, link, _) = gui_host().await;
    let gui_id = link.open_tab(&exe()).unwrap();
    call(&live, "images", json!({})).await;
    link.close_tab(gui_id);
    let e = protocol_error(try_call(&live, "entry", json!({ "image": "img1" })).await);
    assert_eq!(e, "no such image: img1 (closed in the GUI)");

    // Открыли заново — тот же `imgN` (путь, не id вкладки).
    link.open_tab(&exe()).unwrap();
    let got = call(&live, "entry", json!({ "image": "img1" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
}

/// Вкладку закрыли, пока задание стояло в очереди: пул отвечает «слота
/// нет», агент — `invalid_params` с именем образа.
#[tokio::test(flavor = "multi_thread")]
async fn a_tab_closed_under_a_queued_read_answers_closed() {
    let (live, link, _) = gui_host().await;
    let gui_id = link.open_tab(&exe()).unwrap();
    call(&live, "images", json!({})).await;
    let hold = link.hold_next_job(HoldUntil::Released);
    let live = Arc::new(live);
    let reading = {
        let live = Arc::clone(&live);
        tokio::spawn(async move { try_call(&live, "functions", json!({ "image": "img1" })).await })
    };
    wait(&hold).await;
    link.close_tab(gui_id);
    hold.release();
    let e = protocol_error(reading.await.unwrap());
    assert_eq!(e, "no such image: img1 (closed in the GUI)");
    assert_eq!(link.ran(), 0, "the job ran on a closed tab");
}

/// Отмена запроса (`notifications/cancelled`) останавливает задание в пуле
/// GUI: засов видит остановку, поиск функций не запомнен.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_stops_its_gui_job() {
    let (client, link) = piped_gui_host().await;
    link.open_tab(&exe()).unwrap();
    let args = |v: serde_json::Value| v.as_object().cloned().unwrap();
    client
        .call_tool(CallToolRequestParams::new("images").with_arguments(args(json!({}))))
        .await
        .unwrap();

    let hold = link.hold_next_job(HoldUntil::Stopped);
    let request = ClientRequest::CallToolRequest(CallToolRequest::new(
        CallToolRequestParams::new("functions").with_arguments(args(json!({ "image": "img1" }))),
    ));
    let handle = client
        .peer()
        .send_cancellable_request(request, PeerRequestOptions::no_options())
        .await
        .unwrap();
    wait(&hold).await;
    handle.cancel(Some("test".to_owned())).await.unwrap();
    let stopped = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_done(HANG)).await.unwrap()
    };
    assert_eq!(stopped, Some(true), "the cancellation never reached the GUI job");

    // Поиск функций не доделан тайком: следующий `functions` исполняет его.
    let again = client
        .call_tool(
            CallToolRequestParams::new("functions")
                .with_arguments(args(json!({ "image": "img1", "limit": 1 }))),
        )
        .await
        .unwrap();
    assert_eq!(discovery_reports(&again), 1, "{:?}", again.meta);
    client.cancel().await.unwrap();
}

/// Уроненное будущее чтения останавливает задание — и ждущее в очереди
/// (`StopOnDrop`): утёкших заданий нет.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_read_stops_its_gui_job() {
    let link = FakeGuiLink::new();
    let ws = Workspace::gui(link.clone());
    link.open_tab(&exe()).unwrap();
    let (_, slot) = ws.list().pop().unwrap();
    let hold = link.hold_next_job(HoldUntil::Stopped);
    let mut read =
        Box::pin(slot.with_db(CancellationToken::new(), |db, img| {
            vect_db::queries::functions(db, img).len()
        }));
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(read.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    wait(&hold).await;
    drop(read);
    let stopped = {
        let hold = Arc::clone(&hold);
        tokio::task::spawn_blocking(move || hold.wait_done(HANG)).await.unwrap()
    };
    assert_eq!(stopped, Some(true), "a dropped read left its GUI job running");
    let ran = slot
        .with_db(CancellationToken::new(), |db, img| {
            vect_db::queries::functions_measured(db, img).1.is_some()
        })
        .await
        .unwrap();
    assert!(ran, "the dropped read finished discovery anyway");
}

/// Запись seed'а посреди чтения отменяет его клон (salsa): чтение
/// повторяется на новой ревизии — клиент видит только ответ.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_cancelled_by_a_seed_write_is_retried() {
    let link = FakeGuiLink::new();
    let ws = Workspace::gui(link.clone());
    link.open_tab(&exe()).unwrap();
    let (_, slot) = ws.list().pop().unwrap();
    let entry = slot.image().entry_point().unwrap();
    let tab = link.context().tabs[0].tab;
    let hold = link.hold_next_job(HoldUntil::WritePending);
    let read = tokio::spawn({
        let slot = Arc::clone(&slot);
        async move {
            slot.with_db(CancellationToken::new(), |db, img| {
                vect_db::queries::functions(db, img).len()
            })
            .await
        }
    });
    wait(&hold).await;
    // Seed на байт после точки входа: запись ждёт, пока клон отпустят.
    let reply = link.command(AgentCmd::MakeFunction { tab, addr: entry + 1 }).await.unwrap();
    assert_eq!(reply, AgentReply::Done { changed: true });
    let n = read.await.unwrap().expect("the read survives the write");
    assert!(n > 0);
    assert_eq!(link.ran(), 2, "one cancelled attempt and one retry");
    assert_eq!(slot.version(), 1, "the slot version follows the seed generation");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_census_is_a_bulk_job_and_patches_are_not_listed() {
    let (live, link, _) = gui_host().await;
    link.open_tab(&exe()).unwrap();
    call(&live, "images", json!({})).await;
    let got = call(&live, "census", json!({ "image": "img1" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(link.jobs(), vec![AgentPriority::Bulk]);

    let tools = live.client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    for gone in vect_mcp::NOT_IN_GUI {
        assert!(!names.contains(gone), "{gone} is listed by the GUI host");
    }
    let headless = common::start().await;
    let all = headless.client.list_all_tools().await.unwrap();
    assert_eq!(names.len() + vect_mcp::NOT_IN_GUI.len(), all.len());
}

/// Проект принадлежит GUI (спек MG §6.2): открыть и сохранить можно только
/// его, закрыть — нельзя; записи — команды `App` с отказами отдельного
/// сервера (нет проекта, образ не в проекте).
#[tokio::test(flavor = "multi_thread")]
async fn the_project_belongs_to_the_gui() {
    let (live, link, _) = gui_host().await;
    let gui_id = link.open_tab(&exe()).unwrap();
    call(&live, "images", json!({})).await;
    let entry = call(&live, "entry", json!({ "image": "img1" })).await.structured_content.unwrap()
        ["addr"]
        .as_u64()
        .unwrap();
    let dir = tempdir();
    let ours = dir.join("gui.vectre");
    let theirs = dir.join("other.vectre");
    std::fs::write(&ours, b"").unwrap();
    let ours_s = ours.display().to_string();

    // Без проекта: открыть — отказ «откройте в GUI», записать — NoProject.
    let e = protocol_error(try_call(&live, "project_open", json!({ "path": ours_s })).await);
    assert!(e.starts_with("the GUI has no project open"), "{e}");
    let e = protocol_error(
        try_call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "x" })).await,
    );
    assert_eq!(e, "no project open (run `project_open` or `project_save` first)");

    link.set_project(Some(GuiProject { path: ours.clone(), images: 1 }));
    let got = call(&live, "project_open", json!({ "path": ours_s })).await;
    assert_eq!(text(&got), format!("opened {ours_s}: 1 images"));
    let got = call(&live, "project_save", json!({ "path": ours_s })).await;
    assert_eq!(text(&got), format!("saved {ours_s}: 1 images"));
    let e = protocol_error(
        try_call(&live, "project_open", json!({ "path": theirs.display().to_string() })).await,
    );
    assert_eq!(e, format!("the GUI has {} open: switch projects in the GUI", ours.display()));
    let e = protocol_error(try_call(&live, "project_close", json!({})).await);
    assert_eq!(e, "the project belongs to the GUI: close it in the GUI");

    // Запись — команда `App`; следующий `functions` видит имя из overlay GUI.
    let got =
        call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "gui_entry" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert!(
        link.commands()
            .iter()
            .any(|c| matches!(c, AgentCmd::Rename { name, .. } if name == "gui_entry")),
        "{:?}",
        link.commands()
    );
    let listed = call(&live, "functions", json!({ "image": "img1", "limit": 10_000 })).await;
    assert!(text(&listed).contains("gui_entry"), "{}", text(&listed));
    let total = |r: &CallToolResult| r.structured_content.as_ref().unwrap()["total"].as_u64();

    // `make_function` — команда `App`; seed в живом слоте GUI, следующий
    // `functions` видит функцию (версия слота выросла — курсоры прежней
    // отвергаются).
    let made = call(&live, "make_function", json!({ "image": "img1", "addr": entry + 1 })).await;
    assert_ne!(made.is_error, Some(true), "{}", text(&made));
    assert_eq!(made.structured_content.as_ref().unwrap()["added"], true);
    assert!(
        link.commands()
            .iter()
            .any(|c| matches!(c, AgentCmd::MakeFunction { addr, .. } if *addr == entry + 1)),
        "{:?}",
        link.commands()
    );
    let after = call(&live, "functions", json!({ "image": "img1", "limit": 10_000 })).await;
    assert_eq!(total(&after).unwrap(), total(&listed).unwrap() + 1);
    // Не код — отказ до команды, текстом отдельного сервера.
    let path = exe().display().to_string();
    let got = call(&live, "make_function", json!({ "image": "img1", "addr": 0x10 })).await;
    assert_eq!(text(&got), format!("0x10 is not in {path}"));

    // Пауза записей в GUI — ответ с `is_error`, не ошибка протокола.
    link.reply_to_writes(Some(AgentReply::Refused("agent writes are paused in the GUI".into())));
    let got =
        call(&live, "set_comment", json!({ "image": "img1", "addr": entry, "text": "t" })).await;
    assert_eq!(got.is_error, Some(true));
    assert_eq!(text(&got), "agent writes are paused in the GUI");
    // MG-4: GUI проверил вкладку записи заново и не нашёл её в проекте —
    // тексты «no such image» и отдельного сервера, не текст GUI.
    let rename = json!({ "image": "img1", "addr": entry, "name": "z" });
    for (why, want) in [
        (TabGone::Closed, "no such image: img1 (closed in the GUI)".to_owned()),
        (
            TabGone::ProjectChanged,
            "no such image: img1 (the project changed in the GUI)".to_owned(),
        ),
        (
            TabGone::NoProject,
            "no project open (run `project_open` or `project_save` first)".to_owned(),
        ),
        (
            TabGone::NotInProject,
            format!("`{}` is not in the open project (run `project_save` first)", exe().display()),
        ),
    ] {
        link.reply_to_writes(Some(AgentReply::Gone(why)));
        let e = protocol_error(try_call(&live, "rename", rename.clone()).await);
        assert_eq!(e, want, "{why:?}");
    }
    link.reply_to_writes(None);

    // Scratch-вкладка рядом с проектом — отказ отдельного сервера.
    link.set_in_project(gui_id, false);
    let e = protocol_error(
        try_call(&live, "rename", json!({ "image": "img1", "addr": entry, "name": "y" })).await,
    );
    assert_eq!(
        e,
        format!("`{}` is not in the open project (run `project_save` first)", exe().display())
    );
}

fn tempdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vect-mcp-gui-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Ответ вызова для сравнения хостов: `is_error`, текст и структура — или
/// текст ошибки протокола.
fn answer(r: Result<CallToolResult, rmcp::ServiceError>) -> (Option<bool>, String, String) {
    match r {
        Ok(r) => {
            (r.is_error, text(&r), r.structured_content.map(|s| s.to_string()).unwrap_or_default())
        }
        Err(e) => (None, String::new(), protocol_error(Err(e))),
    }
}

/// G6 (спек MG §2): GUI-хост отвечает на сценарии зеркала так же, как
/// отдельный сервер — текст, `structuredContent` (с `text`), отказы.
/// Отдельный сервер == `vectre` держит `mirror_test`; равенство транзитивно.
#[tokio::test(flavor = "multi_thread")]
async fn the_gui_host_answers_the_mirror_scenarios_like_vectre_mcp() {
    for name in ["calls-x64-O2.exe", "calls-x86-O2.exe", "traps-x64-Od.exe"] {
        let path = corpus(name).display().to_string();
        let headless = common::start().await;
        let (gui, _link, _) = gui_host().await;
        let mut probes = Vec::new();
        let mut opens = Vec::new();
        for live in [&headless, &gui] {
            let opened = call(live, "open", json!({ "path": path })).await;
            let o = opened.structured_content.clone().unwrap();
            let image = o["image"].as_str().unwrap().to_owned();
            let entry = call(live, "entry", json!({ "image": image })).await;
            probes.push(vect_mcp::testkit::Probe {
                image,
                path: path.clone(),
                entry: entry.structured_content.unwrap()["addr"].as_u64().unwrap(),
                base: o["base"].as_u64().unwrap(),
            });
            opens.push((text(&opened), o));
        }
        assert_eq!(probes[0].image, probes[1].image, "{name}: the same imgN");
        // `open` — тот же текст и та же структура у обоих хостов.
        assert_eq!(opens[0], opens[1], "{name}");
        let scenarios = vect_mcp::testkit::scenarios(&probes[0]);
        assert!(scenarios.len() > 20);
        for sc in scenarios {
            let want = answer(try_call(&headless, sc.tool, sc.args.clone()).await);
            let got = answer(try_call(&gui, sc.tool, sc.args.clone()).await);
            assert_eq!(got, want, "{name}: {} {}", sc.tool, sc.args);
        }
        for tool in ["images", "sections", "exports", "imports"] {
            let args = if tool == "images" { json!({}) } else { json!({ "image": "img1" }) };
            let want = answer(try_call(&headless, tool, args.clone()).await);
            let got = answer(try_call(&gui, tool, args).await);
            assert_eq!(got, want, "{name}: {tool}");
        }
    }
}
