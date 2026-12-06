//! MG-4 (спек MG §6, §7, §12, §15): записи агента через GUI-хост —
//! настоящий `App` без окна (`vect_ui::harness`), его писатель проекта и
//! публикация контекста.
//!
//! - Запись агента идёт путём пользователя через **один** шлюз
//!   (`App::agent_write`, политика `agent_writes`): строка Функций, overlay
//!   контекста и версия имён — к ответу, запись в `.vectre` — до ответа
//!   («ответ = записано», как у отдельного сервера).
//! - Правка пользователя видна следующему вызову агента; правка внешнего
//!   писателя — после reload; `undo` проекта снимает запись агента, как
//!   запись пользователя.
//! - Пауза — отказ, вид и файл не тронуты; каждый инструмент правок проекта
//!   из `tools/list` проходит шлюз. Просьба, которую решает человек, — не правка.
//! - Вкладку закрыли / проект сменили / GUI закрывается — отказ или «записано»,
//!   без зависания и без записи после отказа.
//! - `open` агентом файла, открытого вкладкой проекта без слота, — та же
//!   вкладка, не вторая.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::{Client, HANG, call, connect, corpus, protocol_error, text, try_call};
use serde_json::json;
use vect_db::queries::{Function, cfg as cfg_of, functions};
use vect_mcp::{AgentCmd, AgentReply, TabGone};
use vect_ui::harness::{GuiHarness, HarnessOptions};

/// Текст отказа шлюза на паузе.
const PAUSED: &str = "agent writes are paused in the GUI";

/// Проект с одним образом корпуса во временном каталоге.
struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    /// Канонический путь образа.
    sample: PathBuf,
    image_id: u64,
    base: u64,
    /// Начало блока внутри функции — не функция, пока не seed.
    seed: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Option<Fixture> {
    let sample = corpus("calls-x64-Od.exe")?;
    let dir =
        std::env::temp_dir().join(format!("vect-ui-agent-write-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("agent.vectre");
    let p = vect_project::Project::create(&project).expect("create project");
    let image_id = p.add_image(&sample, None).expect("add image");
    drop(p);
    let (db, img) = vect_db::open_path(&sample).expect("open");
    let base = img.parsed(&db).base();
    let found = functions(&db, img).clone();
    let seed = found
        .iter()
        .flat_map(|&f| {
            let graph = cfg_of(&db, img, Function::new(&db, f));
            graph.blocks().map(|(_, b)| b.start).filter(|&s| s != f).collect::<Vec<_>>()
        })
        .find(|s| found.binary_search(s).is_err())
        .expect("an inner block");
    Some(Fixture { dir, project, sample, image_id, base, seed })
}

/// Что лежит в `.vectre` (читается, как чужой читатель).
#[derive(Debug, PartialEq, Eq)]
struct Disk {
    names: BTreeMap<(u64, u64), String>,
    comments: BTreeMap<(u64, u64), String>,
    seeds: Vec<u64>,
}

fn disk(fx: &Fixture) -> Disk {
    let p = vect_project::open_patiently(&fx.project, true, HANG).expect("read the project");
    Disk {
        names: p.names().expect("names"),
        comments: p.comments().expect("comments"),
        seeds: p.user_functions_of_image(fx.image_id).expect("seeds"),
    }
}

/// GUI с открытым проектом и вкладкой его образа (discovery кончилась),
/// агент подключён; образ вкладки — по имени файла (`img1` — его псевдоним).
async fn start(fx: &Fixture) -> (GuiHarness, Client) {
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| {
        h.open_project(&fx.project, fx.image_id);
        assert!(h.wait_tab(&fx.sample, HANG).is_some(), "the project tab never got ready");
        h.url().expect("the GUI host listens")
    });
    let client = connect(&url, h.token().as_deref()).await;
    let images = call(&client, "images", json!({})).await;
    assert!(
        text(&images).starts_with(fx.sample.file_name().unwrap().to_str().unwrap()),
        "{}",
        text(&images)
    );
    (h, client)
}

fn block<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

async fn entry(client: &Client) -> u64 {
    let got = call(client, "entry", json!({ "image": "img1" })).await;
    got.structured_content.expect("a structure")["addr"].as_u64().expect("an address")
}

async fn listed(client: &Client) -> String {
    text(&call(client, "functions", json!({ "image": "img1", "limit": 10_000 })).await)
}

/// Спек MG §6.1, §7: переименование агентом — в строке Функций, overlay
/// контекста и версии имён к ответу; в файле — до ответа; следующий вызов
/// агента видит его. Комментарий и снятие имени — тем же путём. «Сохранить»
/// от записей агента не зеленеет (как от записей пользователя).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_rename_is_in_the_gui_by_the_reply_and_on_disk_before_it() {
    let Some(fx) = fixture("rename") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let entry = entry(&c).await;
    let key = entry - fx.base;
    let at = json!({ "image": "img1", "addr": entry });
    let original = call(&c, "disasm", at.clone()).await.structured_content.unwrap();
    let (plain, version, unsaved) = block(|| {
        (h.row_name(id, entry).expect("the entry row"), h.names_version(id), h.has_unsaved(id))
    });

    let got =
        call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "agent_entry" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(text(&got), format!("renamed {entry:#x} → agent_entry\n"));
    block(|| {
        assert_eq!(h.row_name(id, entry).as_deref(), Some("agent_entry"), "the Functions row");
        assert!(h.names_version(id) > version, "listing, C, graph and xrefs print it again");
        let overlay = h.published_overlay(id).expect("a published overlay");
        assert_eq!(overlay.get(&key).map(String::as_str), Some("agent_entry"), "the context");
        assert_eq!(h.pending_writes(), 0, "the reply came with the writer's ack");
        // «Сохранить» — индекс функций; записи агента, как и пользователя,
        // уходят писателю сразу и её не зажигают (индекс мог сохраниться сам).
        assert!(unsaved || !h.has_unsaved(id), "an agent write is not something Save writes");
    });
    assert_eq!(disk(&fx).names.get(&(id, key)).map(String::as_str), Some("agent_entry"));
    assert!(listed(&c).await.contains("agent_entry"), "the agent's next call");
    let renamed = call(&c, "disasm", at.clone()).await.structured_content.unwrap();
    assert_eq!(renamed["project_name"], "agent_entry");
    assert_eq!(renamed["blocks"], original["blocks"]);

    let got =
        call(&c, "set_comment", json!({ "image": "img1", "addr": entry, "text": "note" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(block(|| h.comment(id, entry)).as_deref(), Some("note"));
    assert_eq!(disk(&fx).comments.get(&(id, key)).map(String::as_str), Some("note"));
    let annotated = call(&c, "disasm", at.clone()).await.structured_content.unwrap();
    assert_eq!(annotated["comments"][0]["addr"], entry);
    assert_eq!(annotated["comments"][0]["text"], "note");
    assert_eq!(annotated["blocks"], original["blocks"]);

    // Пустое имя снимает overlay — строка возвращается к имени без него.
    let got = call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "" })).await;
    assert_eq!(text(&got), format!("renamed {entry:#x} → <cleared>\n"));
    assert_eq!(block(|| h.row_name(id, entry)).as_deref(), Some(plain.as_str()));
    assert!(!disk(&fx).names.contains_key(&(id, key)));
    let no_name = call(&c, "disasm", at.clone()).await.structured_content.unwrap();
    assert!(no_name.get("project_name").is_none());
    assert_eq!(no_name["comments"], annotated["comments"]);
    let got = call(&c, "set_comment", json!({ "image": "img1", "addr": entry, "text": "" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(block(|| h.comment(id, entry)), None);
    assert!(!disk(&fx).comments.contains_key(&(id, key)));
    assert_eq!(call(&c, "disasm", at).await.structured_content.unwrap(), original);
    drop(c);
    assert!(block(|| h.shutdown()), "the GUI stopped in time");
}

/// Спек MG §9 (MG-6): каждая запись агента — строка канала «MCP» консоли с
/// прежним и новым значением, как их видел пользователь; отказ — с текстом
/// отказа; чтение — без пары.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_journal_keeps_old_and_new_of_agent_writes() {
    use vect_mcp::journal::{CallKind, Outcome, WriteChange};

    let Some(fx) = fixture("journal") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let entry = entry(&c).await;
    let plain = block(|| h.row_name(id, entry).expect("the entry row"));
    let last = |tool: &str| {
        block(|| h.mcp_journal())
            .into_iter()
            .rev()
            .find(|r| r.name == tool)
            .unwrap_or_else(|| panic!("no `{tool}` record"))
    };
    let pair = |before: &str, after: &str| Some(WriteChange::new(before, after));

    let got = call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "first" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let rec = last("rename");
    assert_eq!((rec.kind, rec.outcome, rec.write), (CallKind::Tool, Outcome::Ok, true));
    assert_eq!(rec.image.as_deref(), Some("img1"));
    assert_eq!(rec.change, pair(&plain, "first"), "the shown name before → after");
    assert!(rec.error.is_empty() && rec.result_bytes > 0, "{rec:?}");

    call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "second" })).await;
    assert_eq!(last("rename").change, pair("first", "second"));

    let got =
        call(&c, "set_comment", json!({ "image": "img1", "addr": entry, "text": "note" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let rec = last("set_comment");
    assert_eq!((rec.outcome, rec.write), (Outcome::Ok, true));
    assert_eq!(rec.change, pair("", "note"));
    call(&c, "set_comment", json!({ "image": "img1", "addr": entry, "text": "" })).await;
    assert_eq!(last("set_comment").change, pair("note", ""), "a cleared comment");

    // Снятие имени: новое — имя без overlay, как его показывает строка.
    call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "" })).await;
    assert_eq!(last("rename").change, pair("second", &plain));

    // Отказ шлюза (пауза) — запись с текстом отказа и без пары.
    block(|| h.pause_agent_writes(true));
    let got = call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "x" })).await;
    assert_eq!(got.is_error, Some(true));
    let rec = last("rename");
    assert_eq!(rec.outcome, Outcome::Refused);
    assert!(rec.error.contains(PAUSED), "{:?}", rec.error);
    assert_eq!(rec.change, None);
    block(|| h.pause_agent_writes(false));

    let rec = last("entry");
    assert_eq!((rec.outcome, rec.write, rec.change.as_ref()), (Outcome::Ok, false, None));
    drop(c);
    assert!(block(|| h.shutdown()), "the GUI stopped in time");
}

/// Спек MG §6.3: имя, данное пользователем, — в следующем вызове агента, без
/// записи на диск и watcher'а; имя внешнего писателя — после reload; `undo`
/// проекта снимает запись агента, как запись пользователя.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_and_peer_edits_reach_the_agent_and_undo_takes_back_an_agent_write() {
    let Some(fx) = fixture("sync") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let entry = entry(&c).await;
    let key = entry - fx.base;

    block(|| h.user_rename(id, entry, "user_entry"));
    assert!(listed(&c).await.contains("user_entry"), "the user's name, at once");
    // Писатель GUI записал его — иначе внешняя запись ниже могла бы лечь
    // раньше и проиграть ему (последний записавший побеждает).
    let deadline = Instant::now() + HANG;
    while disk(&fx).names.get(&(id, key)).map(String::as_str) != Some("user_entry") {
        assert!(Instant::now() < deadline, "the user's rename never reached the file");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Внешний писатель (CLI, отдельный `vectre-mcp`) — reload.
    {
        let p = vect_project::open_patiently(&fx.project, false, HANG).expect("peer writer");
        p.rename_function(id, key, "peer_entry").expect("peer rename");
    }
    block(|| {
        h.reload_project();
        assert!(h.wait_row(id, entry, Some("peer_entry"), HANG), "the peer's name in the rows");
    });
    assert!(listed(&c).await.contains("peer_entry"), "and in the agent's next call");

    // MCP-1: имя внешнего писателя без происхождения — человека: агент его
    // не перезаписывает, пока пользователь не разрешил.
    let got =
        call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "agent_entry" })).await;
    assert_eq!(got.is_error, Some(true));
    assert!(text(&got).starts_with("human_owned: the name \"peer_entry\""), "{}", text(&got));
    block(|| h.set_agents_may_overwrite_human(true));

    // Запись агента — в журнале проекта: `undo` (здесь — внешним писателем,
    // как `vectre project undo`) снимает её, GUI и агент видят прежнее.
    let got =
        call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "agent_entry" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    {
        let p = vect_project::open_patiently(&fx.project, false, HANG).expect("peer writer");
        p.undo().expect("undo");
    }
    block(|| {
        h.reload_project();
        assert!(h.wait_row(id, entry, Some("peer_entry"), HANG), "undo brought the name back");
    });
    let names = listed(&c).await;
    assert!(names.contains("peer_entry") && !names.contains("agent_entry"), "{names}");
    drop(c);
    assert!(block(|| h.shutdown()));
}

/// Спек MG §5.5, §6.2: `make_function` агентом — строка в Функциях, seed в
/// проекте и в живом слоте (следующий `functions` агента находит функцию)
/// без переоткрытия образа; найденная обходом функция — тоже новый seed,
/// как у отдельного сервера.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn make_function_by_the_agent_reaches_the_rows_the_project_and_the_live_slot() {
    let Some(fx) = fixture("seed") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let total = |r: &rmcp::model::CallToolResult| {
        r.structured_content.as_ref().expect("a structure")["total"].as_u64().expect("total")
    };
    let before = call(&c, "functions", json!({ "image": "img1", "limit": 1 })).await;

    let got = call(&c, "make_function", json!({ "image": "img1", "addr": fx.seed })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(text(&got), format!("function {:#x} marked\n", fx.seed));
    assert!(block(|| h.row_name(id, fx.seed)).is_some(), "the row, by the reply");
    assert_eq!(disk(&fx).seeds, [fx.seed - fx.base], "the seed, before the reply");
    let after = call(&c, "functions", json!({ "image": "img1", "limit": 1 })).await;
    assert_eq!(total(&after), total(&before) + 1, "the live slot found it");

    // Функция, найденная обходом, — новый seed (как у отдельного сервера).
    let entry = entry(&c).await;
    let got = call(&c, "make_function", json!({ "image": "img1", "addr": entry })).await;
    assert_eq!(got.structured_content.expect("a structure")["added"], true);
    let again = call(&c, "make_function", json!({ "image": "img1", "addr": entry })).await;
    assert_eq!(text(&again), format!("function {entry:#x} was already marked\n"));
    assert!(block(|| h.row_name(id, entry)).is_some(), "a discovered row stays");
    drop(c);
    assert!(block(|| h.shutdown()));
}

/// Спек MG §12: каждый инструмент правок проекта из `tools/list` GUI-хоста
/// проходит шлюз `App::agent_write`: на паузе — отказ, вид и файл не тронуты;
/// без паузы — записано. Новая такая команда роняет тест, пока её не провели
/// через шлюз и не дали ей аргументы здесь.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_agent_write_goes_through_the_gate() {
    let Some(fx) = fixture("gate") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let entry = entry(&c).await;
    // Записи проекта; `gui_*` (MG-5) меняют вид, не проект, — не шлюз;
    // `close_request` и `emulate_request` — просьбы, которые решает человек.
    // `analysis_control` меняет не проект, а анализ, но тоже подчиняется паузе.
    let gui_state = ["close_request", "analysis_control", "emulate_request"];
    let mut writes: Vec<String> = c
        .list_all_tools()
        .await
        .expect("tools/list")
        .iter()
        .map(|t| t.name.to_string())
        .filter(|n| {
            vect_mcp::journal::is_write(n)
                && !n.starts_with("gui_")
                && !gui_state.contains(&n.as_str())
        })
        .collect();
    writes.sort();
    let args = |tool: &str| match tool {
        "rename" => json!({ "image": "img1", "addr": entry, "name": "gated" }),
        "set_comment" => json!({ "image": "img1", "addr": entry, "text": "gated" }),
        "make_function" => json!({ "image": "img1", "addr": fx.seed }),
        other => panic!("{other}: a new write tool — route it through `App::agent_write`"),
    };
    assert_eq!(writes, ["make_function", "rename", "set_comment"], "the GUI host's write tools");

    let on_disk = disk(&fx);
    let (version, name) = block(|| (h.names_version(id), h.row_name(id, entry)));
    block(|| h.pause_agent_writes(true));
    for tool in &writes {
        let got = call(&c, tool, args(tool)).await;
        assert_eq!(got.is_error, Some(true), "{tool}: {}", text(&got));
        assert_eq!(text(&got), PAUSED, "{tool}");
    }
    // MCP-2: пауза автоанализа агентом — та же политика записей.
    let paused = call(&c, "analysis_control", json!({ "image": "img1", "action": "pause" })).await;
    assert_eq!(paused.is_error, Some(true), "{}", text(&paused));
    assert_eq!(text(&paused), PAUSED);

    // Записанная в журнал GUI-интеракция — не мутация проекта. Агент может
    // поставить просьбу даже на паузе; без отдельного Run от человека это
    // лишь pending, а не запущенная функция или полученные наблюдения.
    let tab = block(|| h.tab(&fx.sample).expect("the project tab").image_id);
    let offer = call(
        &c,
        "emulate_request",
        json!({ "tab": tab, "addr": entry, "budget": { "instructions": 1 } }),
    )
    .await;
    assert_ne!(offer.is_error, Some(true), "{}", text(&offer));
    let offer = offer.structured_content.expect("an emulation proposal");
    assert_eq!(offer["decision"], "pending");
    assert_eq!(offer["status"]["state"], "pending");
    let ticket = offer["ticket"].as_str().expect("opaque proposal ticket");
    let status = call(&c, "emulate_status", json!({ "ticket": ticket })).await;
    assert_ne!(status.is_error, Some(true), "{}", text(&status));
    let status = status.structured_content.expect("a proposal receipt");
    assert_eq!(status["decision"], "pending");
    assert!(status.get("outcome").is_none());
    block(|| {
        assert_eq!(h.gate_log(), writes, "every write tool reached the gate");
        let journal = h.mcp_journal();
        let proposal =
            journal.iter().find(|r| r.name == "emulate_request").expect("proposal audit");
        assert!(proposal.write, "GUI interaction remains visible in the journal");
        assert!(proposal.change.is_none(), "a proposal does not claim a project edit");
        assert_eq!(h.names_version(id), version, "the view is untouched");
        assert_eq!(h.row_name(id, entry), name);
        assert_eq!(h.row_name(id, fx.seed), None, "no optimistic row");
        assert_eq!(h.comment(id, entry), None);
        assert_eq!(h.pending_writes(), 0);
    });
    assert_eq!(disk(&fx), on_disk, "nothing written");

    block(|| h.pause_agent_writes(false));
    for tool in &writes {
        let got = call(&c, tool, args(tool)).await;
        assert_ne!(got.is_error, Some(true), "{tool}: {}", text(&got));
    }
    let log = block(|| h.gate_log());
    assert_eq!(log[writes.len()..], writes[..], "and again, written this time");
    let now = disk(&fx);
    assert_eq!(now.names.get(&(id, entry - fx.base)).map(String::as_str), Some("gated"));
    assert_eq!(now.comments.get(&(id, entry - fx.base)).map(String::as_str), Some("gated"));
    assert_eq!(now.seeds, [fx.seed - fx.base]);
    drop(c);
    assert!(block(|| h.shutdown()));
}

/// Спек §6.2, §17 п. 2: запись в scratch-вкладку — отказ, как у отдельного
/// сервера без проекта (`NotInProject` рядом с проектом, `NoProject` без
/// него); проектные инструменты — только проект GUI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scratch_tabs_and_project_tools_answer_like_the_spec() {
    let Some(fx) = fixture("scratch") else { return };
    let Some(other) = corpus("calls-x64-O2.exe") else { return };
    let (h, c) = start(&fx).await;
    let shown = other.display().to_string();
    let opened = call(&c, "open", json!({ "path": shown })).await;
    let img = opened.structured_content.expect("a structure")["image"].as_str().unwrap().to_owned();
    let entry =
        call(&c, "entry", json!({ "image": img })).await.structured_content.unwrap()["addr"]
            .as_u64()
            .unwrap();
    let e = protocol_error(
        try_call(&c, "rename", json!({ "image": img, "addr": entry, "name": "x" })).await,
    );
    assert_eq!(e, format!("`{shown}` is not in the open project (run `project_save` first)"));

    let project = fx.project.display().to_string();
    let got = call(&c, "project_open", json!({ "path": project })).await;
    assert_eq!(text(&got), format!("opened {project}: 1 images"));
    let got = call(&c, "project_save", json!({ "path": project })).await;
    assert_eq!(text(&got), format!("saved {project}: 1 images"), "scratch tabs are not added");
    let e = protocol_error(try_call(&c, "project_close", json!({})).await);
    assert_eq!(e, "the project belongs to the GUI: close it in the GUI");
    drop(c);
    assert!(block(|| h.shutdown()));

    // GUI без проекта: scratch-вкладка — `NoProject`, как у отдельного.
    let h = GuiHarness::start();
    let url = block(|| h.url()).unwrap();
    let c = connect(&url, h.token().as_deref()).await;
    call(&c, "open", json!({ "path": shown })).await;
    let e = protocol_error(
        try_call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "x" })).await,
    );
    assert_eq!(e, "no project open (run `project_open` or `project_save` first)");
    drop(c);
    assert!(block(|| h.shutdown()));
}

async fn reply(rx: tokio::sync::oneshot::Receiver<AgentReply>) -> AgentReply {
    tokio::time::timeout(Duration::from_secs(60), rx)
        .await
        .expect("an answer, not a hang")
        .expect("an answer, not a dropped envelope")
}

/// Спек MG §15: GUI перепроверяет вкладку записи — закрытая вкладка и
/// вкладка сменённого проекта дают отказ без записи; запись, ушедшая
/// писателю до закрытия вкладки или смены проекта, отвечается его
/// подтверждением и лежит в файле.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_tabs_and_project_changes_answer_pending_and_late_writes_cleanly() {
    let Some(fx) = fixture("gone") else { return };
    let (h, c) = start(&fx).await;
    let id = fx.image_id;
    let entry = entry(&c).await;
    let key = entry - fx.base;
    let tab = block(|| h.tab_ref(id)).expect("the tab's epoch");
    let rename = |name: &str| AgentCmd::Rename {
        tab,
        addr: entry,
        name: name.to_owned(),
        origin: "agent:test".into(),
        expect: None,
    };

    // Ушла писателю, вкладку тут же закрыли — ответ «записано», в файле.
    let rx = block(|| {
        let rx = h.inject(rename("before_close"));
        h.close_tab(id);
        rx
    });
    // MG-6: ответ несёт прежнее и новое имя — для журнала вызовов.
    match reply(rx).await {
        AgentReply::Done { changed: true, change: Some(c) } => {
            assert_eq!(c.after, "before_close");
            assert!(!c.before.is_empty() && c.before != c.after, "{c:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(disk(&fx).names.get(&(id, key)).map(String::as_str), Some("before_close"));
    // Пришла после закрытия — отказ, ничего не записано.
    let rx = block(|| h.inject(rename("after_close")));
    assert_eq!(reply(rx).await, AgentReply::Gone(TabGone::Closed));
    assert_eq!(block(|| h.pending_writes()), 0);

    // Открываем именно вкладку прежнего проекта, не перечитывая весь проект.
    block(|| h.open_project_sample(id));
    let seen = Instant::now();
    while block(|| h.row_name(id, entry)).as_deref() != Some("before_close") {
        assert!(seen.elapsed() < HANG, "the reopened tab did not pick up the committed edit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Вкладка проекта снова; ушла писателю — и рядом открыли другой проект
    // (MP-1: прежний остаётся открытым), а затем прежний закрыли.
    let (tab, other) = block(|| {
        assert!(h.wait_tab(&fx.sample, HANG).is_some());
        let tab = h.tab_ref(id).expect("the reopened tab");
        let other = fx.dir.join("other.vectre");
        vect_project::Project::create(&other).expect("another project");
        (tab, other)
    });
    let rename = |name: &str| AgentCmd::Rename {
        tab,
        addr: entry,
        name: name.to_owned(),
        origin: "agent:test".into(),
        expect: None,
    };
    let rx = block(|| {
        let rx = h.inject(rename("before_switch"));
        h.open(&other);
        rx
    });
    assert!(matches!(reply(rx).await, AgentReply::Done { changed: true, change: Some(c) }
            if c.after == "before_switch"),);
    assert_eq!(disk(&fx).names.get(&(id, key)).map(String::as_str), Some("before_switch"));
    // MP-1: другой проект открыт рядом — вкладка прежнего жива, запись
    // идёт в её проект, не в открытый последним.
    let opened = Instant::now();
    while !block(|| h.project_open(&other)) {
        assert!(opened.elapsed() < HANG, "the other project never opened");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rx = block(|| h.inject(rename("next_to_other")));
    assert!(matches!(reply(rx).await, AgentReply::Done { changed: true, .. }));
    assert_eq!(disk(&fx).names.get(&(id, key)).map(String::as_str), Some("next_to_other"));
    assert!(
        vect_project::open_patiently(&other, true, HANG)
            .expect("other")
            .names()
            .expect("names")
            .is_empty(),
        "nothing went into the other project"
    );
    // Прежний проект закрыт — запись во вкладку его: «project changed».
    block(|| h.close_project(&fx.project));
    let rx = block(|| h.inject(rename("after_close_project")));
    assert_eq!(reply(rx).await, AgentReply::Gone(TabGone::ProjectChanged));
    drop(c);
    assert!(block(|| h.shutdown()));
}

/// Спек MG §13: выход из GUI сразу после записи агента — ответ за секунды;
/// «записано» — значит в файле.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_the_gui_mid_rename_answers_and_keeps_an_acknowledged_write() {
    let Some(fx) = fixture("exit") else { return };
    let (h, c) = start(&fx).await;
    let entry = entry(&c).await;
    let c = std::sync::Arc::new(c);
    let agent = std::sync::Arc::clone(&c);
    let task = tokio::spawn(async move {
        let r = try_call(
            &agent,
            "rename",
            json!({ "image": "img1", "addr": entry, "name": "at_exit" }),
        )
        .await;
        (r, Instant::now())
    });
    tokio::time::sleep(Duration::from_millis(5)).await;
    let t0 = Instant::now();
    let stopped = block(|| h.shutdown());
    let (result, at) =
        tokio::time::timeout(Duration::from_secs(10), task).await.expect("an answer").unwrap();
    assert!(stopped, "the pool stopped in time");
    let written = disk(&fx).names.get(&(fx.image_id, entry - fx.base)).cloned();
    match result {
        Ok(r) if r.is_error != Some(true) => {
            assert_eq!(written.as_deref(), Some("at_exit"), "«renamed» means written");
        }
        other => {
            println!("MG-4: the client saw {other:?}");
            // LST-2: ошибка «VectRE GUI is closing», а не обрыв по пределу
            // слива соединений (HTTP 500 через `GRACE` — причина флака).
            assert!(format!("{other:?}").contains("VectRE GUI is closing"), "{other:?}");
            assert!(at.saturating_duration_since(t0) < Duration::from_secs(3), "{:?}", at - t0);
        }
    }
}

/// MG-3 → MG-4: `open` агентом файла, открытого вкладкой проекта без слота
/// (пользователь ещё не решил об анализе), — та же вкладка, не вторая.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_opening_a_waiting_project_tab_analyzes_that_tab() {
    let Some(fx) = fixture("dup") else { return };
    let h = GuiHarness::start_with(HarnessOptions { accept_offers: false, ..Default::default() });
    let url = block(|| {
        h.open_project(&fx.project, fx.image_id);
        let deadline = Instant::now() + HANG;
        while h.tab(&fx.sample).is_none() {
            assert!(Instant::now() < deadline, "the project tab never opened");
            std::thread::sleep(Duration::from_millis(5));
        }
        h.url().expect("the GUI host listens")
    });
    let tab = block(|| h.tab(&fx.sample)).expect("the tab");
    assert!(!tab.slot, "the tab waits for the user's decision");
    let c = connect(&url, h.token().as_deref()).await;
    let opened = call(&c, "open", json!({ "path": fx.sample.display().to_string() })).await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
    let id = fx.sample.file_name().unwrap().to_str().unwrap();
    assert_eq!(opened.structured_content.expect("a structure")["image"], id);
    block(|| {
        assert_eq!(h.tab_count(&fx.sample), 1, "no second tab of the same file");
        let tab = h.tab(&fx.sample).expect("the tab");
        assert_eq!(tab.image_id, fx.image_id, "the project's own tab");
        assert!(tab.slot, "analysed for the agent");
    });
    // И пишется в проект — это его вкладка.
    let entry = entry(&c).await;
    let got = call(&c, "rename", json!({ "image": "img1", "addr": entry, "name": "x" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    drop(c);
    assert!(block(|| h.shutdown()));
}
