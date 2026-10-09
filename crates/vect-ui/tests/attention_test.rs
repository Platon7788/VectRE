//! MCP-1 (дизайн 2026-10-05 §4.4, приёмка §10): два агента и человек в
//! одном GUI — вид человека не двигается ни разу.
//!
//! Владелец (2026-10-05): «2 агента работают с mcp-gui … меня не должно
//! кидать по разным частям UI; достаточно, чтобы обновлялись элементы,
//! которые сейчас передо мной».
//!
//! - Два агента (`revr`, `scout`) зовут `gui_goto`, `gui_focus`,
//!   `gui_highlight`, пишут имена, комментарии, «сделать функцией»; человек
//!   стоит на своей функции и прокрутке — вкладка, функция, переход листинга,
//!   выделение, прокрутка не меняются; переходы агентов — предложения
//!   (одно на агента и вкладку), бейдж вкладки.
//! - Человек «следует» за `revr` — его переход двигает вид; собственный
//!   клик человека следование снимает.
//! - Имя человека агент не перезаписывает (`human_owned`); настройка
//!   разрешает. `expect` по устаревшему виду — `conflict`.
//! - «Отменить всё агента» откатывает только его правки; кольцо изменений
//!   (`changes`) называет, кто что сделал.
//! - Сессии старого протокола видны в учёте хоста; файл обнаружения
//!   харнесса называет порт хоста и ключ моста, ключ открывает дверь.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{HANG, call, connect_as, corpus, text};
use serde_json::{Value, json};
use vect_db::queries::functions;
use vect_ui::harness::{GuiHarness, HarnessOptions};

struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    sample: PathBuf,
    image_id: u64,
    funcs: Vec<u64>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Option<Fixture> {
    let sample = corpus("calls-x64-Od.exe")?;
    let dir = std::env::temp_dir().join(format!("vect-ui-attention-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("attention.vectre");
    let p = vect_project::Project::create(&project).expect("create project");
    let image_id = p.add_image(&sample, None).expect("add image");
    drop(p);
    let (db, img) = vect_db::open_path(&sample).expect("open");
    let funcs = functions(&db, img).clone();
    assert!(funcs.len() >= 8, "{} functions", funcs.len());
    Some(Fixture { dir, project, sample, image_id, funcs })
}

fn block<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

async fn start(fx: &Fixture, app_dir: Option<PathBuf>) -> GuiHarness {
    let h = GuiHarness::start_with(HarnessOptions { app_dir, ..HarnessOptions::default() });
    block(|| {
        h.open_project(&fx.project, fx.image_id);
        let tab = h.wait_tab(&fx.sample, HANG).expect("the project tab");
        assert!(tab.slot, "the tab has its slot");
    });
    h
}

fn sc(r: &rmcp::model::CallToolResult) -> Value {
    r.structured_content.clone().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_agents_writing_and_pointing_do_not_move_the_human() {
    let Some(fx) = fixture("two") else { return };
    let h = start(&fx, None).await;
    let url = block(|| h.url()).expect("the host listens");
    let token = block(|| h.token());
    let revr = connect_as(&url, token.as_deref(), "revr").await;
    let scout = connect_as(&url, token.as_deref(), "scout").await;
    let image = call(&revr, "images", json!({})).await;
    let image = sc(&image)["images"][0]["image"].as_str().unwrap().to_owned();
    let f = &fx.funcs;

    // Человек: своя функция, своя строка, своя прокрутка.
    block(|| {
        assert!(h.click_function(fx.image_id, f[1]));
        h.click_listing(f[1]);
        h.scroll_listing(42.5);
    });
    let before = block(|| h.view_probe());
    assert_eq!(before.function, Some(f[1]), "{before:?}");

    // Агенты показывают и пишут.
    for (agent, addr) in [(&revr, f[3]), (&scout, f[4]), (&revr, f[5])] {
        let r = call(agent, "gui_goto", json!({ "image": image, "addr": addr })).await;
        assert_eq!(sc(&r)["delivered"], "suggested", "{}", text(&r));
    }
    call(&scout, "gui_focus", json!({ "image": image })).await;
    call(&revr, "gui_highlight", json!({ "image": image, "addrs": [f[6]] })).await;
    let r =
        call(&revr, "rename", json!({ "image": image, "addr": f[3], "name": "revr_three" })).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let r =
        call(&scout, "rename", json!({ "image": image, "addr": f[4], "name": "scout_four" })).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    call(&scout, "set_comment", json!({ "image": image, "addr": f[2], "text": "scout was here" }))
        .await;
    call(&revr, "make_function", json!({ "image": image, "addr": f[7] + 1 })).await;

    let after = block(|| h.view_probe());
    assert_eq!(after, before, "the human's view did not move");
    // Предложения: одно на агента и вкладку (у revr новое заменило старое).
    let sugg = block(|| h.suggestions());
    let mut who: Vec<(&str, u64)> = sugg.iter().map(|(o, _, a)| (o.as_str(), *a)).collect();
    who.sort_unstable();
    assert_eq!(who, [("agent:revr", f[5]), ("agent:scout", f[4])], "{sugg:?}");
    assert!(block(|| h.agent_badge(fx.image_id)) >= 2);

    // Следует за revr — его переход двигает вид; свой клик — снимает.
    block(|| h.follow("agent:revr", true));
    let r = call(&revr, "gui_goto", json!({ "image": image, "addr": f[6] })).await;
    assert_eq!(sc(&r)["delivered"], "moved", "{}", text(&r));
    assert_eq!(block(|| h.view_probe()).pending_goto, Some(f[6]));
    let ctx = call(&scout, "gui_context", json!({})).await;
    assert_eq!(sc(&ctx)["following"], json!(["revr"]), "{}", text(&ctx));
    block(|| h.click_listing(f[1]));
    let r = call(&revr, "gui_goto", json!({ "image": image, "addr": f[3] })).await;
    assert_eq!(sc(&r)["delivered"], "suggested", "a click of the human stops following");

    // «Перейти» — человек сам идёт к предложению.
    block(|| h.accept_suggestion("agent:revr", fx.image_id));
    assert_eq!(block(|| h.view_probe()).pending_goto, Some(f[3]));
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn human_names_expect_undo_and_the_change_ring() {
    let Some(fx) = fixture("names") else { return };
    let h = start(&fx, None).await;
    let url = block(|| h.url()).expect("the host listens");
    let token = block(|| h.token());
    let revr = connect_as(&url, token.as_deref(), "revr").await;
    let scout = connect_as(&url, token.as_deref(), "scout").await;
    let image = sc(&call(&revr, "images", json!({})).await)["images"][0]["image"]
        .as_str()
        .unwrap()
        .to_owned();
    let f = &fx.funcs;
    let since = sc(&call(&revr, "changes", json!({})).await)["next_seq"].as_u64().unwrap();

    // Человек назвал f[1]; агент не перезаписывает.
    block(|| {
        h.user_rename(fx.image_id, f[1], "human_one");
        assert!(h.wait_row(fx.image_id, f[1], Some("human_one"), HANG));
    });
    let r =
        call(&revr, "rename", json!({ "image": image, "addr": f[1], "name": "agent_one" })).await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
    assert!(text(&r).starts_with("human_owned:"), "{}", text(&r));
    assert_eq!(block(|| h.row_name(fx.image_id, f[1])).as_deref(), Some("human_one"));
    // Настройка «агенты могут менять мои имена».
    block(|| h.set_agents_may_overwrite_human(true));
    let r =
        call(&revr, "rename", json!({ "image": image, "addr": f[1], "name": "agent_one" })).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    block(|| h.set_agents_may_overwrite_human(false));

    // `expect`: scout видел старое имя — конфликт с тем, кто поставил новое.
    let r = call(
        &scout,
        "rename",
        json!({ "image": image, "addr": f[1], "name": "scout_one", "expect": "human_one" }),
    )
    .await;
    assert_eq!(r.is_error, Some(true));
    assert!(text(&r).starts_with("conflict:") && text(&r).contains("revr"), "{}", text(&r));
    // Свои правки агентов.
    call(&revr, "rename", json!({ "image": image, "addr": f[2], "name": "revr_two" })).await;
    call(&scout, "rename", json!({ "image": image, "addr": f[3], "name": "scout_three" })).await;

    // Кольцо называет всех.
    let ch = sc(&call(&scout, "changes", json!({ "since": since })).await);
    let rows: Vec<(String, String)> = ch["changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "rename")
        .map(|c| (c["by"].as_str().unwrap().to_owned(), c["new"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(
        rows,
        [
            ("human".to_owned(), "human_one".to_owned()),
            ("revr".to_owned(), "agent_one".to_owned()),
            ("revr".to_owned(), "revr_two".to_owned()),
            ("scout".to_owned(), "scout_three".to_owned()),
        ],
        "{ch}"
    );

    // «Отменить всё агента revr» — его правки прочь, scout на месте; правка
    // revr поверх имени человека откатывается к имени человека.
    block(|| {
        h.undo_agent("agent:revr");
        assert!(h.wait_row(fx.image_id, f[2], None, HANG), "revr_two reverted");
        assert!(h.wait_row(fx.image_id, f[1], Some("human_one"), HANG), "back to the human's");
        assert_eq!(h.row_name(fx.image_id, f[3]).as_deref(), Some("scout_three"));
    });
    // Агент сам: `undo_origin` откатывает только свои.
    let out = sc(&call(&scout, "undo_origin", json!({})).await);
    assert_eq!(
        (out["agent"].as_str(), out["reverted"].as_u64()),
        (Some("scout"), Some(1)),
        "{out}"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_discovery_file_names_the_host_and_its_bridge_key_opens_the_door() {
    let Some(fx) = fixture("disc") else { return };
    let app_dir = fx.dir.join("app");
    let h = start(&fx, Some(app_dir.clone())).await;
    let url = block(|| h.url()).expect("the host listens");
    let path = app_dir.join("gui-host.json");
    let mut gui = None;
    for _ in 0..200 {
        gui = vect_mcp::discovery::read_live(&path).filter(|g| g.host_enabled);
        if gui.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let gui = gui.expect("gui-host.json names a listening host");
    assert_eq!(gui.url().as_deref(), Some(url.as_str()));
    let key = gui.bridge_key.clone().expect("a bridge key");
    // Ключ моста — дверь; старый протокол — сессия в учёте хоста.
    let mut c = vect_mcp::check::RawClient::new(&url, Some(&key));
    let me = [("x-vectre-agent", "probe")];
    c.initialize("bridge-probe", &me).await.expect("the bridge key opens");
    let info =
        c.call("tools/call", json!({ "name": "server_info", "arguments": {} }), &me).await.unwrap();
    let info = &info.body.unwrap()["result"]["structuredContent"];
    assert_eq!(info["host"], "gui");
    assert_eq!(info["caller"]["key"], "bridge");
    assert_eq!(info["caller"]["agent"], "probe");
    let live = block(|| h.sessions()).live;
    assert!(live.iter().any(|s| s.key.as_deref() == Some("bridge")), "{live:?}");
    c.close().await;
    // Хост выключен — файл говорит «выключен», GUI жив.
    block(|| h.set_host(false));
    for _ in 0..200 {
        if vect_mcp::discovery::read_live(&path).is_some_and(|g| !g.host_enabled) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let off = vect_mcp::discovery::read_live(&path).expect("the GUI is still alive");
    assert!(!off.host_enabled && off.port.is_none(), "{off:?}");
    drop(h);
    assert!(vect_mcp::discovery::read(&path).is_none(), "the file leaves with the GUI");
}
