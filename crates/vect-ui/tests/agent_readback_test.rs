//! FIX-RN: всё, что агент записал через GUI-хост, читается его же
//! инструментами сразу — без того, чтобы пользователь шевельнулся.
//!
//! Владелец (OrionTown, codex): 36 `set_comment` ответили ok и попали в
//! `changes`, но `comments` отвечал пусто, а повторная запись с `expect`
//! по прочитанному — `conflict` с уже записанным текстом. Знания вкладки
//! (`comments`, `names`) публиковались только при смене ключа контекста
//! GUI, а ни комментарий, ни владелец в этот ключ не входят.
//!
//! И путь `rename` агента: адрес, который `function` разбирает, но обход
//! функций не нашёл, — отказ с путём, `make_function`, затем `rename`, и
//! `names` / `function` видят имя.

mod common;

use std::path::PathBuf;

use common::{Client, HANG, call, connect, corpus, text};
use serde_json::{Value, json};
use vect_db::queries::{Function, cfg as cfg_of, functions};
use vect_ui::harness::GuiHarness;

struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    sample: PathBuf,
    image_id: u64,
    /// Начало блока внутри найденной функции — не функция.
    inner: u64,
    /// Найденная функция без комментария.
    func: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Option<Fixture> {
    let sample = corpus("calls-x64-Od.exe")?;
    let dir = std::env::temp_dir().join(format!("vect-ui-readback-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("agent.vectre");
    let p = vect_project::Project::create(&project).expect("create project");
    let image_id = p.add_image(&sample, None).expect("add image");
    drop(p);
    let (db, img) = vect_db::open_path(&sample).expect("open");
    let found = functions(&db, img).clone();
    let (func, inner) = found
        .iter()
        .find_map(|&f| {
            let graph = cfg_of(&db, img, Function::new(&db, f));
            let inner = graph.blocks().map(|(_, b)| b.start).find(|&s| s != f)?;
            found.binary_search(&inner).is_err().then_some((f, inner))
        })
        .expect("an inner block");
    Some(Fixture { dir, project, sample, image_id, inner, func })
}

async fn start(fx: &Fixture) -> (GuiHarness, Client) {
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| {
        h.open_project(&fx.project, fx.image_id);
        assert!(h.wait_tab(&fx.sample, HANG).is_some(), "the project tab never got ready");
        h.url().expect("the GUI host listens")
    });
    let client = connect(&url, h.token().as_deref()).await;
    // Псевдоним `img1` — после `images`, как у агента.
    call(&client, "images", json!({})).await;
    (h, client)
}

fn items(r: &rmcp::model::CallToolResult) -> Vec<Value> {
    r.structured_content.clone().expect("a structure")["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn text_at(items: &[Value], addr: u64) -> Option<String> {
    items.iter().find(|i| i["addr"] == addr).and_then(|i| i["text"].as_str()).map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_comment_is_read_back_at_once_and_writing_it_again_is_no_conflict() {
    let Some(fx) = fixture("comment") else { return };
    let (h, c) = start(&fx).await;
    let addr = fx.func;
    let before = call(&c, "comments", json!({ "image": "img1" })).await;
    assert_eq!(text_at(&items(&before), addr), None, "{}", text(&before));

    let got =
        call(&c, "set_comment", json!({ "image": "img1", "addr": addr, "text": "agent note" }))
            .await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let after = call(&c, "comments", json!({ "image": "img1" })).await;
    assert_eq!(
        text_at(&items(&after), addr).as_deref(),
        Some("agent note"),
        "the agent reads back what it wrote: {}",
        text(&after)
    );

    // Повтор той же записи с `expect` по прочитанному — не конфликт.
    let again = call(
        &c,
        "set_comment",
        json!({ "image": "img1", "addr": addr, "text": "agent note", "expect": "agent note" }),
    )
    .await;
    assert_ne!(again.is_error, Some(true), "{}", text(&again));
    drop(c);
    assert!(tokio::task::block_in_place(|| h.shutdown()), "the GUI stopped in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_rename_of_a_thunk_goes_make_function_then_rename_and_reads_back() {
    let Some(fx) = fixture("rename") else { return };
    let (h, c) = start(&fx).await;
    let addr = fx.inner;

    let f = call(&c, "function", json!({ "image": "img1", "addr": addr })).await;
    assert_eq!(f.structured_content.clone().unwrap()["found"], false, "{}", text(&f));
    let args = json!({ "image": "img1", "addr": addr, "name": "thunk_label" });
    let r = call(&c, "rename", args.clone()).await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
    assert!(text(&r).contains("make_function"), "{}", text(&r));

    let m = call(&c, "make_function", json!({ "image": "img1", "addr": addr })).await;
    assert_ne!(m.is_error, Some(true), "{}", text(&m));
    let r = call(&c, "rename", args).await;
    assert_ne!(r.is_error, Some(true), "{}", text(&r));

    let names = call(&c, "names", json!({ "image": "img1" })).await;
    assert_eq!(text_at(&items(&names), addr).as_deref(), Some("thunk_label"), "{}", text(&names));
    let f = call(&c, "function", json!({ "image": "img1", "addr": addr })).await;
    assert_eq!(f.structured_content.clone().unwrap()["name"], "thunk_label", "{}", text(&f));
    assert_eq!(
        tokio::task::block_in_place(|| h.row_name(fx.image_id, addr)).as_deref(),
        Some("thunk_label"),
        "the Functions row"
    );
    // Повтор с `expect` = прочитанное имя — не конфликт.
    let again = call(
        &c,
        "rename",
        json!({ "image": "img1", "addr": addr, "name": "thunk_label", "expect": "thunk_label" }),
    )
    .await;
    assert_ne!(again.is_error, Some(true), "{}", text(&again));
    drop(c);
    assert!(tokio::task::block_in_place(|| h.shutdown()), "the GUI stopped in time");
}
