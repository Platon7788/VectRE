//! SCR-2: агент пишет во вкладку GUI без проекта — в её хранилище образца
//! (то же, что и правки человека в этой вкладке): имя и комментарий с
//! происхождением агента лежат в файле, `names` / `comments` их видят, и
//! новое открытие образца без проекта возвращает их. Без каталога
//! хранилищ — прежний отказ «нет проекта» (`agent_write_test`).

mod common;

use std::path::PathBuf;

use common::{HANG, call, connect, corpus, text};
use serde_json::json;
use vect_project::{ItemKind, samples};
use vect_ui::harness::{GuiHarness, HarnessOptions};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn block<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_edits_of_a_projectless_tab_go_to_its_sample_store() {
    let Some(sample) = corpus("calls-x64-O2.exe") else { return };
    let dir = std::env::temp_dir().join(format!("vect-ui-agent-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _g = Dir(dir.clone());
    let opts = || HarnessOptions { artifacts_dir: Some(dir.clone()), ..HarnessOptions::default() };
    let shown = sample.display().to_string();

    let h = GuiHarness::start_with(opts());
    let url = block(|| h.url()).unwrap();
    let c = connect(&url, h.token().as_deref()).await;
    let opened = call(&c, "open", json!({ "path": shown })).await;
    let img = opened.structured_content.expect("a structure")["image"].as_str().unwrap().to_owned();
    let entry =
        call(&c, "entry", json!({ "image": img })).await.structured_content.unwrap()["addr"]
            .as_u64()
            .unwrap();
    let got =
        call(&c, "rename", json!({ "image": img, "addr": entry, "name": "agent_entry" })).await;
    assert!(text(&got).contains("agent_entry"), "{}", text(&got));
    call(&c, "set_comment", json!({ "image": img, "addr": entry, "text": "agent note" })).await;
    let names = call(&c, "names", json!({ "image": img })).await;
    let listed = text(&names);
    assert!(listed.contains("agent_entry") && listed.contains("agent"), "{listed}");
    drop(c);
    assert!(block(|| h.shutdown()));

    let sha = vect_project::hash_file(&sample).unwrap();
    let store = samples::store_path(&dir.join("samples"), &sha);
    {
        let p = vect_project::open_patiently(&store, true, HANG).expect("the store exists");
        let id = p.sample_image_id().unwrap();
        let k = p.sample_knowledge().unwrap();
        let (&rva, name) = k.names.iter().next().expect("a name in the store");
        assert_eq!(name, "agent_entry");
        assert_eq!(k.comments.values().next().map(String::as_str), Some("agent note"));
        let owner = p.owner_of(ItemKind::Name, id, rva).unwrap().unwrap();
        assert!(vect_project::origin::is_agent(&owner.origin), "{}", owner.origin);
    }

    // Новое открытие без проекта: знания — из хранилища, с владельцем.
    let h = GuiHarness::start_with(opts());
    let url = block(|| h.url()).unwrap();
    let c = connect(&url, h.token().as_deref()).await;
    let opened = call(&c, "open", json!({ "path": shown })).await;
    let img = opened.structured_content.expect("a structure")["image"].as_str().unwrap().to_owned();
    let deadline = std::time::Instant::now() + HANG;
    loop {
        let names = call(&c, "names", json!({ "image": img })).await;
        let listed = text(&names);
        if listed.contains("agent_entry") {
            assert!(listed.contains("agent"), "the owner came back too: {listed}");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the store's names never came back");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // Свои правки вкладки без проекта откатываются по образу: файл и вид.
    let undone = call(&c, "undo_origin", json!({ "image": img })).await;
    let out = undone.structured_content.expect("a structure");
    assert_eq!(out["reverted"], 2, "{out}");
    let deadline = std::time::Instant::now() + HANG;
    loop {
        let names = call(&c, "names", json!({ "image": img })).await;
        if !text(&names).contains("agent_entry") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the view kept the undone name");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    drop(c);
    assert!(block(|| h.shutdown()));
}
