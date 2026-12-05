//! Project edits in the real MCP reply, separate from the decoded instructions.

mod common;

use std::path::{Path, PathBuf};

use common::{Live, call, open, start, text};
use serde_json::{Value, json};
use vect_project::Project;

struct ProjectFile(PathBuf);

impl Drop for ProjectFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn ok(live: &Live, tool: &'static str, args: Value) -> Value {
    let reply = call(live, tool, args).await;
    assert_ne!(reply.is_error, Some(true), "{tool}: {}", text(&reply));
    reply.structured_content.unwrap_or(Value::Null)
}

fn assert_annotation(value: &Value, entry: u64, blocks: &Value) {
    assert_eq!(value["project_name"], "classify_sign");
    assert_eq!(&value["blocks"], blocks, "the decoded instructions did not change");
    let notes = value["comments"].as_array().expect("structured project comments");
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["addr"], entry);
    assert_eq!(notes[0]["text"], "Comparison result, not a byte replacement.");
    assert!(notes[0]["origin"].as_str().is_some_and(|s| s.starts_with("agent:")));
}

#[tokio::test(flavor = "multi_thread")]
async fn project_annotations_follow_disasm_through_rename_comment_reopen_and_undo() {
    let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
    let pdb = exe.with_extension("pdb");
    let bytes = std::fs::read(&exe).expect("owned corpus PE");
    let image = vect_image::Image::open(&bytes).unwrap();
    let entry = vect_symbols::pdb_functions(&std::fs::read(&pdb).unwrap(), image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name == "sign")
        .expect("owned corpus symbol")
        .addr;
    let path =
        std::env::temp_dir().join(format!("vect-mcp-disasm-project-{}.vectre", std::process::id()));
    let _guard = ProjectFile(path.clone());
    Project::create(&path).unwrap().add_image(&exe, Some(&pdb)).unwrap();
    let project = path.to_str().unwrap();

    let live = start().await;
    ok(&live, "project_open", json!({ "path": project })).await;
    let image = open(&live, exe.to_str().unwrap()).await;
    let at = json!({ "image": image, "addr": entry });
    let before = ok(&live, "disasm", at.clone()).await;
    assert!(!before["blocks"].as_array().unwrap().is_empty());
    assert!(before.get("project_name").is_none());
    assert!(before.get("comments").is_none());

    ok(&live, "rename", json!({ "image": image, "addr": entry, "name": "classify_sign" })).await;
    ok(
        &live,
        "set_comment",
        json!({ "image": image, "addr": entry, "text": "Comparison result, not a byte replacement." }),
    )
    .await;
    let after = ok(&live, "disasm", at.clone()).await;
    assert_annotation(&after, entry, &before["blocks"]);

    ok(&live, "project_save", json!({ "path": project })).await;
    ok(&live, "project_close", json!({})).await;
    ok(&live, "project_open", json!({ "path": project })).await;
    let reopened = ok(&live, "disasm", at.clone()).await;
    assert_annotation(&reopened, entry, &before["blocks"]);

    let undone = ok(&live, "undo_origin", json!({})).await;
    assert_eq!(undone["reverted"], 2);
    let cleared = ok(&live, "disasm", at).await;
    assert_eq!(cleared, before);
    assert_eq!(std::fs::read(exe).unwrap(), bytes, "project edits never write the PE");
    ok(&live, "project_close", json!({})).await;
}
