//! The raw disassembly survives failure of its optional project annotations.

mod common;

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use common::{call, open, start, text};
use rmcp::model::{ReadResourceRequestParams, ResourceContents};
use serde_json::json;
use vect_project::Project;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        for file in ["private-test-name.vectre", "saved.vectre"] {
            let _ = fs::remove_file(self.0.join(file));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn project_read_failure_preserves_raw_disassembly_without_disclosing_the_project() {
    let exe = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
    if !vect_image::test_input::present(&exe) {
        return;
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir =
        std::env::temp_dir().join(format!("vect-mcp-read-side-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = Scratch(dir);
    let project = dir.0.join("private-test-name.vectre");
    let bytes = fs::read(&exe).unwrap();
    let pe = vect_image::Image::open(&bytes).unwrap();
    let entry = pe.entry_point().unwrap();
    {
        let p = Project::create(&project).unwrap();
        let image_id = p.add_image(&exe, None).unwrap();
        p.set_comment(image_id, entry - pe.base(), "exact entry").unwrap();
        // A malformed persisted RVA maps below base and sorts last as a
        // project key, but before the entry in VA order.
        p.set_comment(image_id, 0u64.wrapping_sub(pe.base()), "not a code address").unwrap();
    }

    let live = start().await;
    let reply = call(&live, "project_open", json!({"path": project})).await;
    assert_ne!(reply.is_error, Some(true), "{}", text(&reply));
    let image = open(&live, exe.to_str().unwrap()).await;
    let address = json!({"image": image, "addr": entry});
    let baseline = call(&live, "disasm", address.clone()).await;
    assert_ne!(baseline.is_error, Some(true), "{}", text(&baseline));
    let code = text(&baseline);
    let baseline = baseline.structured_content.unwrap();
    let blocks = &baseline["blocks"];
    assert!(blocks.as_array().is_some_and(|b| !b.is_empty()));
    assert_eq!(baseline["comments"].as_array().unwrap().len(), 1);
    assert_eq!(baseline["comments"][0]["addr"], entry);
    assert_eq!(baseline["comments"][0]["text"], "exact entry");

    // Replace only our own once-valid test database, after the workspace
    // opened it. The image and its in-memory analysis remain available.
    fs::rename(&project, dir.0.join("saved.vectre")).unwrap();
    fs::write(&project, b"this is not a VectRE database").unwrap();
    let resource = live
        .client
        .read_resource(ReadResourceRequestParams::new(format!(
            "vectre://{image}/disasm/{entry:#x}"
        )))
        .await
        .unwrap();
    let [ResourceContents::TextResourceContents { text: raw, .. }] = resource.contents.as_slice()
    else {
        panic!("expected one raw disassembly resource");
    };
    assert_eq!(raw, &code);

    let degraded = call(&live, "disasm", address).await;
    assert_ne!(degraded.is_error, Some(true), "{}", text(&degraded));
    assert_eq!(text(&degraded), code);
    let degraded = degraded.structured_content.unwrap();
    assert_eq!(&degraded["blocks"], blocks);
    assert_eq!(degraded["annotations_unavailable"], true);
    assert!(degraded.get("comments").is_none());
    assert!(degraded.get("project_name").is_none());
    assert!(!degraded.to_string().contains("private-test-name"));
}
