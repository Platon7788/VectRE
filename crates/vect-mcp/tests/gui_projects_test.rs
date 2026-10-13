//! MP-3: несколько проектов в GUI глазами агента (поддельный GUI,
//! `testkit::FakeGuiLink`). Один файл во вкладках двух проектов — два образа
//! с разными идентификаторами, каждый называет свой проект; запись идёт в
//! проект вкладки; путь, общий у двух вкладок, — отказ со списком, не
//! догадка; `undo_origin`, `project_open` / `project_save` — по названному
//! проекту, а не по активному; образ закрытого проекта — «the project
//! changed in the GUI».

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{Live, call, start_server, text, try_call};
use rmcp::model::{CallToolResult, ClientCapabilities};
use serde_json::{Value, json};
use vect_mcp::testkit::FakeGuiLink;
use vect_mcp::{AgentCmd, GuiProject, VectServer, Workspace};

fn exe() -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-O2.exe");
    let path = std::fs::canonicalize(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    vect_project::canonical_path(&path).unwrap_or(path)
}

fn protocol_error(r: Result<CallToolResult, rmcp::ServiceError>) -> String {
    match r {
        Err(rmcp::ServiceError::McpError(e)) => e.message.to_string(),
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

/// GUI-хост над поддельным GUI с двумя открытыми проектами (`alpha` —
/// первым, `beta` — активным) и вкладкой `calls-x64-O2.exe` в каждом.
async fn two_projects() -> (Live, Arc<FakeGuiLink>, PathBuf, PathBuf, u64, u64) {
    let link = FakeGuiLink::new();
    let ws = Arc::new(Workspace::gui(link.clone()));
    let live = start_server(
        VectServer::new(Arc::clone(&ws)),
        vect_mcp::HttpConfig { token: None, port: 0, ..Default::default() },
        ClientCapabilities::default(),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("vect-mcp-mp3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (alpha, beta) = (dir.join("alpha.vectre"), dir.join("beta.vectre"));
    for p in [&alpha, &beta] {
        std::fs::write(p, b"").unwrap();
    }
    link.add_project(GuiProject { path: alpha.clone(), images: 1, ..Default::default() });
    let a = link.open_tab_in(&exe(), Some(&alpha)).unwrap();
    link.add_project(GuiProject { path: beta.clone(), images: 2, ..Default::default() });
    let b = link.open_tab_in(&exe(), Some(&beta)).unwrap();
    assert_ne!(a, b, "one file in two projects is two tabs");
    (live, link, alpha, beta, a, b)
}

fn images(r: &CallToolResult) -> Vec<(String, Option<String>)> {
    r.structured_content.as_ref().unwrap()["images"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (i["image"].as_str().unwrap().to_owned(), i["project"].as_str().map(str::to_owned))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_sees_every_open_project_and_each_images_project() {
    let (live, _link, alpha, beta, _, _) = two_projects().await;
    let (a, b) = (alpha.display().to_string(), beta.display().to_string());
    let listed = call(&live, "images", json!({})).await;
    assert_eq!(
        images(&listed),
        [
            ("calls-x64-O2.exe".to_owned(), Some(a.clone())),
            ("calls-x64-O2.exe@beta".to_owned(), Some(b.clone())),
        ]
    );
    assert!(text(&listed).contains(&format!("patches, project {b}")), "{}", text(&listed));

    let info = call(&live, "server_info", json!({})).await;
    let s = info.structured_content.unwrap();
    assert_eq!(s["project"], json!(b), "the active project");
    assert_eq!(s["projects"], json!([a, b]));
    assert_eq!(s["images"][1]["project"], json!(b));
    assert!(s["text"].as_str().unwrap().contains(&format!("open projects: {a}, {b}")));

    let projects = call(&live, "projects", json!({})).await;
    let open = projects.structured_content.unwrap()["open"].clone();
    assert_eq!(open[0]["name"], "alpha");
    assert_eq!(open[0]["active"], false);
    assert_eq!(open[1]["name"], "beta");
    assert_eq!(open[1]["active"], true);
    assert_eq!(open[1]["images"], 2);

    let ctx = call(&live, "gui_context", json!({})).await;
    let c = ctx.structured_content.unwrap();
    assert_eq!(c["projects"], json!([a, b]));
    assert_eq!(c["tabs"][0]["project"], json!(a));
    assert_eq!(c["tabs"][1]["project"], json!(b));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_goes_to_the_project_its_image_names() {
    let (live, link, _alpha, _beta, a, b) = two_projects().await;
    call(&live, "images", json!({})).await;
    let entry = call(&live, "entry", json!({ "image": "calls-x64-O2.exe@beta" }))
        .await
        .structured_content
        .unwrap()["addr"]
        .as_u64()
        .unwrap();
    for (image, tab) in [("calls-x64-O2.exe@beta", b), ("calls-x64-O2.exe", a)] {
        let got =
            call(&live, "rename", json!({ "image": image, "addr": entry, "name": image })).await;
        assert_ne!(got.is_error, Some(true), "{}", text(&got));
        let sent = link.commands().into_iter().rev().find_map(|c| match c {
            AgentCmd::Rename { tab, name, .. } => Some((tab.gui_id, name)),
            _ => None,
        });
        assert_eq!(sent, Some((tab, image.to_owned())), "{image}");
    }
    // Путь файла — две вкладки: какую, решает агент.
    let path = exe().display().to_string();
    let e = protocol_error(
        try_call(&live, "rename", json!({ "image": path, "addr": entry, "name": "x" })).await,
    );
    assert!(
        e.starts_with(&format!(
            "ambiguous image: {path} names calls-x64-O2.exe, calls-x64-O2.exe@beta"
        )),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn open_of_a_file_in_two_projects_asks_which_one() {
    let (live, _link, alpha, beta, _, _) = two_projects().await;
    let path = exe().display().to_string();
    let e = protocol_error(try_call(&live, "open", json!({ "path": path })).await);
    assert!(e.contains("is open in the GUI as 2 tabs"), "{e}");
    assert!(e.contains("calls-x64-O2.exe (project alpha)"), "{e}");
    assert!(e.contains("calls-x64-O2.exe@beta (project beta)"), "{e}");
    for (project, want) in
        [("beta", "calls-x64-O2.exe@beta"), (alpha.to_str().unwrap(), "calls-x64-O2.exe")]
    {
        let got = call(&live, "open", json!({ "path": path, "project": project })).await;
        let o = got.structured_content.unwrap();
        assert_eq!(o["image"], want, "{project}");
        let owner = if want.ends_with("@beta") { &beta } else { &alpha };
        assert_eq!(o["project"], json!(owner.display().to_string()));
    }
    let got = call(&live, "gui_open", json!({ "path": path, "project": "beta" })).await;
    let o = got.structured_content.unwrap();
    assert_eq!(o["image"], "calls-x64-O2.exe@beta");
    assert_eq!(o["in_project"], true);
    assert_eq!(o["project"], json!(beta.display().to_string()));
    let e =
        protocol_error(try_call(&live, "open", json!({ "path": path, "project": "gamma" })).await);
    assert!(e.starts_with("project gamma is not open in the GUI; open projects: alpha"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_origin_names_its_project_and_never_guesses() {
    let (live, link, alpha, beta, _, _) = two_projects().await;
    let e = protocol_error(try_call(&live, "undo_origin", json!({})).await);
    assert!(e.starts_with("several projects are open in the GUI: alpha ("), "{e}");
    assert!(e.ends_with("; pass `project`"), "{e}");
    let got = call(&live, "undo_origin", json!({ "project": "alpha" })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let s = got.structured_content.unwrap();
    assert_eq!(s["project"], json!(alpha.display().to_string()));
    assert!(s["text"].as_str().unwrap().contains(&format!("reverted in {}", alpha.display())));
    let sent = link.commands().into_iter().rev().find_map(|c| match c {
        AgentCmd::UndoOrigin { project, .. } => Some(project),
        _ => None,
    });
    assert_eq!(sent, Some(alpha.clone()));
    // Один открытый — он, без аргумента.
    link.close_project(&alpha);
    let got = call(&live, "undo_origin", json!({})).await;
    assert_eq!(got.structured_content.unwrap()["project"], json!(beta.display().to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn project_open_and_save_answer_for_any_open_project() {
    let (live, _link, alpha, beta, _, _) = two_projects().await;
    for (p, n) in [(&alpha, 1), (&beta, 2)] {
        let shown = p.display().to_string();
        let got = call(&live, "project_open", json!({ "path": shown })).await;
        assert_eq!(text(&got), format!("opened {shown}: {n} images"));
        let got = call(&live, "project_save", json!({ "path": shown })).await;
        assert_eq!(text(&got), format!("saved {shown}: {n} images"));
    }
    let other = alpha.with_file_name("other.vectre");
    let e = protocol_error(
        try_call(&live, "project_open", json!({ "path": other.display().to_string() })).await,
    );
    assert!(e.starts_with("the GUI has alpha ("), "{e}");
    assert!(e.ends_with(&format!("open: open {} in the GUI", other.display())), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_of_a_closed_project_answers_project_changed() {
    let (live, link, _alpha, beta, _, _) = two_projects().await;
    call(&live, "images", json!({})).await;
    let entry = call(&live, "entry", json!({ "image": "calls-x64-O2.exe@beta" }))
        .await
        .structured_content
        .unwrap()["addr"]
        .as_u64()
        .unwrap();
    link.close_project(&beta);
    let before = link.commands().len();
    let e = protocol_error(
        try_call(
            &live,
            "rename",
            json!({ "image": "calls-x64-O2.exe@beta", "addr": entry, "name": "late" }),
        )
        .await,
    );
    assert_eq!(e, "no such image: calls-x64-O2.exe@beta (the project changed in the GUI)");
    assert_eq!(link.commands().len(), before, "nothing reached the GUI");
    // Образ проекта, что остался, — на месте.
    let listed = call(&live, "images", json!({})).await;
    assert_eq!(images(&listed).len(), 1);
    let left: Value = listed.structured_content.unwrap()["images"][0]["image"].clone();
    assert_eq!(left, "calls-x64-O2.exe");
}
