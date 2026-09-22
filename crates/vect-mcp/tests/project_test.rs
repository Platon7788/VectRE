//! Overlay имён: `project_open` + rename `sign` → `functions`/`decompile`
//! содержат новое имя.
//!
//! Плюс парные тесты для MCP write-инструментов `rename` / `set_comment`:
//! через сервер и проект открывается тот же `.vectre` — операция должна
//! оказаться в базе, и последующие read-инструменты обязаны увидеть
//! изменение сразу, без переоткрытия.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{call, open, start, text};
use vect_mcp::Workspace;
use vect_project::Project;

fn corpus(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

fn addr_of(exe: &Path, name: &str) -> u64 {
    let image = vect_image::Image::open(&std::fs::read(exe).unwrap()).unwrap();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    vect_symbols::pdb_functions(&pdb, image.base())
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} is not in the pdb of {}", exe.display()))
        .addr
}

fn temp_vectre(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vect-mcp-{}-{n}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_sign_then_functions_and_decompile_show_the_overlay_name() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        eprintln!("skipping: {} is not built", exe.display());
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("overlay");
    let _g = Guard(&vectre);
    let image_id = {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap()
    };
    {
        let ws = Workspace::new();
        ws.project_open(&vectre).unwrap();
        ws.rename_overlay(image_id, addr, "parse_header").unwrap();
    }
    {
        let image = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
        let rva = vect_project::overlay_rva(addr, image.base());
        let stored = Project::open(&vectre).unwrap();
        assert_eq!(stored.name_of(image_id, rva).unwrap().as_deref(), Some("parse_header"));
        assert_eq!(stored.name_of(image_id, addr).unwrap(), None, "overlay key is RVA, not PDB VA");
    }

    let live = start().await;
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));

    let image = open(&live, &exe.display().to_string()).await;
    let funcs =
        call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
    let printed = text(&funcs);
    assert!(printed.contains("parse_header"), "functions overlay missing:\n{printed}");

    let got = call(&live, "decompile", serde_json::json!({ "image": image, "addr": addr })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    let printed = text(&got);
    assert!(printed.contains("parse_header"), "decompile overlay missing:\n{printed}");
}

/// MCP `rename` через живой сервер пишет в открытый `.vectre` и виден
/// `functions` без переоткрытия — тот же путь, что уже держит
/// `rename_sign_then_functions_and_decompile_show_the_overlay_name`, но
/// через инструмент, а не через `Workspace::rename_overlay` напрямую.
/// Пустое имя снимает overlay: `functions` возвращается к `sub_XXXX`.
#[tokio::test(flavor = "multi_thread")]
async fn mcp_rename_tool_persists_and_is_visible_and_clearable() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        eprintln!("skipping: {} is not built", exe.display());
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("mcp-rename");
    let _g = Guard(&vectre);
    {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap();
    }

    let live = start().await;
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));

    let image = open(&live, &exe.display().to_string()).await;
    let renamed = call(
        &live,
        "rename",
        serde_json::json!({ "image": image, "addr": addr, "name": "parse_header" }),
    )
    .await;
    assert_ne!(renamed.is_error, Some(true), "{}", text(&renamed));

    let funcs =
        call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
    assert!(text(&funcs).contains("parse_header"), "rename not reflected:\n{}", text(&funcs));

    // Пустое имя — снятие overlay: последующее `functions` не содержит
    // прежнего имени и возвращает символ по-умолчанию (обычно `sub_…`).
    let cleared =
        call(&live, "rename", serde_json::json!({ "image": image, "addr": addr, "name": "" }))
            .await;
    assert_ne!(cleared.is_error, Some(true), "{}", text(&cleared));

    let funcs2 =
        call(&live, "functions", serde_json::json!({ "image": image, "limit": 100_000 })).await;
    assert!(
        !text(&funcs2).contains("parse_header"),
        "cleared overlay still visible:\n{}",
        text(&funcs2)
    );
}

/// MCP `set_comment` через живой сервер пишет в открытый `.vectre` и
/// комментарий в базе — `Project::comments_of_image` его видит.
/// Пустой text — маркер удаления: `undo` в UI восстанавливает.
#[tokio::test(flavor = "multi_thread")]
async fn mcp_set_comment_tool_persists_and_is_clearable() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        eprintln!("skipping: {} is not built", exe.display());
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("mcp-comment");
    let _g = Guard(&vectre);
    let image_id = {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap()
    };

    let image_ref = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
    let rva = vect_project::overlay_rva(addr, image_ref.base());

    let live = start().await;
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));

    let image = open(&live, &exe.display().to_string()).await;
    let set = call(
        &live,
        "set_comment",
        serde_json::json!({ "image": image, "addr": addr, "text": "sign of x" }),
    )
    .await;
    assert_ne!(set.is_error, Some(true), "{}", text(&set));

    // Отпускаем redb single-writer lock через MCP project_close — иначе
    // Project::open ниже упрётся в "Database already open".
    let closed = call(&live, "project_close", serde_json::json!({})).await;
    assert_ne!(closed.is_error, Some(true), "{}", text(&closed));

    let stored = Project::open(&vectre).unwrap();
    let comments = stored.comments_of_image(image_id).unwrap();
    assert_eq!(comments.get(&rva).map(String::as_str), Some("sign of x"));
    drop(stored);

    // Клиэрим комментарий пустым `text` — тот же живой сервер, повторное
    // project_open поднимает lock.
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
    let cleared =
        call(&live, "set_comment", serde_json::json!({ "image": image, "addr": addr, "text": "" }))
            .await;
    assert_ne!(cleared.is_error, Some(true), "{}", text(&cleared));
    let closed = call(&live, "project_close", serde_json::json!({})).await;
    assert_ne!(closed.is_error, Some(true), "{}", text(&closed));

    let stored = Project::open(&vectre).unwrap();
    let comments = stored.comments_of_image(image_id).unwrap();
    assert!(!comments.contains_key(&rva), "cleared comment still present: {comments:?}");
}

/// Отказы write-инструментов без открытого проекта — invalid_params с
/// понятным сообщением. Клиент-агент увидит, где ошибся, а не глухую
/// ошибку сервера.
#[tokio::test(flavor = "multi_thread")]
async fn write_tools_refuse_without_open_project() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        eprintln!("skipping: {} is not built", exe.display());
        return;
    }
    let live = start().await;
    let image = open(&live, &exe.display().to_string()).await;
    let addr = addr_of(&exe, "sign");

    let r = common::try_call(
        &live,
        "rename",
        serde_json::json!({ "image": image, "addr": addr, "name": "x" }),
    )
    .await;
    let err = r.err().expect("rename without project must fail");
    assert!(
        err.to_string().to_lowercase().contains("project"),
        "rename error should mention project: {err:?}"
    );

    let r = common::try_call(
        &live,
        "set_comment",
        serde_json::json!({ "image": image, "addr": addr, "text": "hi" }),
    )
    .await;
    let err = r.err().expect("set_comment without project must fail");
    assert!(
        err.to_string().to_lowercase().contains("project"),
        "set_comment error should mention project: {err:?}"
    );
}
