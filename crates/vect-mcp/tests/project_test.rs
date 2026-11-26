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
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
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
        let rva = vect_project::annotation_key(addr, image.base());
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
    let funcs = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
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
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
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

    let funcs = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert!(text(&funcs).contains("parse_header"), "rename not reflected:\n{}", text(&funcs));

    // Пустое имя — снятие overlay: последующее `functions` не содержит
    // прежнего имени и возвращает символ по-умолчанию (обычно `sub_…`).
    let cleared =
        call(&live, "rename", serde_json::json!({ "image": image, "addr": addr, "name": "" }))
            .await;
    assert_ne!(cleared.is_error, Some(true), "{}", text(&cleared));

    let funcs2 = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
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
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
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
    let rva = vect_project::annotation_key(addr, image_ref.base());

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
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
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
    let err = r.expect_err("rename without project must fail");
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
    let err = r.expect_err("set_comment without project must fail");
    assert!(
        err.to_string().to_lowercase().contains("project"),
        "set_comment error should mention project: {err:?}"
    );
}

/// MCP-2: сервер не держит `.vectre` открытым — UI (здесь — второй
/// `Project::open`) может писать в тот же файл, пока проект открыт в
/// сервере, и сервер видит запись без переоткрытия.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_does_not_hold_the_project_lock_and_sees_outside_writes() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let addr = addr_of(&exe, "sign");
    let vectre = temp_vectre("no-lock");
    let _g = Guard(&vectre);
    let image_id = {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap()
    };

    let live = start().await;
    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
    let image = open(&live, &exe.display().to_string()).await;
    let before = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert!(!text(&before).contains("outside_name"));

    // «UI» пишет, пока проект открыт в сервере.
    {
        let rva = {
            let image = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
            vect_project::annotation_key(addr, image.base())
        };
        let project = Project::open(&vectre).expect("the server must not hold the redb lock");
        project.rename_function(image_id, rva, "outside_name").unwrap();
    }
    let after = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert!(text(&after).contains("outside_name"), "outside write not seen:\n{}", text(&after));
}

/// Seed'ы «Make function» из `.vectre` попадают во вход базы сервера, как у
/// UI: список функций MCP и UI для одного проекта совпадает.
#[tokio::test(flavor = "multi_thread")]
async fn project_user_seeds_reach_the_server_function_list() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let image_ref = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
    // Внутри функции: discovery сам её началом не назовёт.
    let seed_va = addr_of(&exe, "sign") + 1;
    let seed_rva = vect_project::annotation_key(seed_va, image_ref.base());
    let vectre = temp_vectre("seeds");
    let _g = Guard(&vectre);
    {
        let project = Project::create(&vectre).unwrap();
        let id = project.add_image(&exe, Some(&pdb)).unwrap();
        project.add_user_function(id, seed_rva).unwrap();
    }

    let live = start().await;
    let image = open(&live, &exe.display().to_string()).await;
    let total = |r: &rmcp::model::CallToolResult| {
        r.structured_content.as_ref().unwrap()["total"].as_u64().unwrap()
    };
    let without = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert!(!text(&without).contains(&format!("{seed_va:#018x}")));

    let opened =
        call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() }))
            .await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
    let with = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert!(text(&with).contains(&format!("{seed_va:#018x}")), "{}", text(&with));
    assert_eq!(total(&with), total(&without) + 1);

    // Проект закрыт — seed'ы уходят.
    let closed = call(&live, "project_close", serde_json::json!({})).await;
    assert_ne!(closed.is_error, Some(true), "{}", text(&closed));
    let again = call(
        &live,
        "functions",
        serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }),
    )
    .await;
    assert_eq!(total(&again), total(&without));
}

/// `make_function` (MG-2): seed ложится в проект (журнал, `undo`) и во вход
/// базы — следующий `functions` видит функцию; повтор — `added: false`;
/// адрес вне образа и вне исполняемой секции — ответ с `is_error`; без
/// проекта — ошибка протокола.
#[tokio::test(flavor = "multi_thread")]
async fn make_function_puts_a_seed_in_the_project_and_in_functions() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let image_ref = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
    // Внутри функции: discovery сам её началом не назовёт.
    let seed_va = addr_of(&exe, "sign") + 1;
    let seed_rva = vect_project::annotation_key(seed_va, image_ref.base());
    let vectre = temp_vectre("make-function");
    let _g = Guard(&vectre);
    let id = {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap()
    };
    let path = exe.display().to_string();
    let live = start().await;
    let image = open(&live, &path).await;
    let args = |addr: u64| serde_json::json!({ "image": image, "addr": addr });

    // Без проекта — ошибка протокола, как у `rename`.
    let e = common::try_call(&live, "make_function", args(seed_va)).await.unwrap_err();
    assert!(e.to_string().contains("no project open"), "{e}");

    call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() })).await;
    let all = serde_json::json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT });
    let total = |r: &rmcp::model::CallToolResult| {
        r.structured_content.as_ref().unwrap()["total"].as_u64().unwrap()
    };
    let without = call(&live, "functions", all.clone()).await;
    assert!(!text(&without).contains(&format!("{seed_va:#018x}")));

    let made = call(&live, "make_function", args(seed_va)).await;
    assert_ne!(made.is_error, Some(true), "{}", text(&made));
    assert_eq!(text(&made), format!("function {seed_va:#x} marked\n"));
    assert_eq!(made.structured_content.unwrap()["added"], true);
    let with = call(&live, "functions", all.clone()).await;
    assert!(text(&with).contains(&format!("{seed_va:#018x}")), "{}", text(&with));
    assert_eq!(total(&with), total(&without) + 1);
    {
        let project = Project::open_read(&vectre).unwrap();
        let seeds = project.user_functions().unwrap();
        assert_eq!(seeds.get(&id).map(Vec::as_slice), Some(&[seed_rva][..]), "{seeds:?}");
    }

    let again = call(&live, "make_function", args(seed_va)).await;
    assert_eq!(text(&again), format!("function {seed_va:#x} was already marked\n"));
    assert_eq!(again.structured_content.unwrap()["added"], false);

    // Заголовок DOS — байт образа, но не код; 0x10 — вне образа.
    let base = image_ref.base();
    let got = call(&live, "make_function", args(base)).await;
    assert_eq!(got.is_error, Some(true));
    assert_eq!(text(&got), format!("{base:#x} is not executable code in {path}"));
    let got = call(&live, "make_function", args(0x10)).await;
    assert_eq!(got.is_error, Some(true));
    assert_eq!(text(&got), format!("0x10 is not in {path}"));
}

/// Путь образа из `.vectre` — недоверенные данные: `\host\share\…` не
/// канонизируется и не открывается (NTLM), `rename` по нему отказывает.
#[test]
fn a_share_path_in_a_vectre_is_refused_without_touching_it() {
    let vectre = temp_vectre("share");
    let _g = Guard(&vectre);
    {
        let project = Project::create(&vectre).unwrap();
        drop(project);
        // Подложить запись с сетевым путём прямо в redb.
        type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
        const IMAGES: redb::TableDefinition<u64, ImageRow> = redb::TableDefinition::new("images");
        let db = redb::Database::open(&vectre).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut t = txn.open_table(IMAGES).unwrap();
            let sha = [0u8; 32];
            t.insert(1, (r"\attacker.invalid\share\x.exe", "pe", None, sha.as_slice())).unwrap();
        }
        txn.commit().unwrap();
    }
    let ws = Workspace::new();
    ws.project_open(&vectre).unwrap();
    let err = ws.rename_overlay(1, 0x1000, "x").unwrap_err().to_string();
    assert!(err.contains("attacker.invalid"), "{err}");
}

/// RV-H 33: `xrefs` и `function` видят переименования проекта — одна
/// свёртка имён (`vect_db::fold_names`) у всех инструментов; `vectre xrefs
/// --project` печатает то же, что MCP `xrefs`. Прежде `xrefs` сворачивал
/// имена без overlay, а `function` знал только имя экспорта.
#[tokio::test(flavor = "multi_thread")]
async fn xrefs_and_function_show_the_overlay_name() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let sign = addr_of(&exe, "sign");
    let main = addr_of(&exe, "main");
    let vectre = temp_vectre("mcp-xrefs");
    let _g = Guard(&vectre);
    {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap();
    }
    let live = start().await;
    let project = vectre.display().to_string();
    call(&live, "project_open", serde_json::json!({ "path": project })).await;
    let image = open(&live, &exe.display().to_string()).await;
    let renamed = call(
        &live,
        "rename",
        serde_json::json!({ "image": image, "addr": sign, "name": "parse_header" }),
    )
    .await;
    assert_ne!(renamed.is_error, Some(true), "{}", text(&renamed));

    let f = call(&live, "function", serde_json::json!({ "image": image, "addr": sign })).await;
    assert_eq!(f.structured_content.clone().unwrap()["name"], "parse_header");
    assert!(text(&f).contains(", parse_header"), "{}", text(&f));

    let x = call(&live, "xrefs", serde_json::json!({ "image": image, "addr": main })).await;
    let to = x.structured_content.clone().unwrap()["to"].clone();
    assert!(
        to.as_array().unwrap().iter().any(|t| t["addr"] == sign && t["name"] == "parse_header"),
        "{to}"
    );
    let cli = common::vectre(&[
        "xrefs",
        &exe.display().to_string(),
        &common::hex(main),
        "--project",
        &project,
    ]);
    assert_eq!(text(&x), cli);
}

/// RV-H 34: записи MCP проверяют адрес и длину. Имя — только найденной
/// функции образа (снять overlay можно у любого байта образа),
/// комментарий — у байта, который в образе есть; имя до 512 байт без
/// управляющих символов, комментарий до 16 КиБ, патч — до 4096 байт.
/// Прежде в `.vectre` ложилось что угодно по любому адресу.
#[tokio::test(flavor = "multi_thread")]
async fn writes_check_the_address_and_the_length() {
    let exe = corpus("cond-x64-Od.exe");
    if !exe.is_file() {
        vect_image::test_input::missing(format_args!("{} is not built", exe.display()));
        return;
    }
    let pdb = exe.with_extension("pdb");
    let sign = addr_of(&exe, "sign");
    let vectre = temp_vectre("mcp-checks");
    let _g = Guard(&vectre);
    let image_id = {
        let project = Project::create(&vectre).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap()
    };
    let parsed = vect_image::Image::open(&std::fs::read(&exe).unwrap()).unwrap();
    let base = parsed.base();
    let live = start().await;
    call(&live, "project_open", serde_json::json!({ "path": vectre.display().to_string() })).await;
    let image = open(&live, &exe.display().to_string()).await;

    // Не функция (заголовок PE) — отказ образа, в проект ничего не легло.
    let r =
        call(&live, "rename", serde_json::json!({ "image": image, "addr": base, "name": "hdr" }))
            .await;
    assert_eq!(r.is_error, Some(true), "{}", text(&r));
    assert!(text(&r).contains("is not a function in"), "{}", text(&r));
    // Вне образа — отказ и для комментария, и для снятия имени.
    let outside = parsed.end() + 0x1000_0000;
    for (tool, args) in [
        ("set_comment", serde_json::json!({ "image": image, "addr": outside, "text": "x" })),
        ("rename", serde_json::json!({ "image": image, "addr": outside, "name": "" })),
    ] {
        let r = call(&live, tool, args).await;
        assert_eq!(r.is_error, Some(true), "{tool}: {}", text(&r));
        assert!(text(&r).contains("is not in"), "{tool}: {}", text(&r));
    }
    // Длина и управляющие символы — ошибка аргумента.
    let long = "x".repeat(vect_mcp::tools::MAX_NAME + 1);
    for (tool, args, want) in [
        (
            "rename",
            serde_json::json!({ "image": image, "addr": sign, "name": long }),
            "at most 512",
        ),
        ("rename", serde_json::json!({ "image": image, "addr": sign, "name": "a\nb" }), "control"),
        (
            "rename",
            serde_json::json!({ "image": image, "addr": sign, "name": "a\u{0}b" }),
            "control",
        ),
        (
            "set_comment",
            serde_json::json!({ "image": image, "addr": sign, "text": "y".repeat(16 * 1024 + 1) }),
            "at most 16384",
        ),
        (
            "set_comment",
            serde_json::json!({ "image": image, "addr": sign, "text": "a\u{0}b" }),
            "control",
        ),
        (
            "patch",
            serde_json::json!({ "image": image, "addr": sign, "hex": "90".repeat(4097) }),
            "longer than 4096 bytes",
        ),
    ] {
        let e = common::try_call(&live, tool, args).await.expect_err(tool);
        let rmcp::ServiceError::McpError(e) = e else { panic!("{tool}: {e:?}") };
        assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{tool}: {e:?}");
        assert!(e.message.contains(want), "{tool}: {}", e.message);
    }
    // Многострочный комментарий и имя функции — пишутся.
    let ok = call(
        &live,
        "set_comment",
        serde_json::json!({ "image": image, "addr": sign, "text": "two\nlines" }),
    )
    .await;
    assert_ne!(ok.is_error, Some(true), "{}", text(&ok));
    let ok = call(
        &live,
        "rename",
        serde_json::json!({ "image": image, "addr": sign, "name": "checked" }),
    )
    .await;
    assert_ne!(ok.is_error, Some(true), "{}", text(&ok));
    call(&live, "project_close", serde_json::json!({})).await;

    let stored = Project::open(&vectre).unwrap();
    let names = stored.names_of_image(image_id).unwrap();
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(names.values().next().map(String::as_str), Some("checked"));
}

/// Старый `.vectre` (решение владельца 2026-11-26: миграции нет):
/// `project_open`, `project_save` и `project_samples` отказывают с текстом
/// «пересоздайте проект», файл байт в байт тот же.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_vectre_is_refused_by_open_save_and_samples_and_left_untouched() {
    use redb::{Database, TableDefinition};
    const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
    let vectre = temp_vectre("old");
    let _g = Guard(&vectre);
    drop(Project::create(&vectre).unwrap());
    {
        let db = Database::open(&vectre).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(META).unwrap().insert("schema_version", 6u64).unwrap();
        txn.commit().unwrap();
    }
    let bytes = std::fs::read(&vectre).unwrap();
    let want = "project file uses an older format (schema 6); this VectRE needs schema 7 — \
                recreate the project";
    let live = start().await;
    let args = serde_json::json!({ "path": vectre.display().to_string() });
    for tool in ["project_open", "project_save"] {
        let e = common::try_call(&live, tool, args.clone()).await.expect_err(tool);
        let rmcp::ServiceError::McpError(e) = e else { panic!("{tool}: {e:?}") };
        assert!(e.message.contains(want), "{tool}: {}", e.message);
    }
    let listed = call(&live, "project_samples", serde_json::json!({ "project": args["path"] }));
    let listed = listed.await;
    assert_eq!(listed.is_error, Some(true));
    assert!(text(&listed).contains(want), "{}", text(&listed));
    assert_eq!(std::fs::read(&vectre).unwrap(), bytes, "the file is byte-identical");
}
