//! G6 (спек MG §2, §16.2): GUI-хост MCP — настоящий `App` без окна
//! (`vect_ui::harness`), его пул, слоты и публикация контекста — отвечает на
//! сценарии зеркала (`vect_mcp::testkit::scenarios`) так же, как отдельный
//! `vectre-mcp`: `is_error`, текст и **весь** `structuredContent`, текст
//! ошибки протокола; плюс `open` / `images` / `sections` / `exports` /
//! `imports` / `heaps` / `diagnostics`. Отдельный хост == `vectre` держит `mirror_test`; три сценария
//! (functions, decompile, отказ) системных образов сверяются с `vectre`
//! напрямую.
//!
//! И «читает без пересчёта»: вкладка, которую GUI уже разобрал, отвечает
//! агенту `functions` из мемо — в `_meta` ответа нет отчёта о поиске функций.
//!
//! Образы корпуса — в обычном прогоне (debug); пять системных образов —
//! `#[ignore]`, гоняет `cargo xtask gates gui_mirror_test` (release).

mod common;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use common::{Client, HANG, answer, call, connect, corpus, discovery_reports, text, try_call};
use serde_json::json;
use vect_mcp::testkit::{CliText, Group, Probe, present_samples, scenarios};
use vect_ui::harness::GuiHarness;

/// Открыть образ `path` агентом на обоих хостах; ответы `open` равны.
async fn open_both(headless: &Client, gui: &Client, path: &str) -> Probe {
    let mut probes = Vec::new();
    let mut opens = Vec::new();
    for client in [headless, gui] {
        let opened = call(client, "open", json!({ "path": path })).await;
        assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
        let o = opened.structured_content.clone().expect("a structure");
        let image = o["image"].as_str().unwrap().to_owned();
        let entry = call(client, "entry", json!({ "image": image })).await;
        probes.push(Probe {
            image,
            path: path.to_owned(),
            entry: entry.structured_content.unwrap()["addr"].as_u64().unwrap(),
            base: o["base"].as_u64().unwrap(),
        });
        opens.push((text(&opened), o));
    }
    assert_eq!(probes[0].image, probes[1].image, "{path}: the same imgN");
    assert_eq!(opens[0], opens[1], "{path}: `open`");
    probes.remove(0)
}

/// Все сценарии и перечни на образе `probe`: GUI-хост == отдельный хост.
async fn compare(headless: &Client, gui: &Client, probe: &Probe) {
    let all = scenarios(probe);
    assert!(all.len() > 20);
    for sc in all {
        let want = answer(try_call(headless, sc.tool, sc.args.clone()).await);
        let got = answer(try_call(gui, sc.tool, sc.args.clone()).await);
        assert_eq!(got, want, "{}: {} {}", probe.path, sc.tool, sc.args);
    }
    // MCP-2: инструменты образа целиком — те же ответы у обоих хостов.
    for tool in [
        "images",
        "sections",
        "exports",
        "imports",
        "heaps",
        "data_map",
        "diagnostics",
        "strings",
        "modules",
        "regions",
        "code_regions",
        "classes",
        "vtables",
    ] {
        let args = if tool == "images" { json!({}) } else { json!({ "image": probe.image }) };
        let (want, want_next) = paged(answer(try_call(headless, tool, args.clone()).await));
        let (got, got_next) = paged(answer(try_call(gui, tool, args.clone()).await));
        assert_eq!(got, want, "{}: {tool}", probe.path);
        // Курсор несёт версию слота своего хоста (эпоха вкладки GUI, спек
        // MG §15) — у хостов разный; следующая страница по своему курсору —
        // та же.
        if let (Some(want_next), Some(got_next)) = (want_next, got_next) {
            let mut next = args.clone();
            next["cursor"] = json!(want_next);
            let (want, _) = paged(answer(try_call(headless, tool, next.clone()).await));
            next["cursor"] = json!(got_next);
            let (got, _) = paged(answer(try_call(gui, tool, next).await));
            assert_eq!(got, want, "{}: {tool}, page 2", probe.path);
        }
    }
}

/// Ответ без значения `next_cursor` (оно своё у каждого хоста) и сам курсор.
fn paged(
    (is_error, text, structured): (Option<bool>, String, String),
) -> ((Option<bool>, String, String), Option<String>) {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&structured) else {
        return ((is_error, text, structured), None);
    };
    let cursor = value.get_mut("next_cursor").and_then(|c| {
        let s = c.as_str().map(str::to_owned);
        if s.is_some() {
            *c = json!("<cursor>");
        }
        s
    });
    ((is_error, text, value.to_string()), cursor)
}

/// GUI разобрал вкладку — `functions` агента берёт список из мемо.
async fn reads_without_recompute(harness: &GuiHarness, gui: &Client, probe: &Probe) {
    let path = PathBuf::from(&probe.path);
    let tab = tokio::task::block_in_place(|| harness.wait_tab(&path, HANG));
    assert!(tab.is_some(), "{}: the GUI never finished discovery", probe.path);
    let listed = call(gui, "functions", json!({ "image": probe.image, "limit": 1 })).await;
    assert_ne!(listed.is_error, Some(true), "{}", text(&listed));
    assert_eq!(
        discovery_reports(&listed),
        0,
        "{}: the agent recomputed what the GUI had already discovered",
        probe.path
    );
}

fn start_gui() -> (GuiHarness, String, Option<String>) {
    let harness = GuiHarness::start();
    let url = harness.url().expect("the GUI host listens");
    let token = harness.token();
    assert!(token.is_some(), "the GUI host generates a token on its first enable");
    (harness, url, token)
}

async fn mirror(paths: &[PathBuf]) -> (GuiHarness, Client, Client, Vec<Probe>) {
    let (harness, url, token) = start_gui();
    let (headless_url, guard) = common::headless().await;
    std::mem::forget(guard); // живёт до конца процесса теста
    let headless = connect(&headless_url, None).await;
    let gui = connect(&url, token.as_deref()).await;
    let mut probes = Vec::new();
    for path in paths {
        let path = path.display().to_string();
        let probe = open_both(&headless, &gui, &path).await;
        reads_without_recompute(&harness, &gui, &probe).await;
        compare(&headless, &gui, &probe).await;
        probes.push(probe);
    }
    (harness, headless, gui, probes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gui_host_answers_the_corpus_mirror_like_vectre_mcp() {
    let names = ["calls-x64-O2.exe", "calls-x86-O2.exe", "traps-x64-Od.exe"];
    let paths: Vec<PathBuf> = names.iter().filter_map(|n| corpus(n)).collect();
    if paths.len() != names.len() {
        return;
    }
    let (harness, _headless, gui, probes) = mirror(&paths).await;
    // Агент открыл — вкладки GUI; закрыть образ агентом — вкладка остаётся.
    let closed = call(&gui, "close", json!({ "image": probes[0].image })).await;
    assert_eq!(text(&closed), format!("closed {}: {}", probes[0].image, probes[0].path));
    let tab = tokio::task::block_in_place(|| harness.tab(Path::new(&probes[0].path)));
    assert!(tab.is_some_and(|t| t.slot), "the user's tab stays after the agent's `close`");
    drop(gui);
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
}

/// Вкладка, открытая **пользователем**, — образ агента под `imgN`; путь —
/// канонический путь файла; список функций — из мемо GUI.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tab_the_user_opened_is_an_image_of_the_agent() {
    let Some(path) = corpus("calls-x64-Od.exe") else { return };
    let (harness, url, token) = start_gui();
    tokio::task::block_in_place(|| {
        harness.open(&path);
        assert!(harness.wait_tab(&path, HANG).is_some(), "the tab never got ready");
    });
    let gui = connect(&url, token.as_deref()).await;
    let images = call(&gui, "images", json!({})).await;
    let listed = images.structured_content.unwrap()["images"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["image"], "calls-x64-Od.exe");
    assert_eq!(listed[0]["path"], path.display().to_string());
    let got = call(&gui, "functions", json!({ "image": "img1", "limit": 5 })).await;
    assert_ne!(got.is_error, Some(true), "{}", text(&got));
    assert_eq!(discovery_reports(&got), 0, "the GUI's discovery is reused");
    // `open` того же файла агентом — та же вкладка, тот же идентификатор.
    let opened = call(&gui, "open", json!({ "path": path.display().to_string() })).await;
    assert_eq!(opened.structured_content.unwrap()["image"], "calls-x64-Od.exe");
}

/// DUP-1: копия открытого образца (другой путь, тот же хеш) — та же
/// вкладка и тот же `imgN`: и `open` агента, и пути второго запуска
/// (`forward`, как «Файл → Открыть»). До DUP-1 `open` копии отвечал «the GUI
/// has no slot for it after opening»: GUI выбирал вкладку образца, а
/// сторона MCP искала вкладку по пути агента.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_of_an_open_sample_is_the_same_tab_and_image() {
    let Some(path) = corpus("calls-x64-Od.exe") else { return };
    let dir = std::env::temp_dir().join(format!("vect-ui-gui-dup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("copy-of-calls.exe");
    std::fs::copy(&path, &copy).unwrap();
    let (harness, url, token) = start_gui();
    tokio::task::block_in_place(|| {
        harness.open(&path);
        assert!(harness.wait_tab(&path, HANG).is_some(), "the tab never got ready");
    });
    let gui = connect(&url, token.as_deref()).await;
    let opened = call(&gui, "open", json!({ "path": copy.display().to_string() })).await;
    assert_ne!(opened.is_error, Some(true), "{}", text(&opened));
    let o = opened.structured_content.unwrap();
    assert_eq!(o["image"], "calls-x64-Od.exe", "{o}");
    let images = call(&gui, "images", json!({})).await;
    let listed = images.structured_content.unwrap()["images"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 1, "one sample, one image: {listed}");
    tokio::task::block_in_place(|| {
        harness.forward(vec![copy.clone()]);
        // Ответ воркера на открытие копии — через кадр-другой.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !harness.toasts().iter().any(|t| t.contains("calls-x64-Od.exe")) {
            assert!(std::time::Instant::now() < deadline, "no «already open» toast");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(harness.tab_count(&path), 1);
        assert!(harness.tab(&copy).is_none(), "no tab of the copy");
    });
    drop(gui);
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Не PE: отказ `open` — ошибкой протокола, как у отдельного хоста; вкладка
/// пользователю не открывается и тостом он не тревожится.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_a_non_image_fails_like_vectre_mcp() {
    let dir = std::env::temp_dir().join(format!("vect-ui-gui-mirror-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let junk = dir.join("junk.exe");
    std::fs::write(&junk, b"not a PE at all, just some bytes that are no image").unwrap();
    let (harness, url, token) = start_gui();
    let (headless_url, _guard) = common::headless().await;
    let headless = connect(&headless_url, None).await;
    let gui = connect(&url, token.as_deref()).await;
    let args = json!({ "path": junk.display().to_string() });
    let want = answer(try_call(&headless, "open", args.clone()).await);
    let got = answer(try_call(&gui, "open", args).await);
    assert_eq!(got, want);
    let tab = tokio::task::block_in_place(|| harness.tab(&junk));
    assert!(tab.is_none(), "{tab:?}");
    // Файл проекта агенту — тот же отказ разбора; проект GUI не меняется.
    let project = dir.join("other.vectre");
    vect_project::Project::create(&project).expect("a project");
    let args = json!({ "path": project.display().to_string() });
    let want = answer(try_call(&headless, "open", args.clone()).await);
    let got = answer(try_call(&gui, "open", args).await);
    assert_eq!(got, want);
    let listed = common::call(&gui, "images", json!({})).await;
    assert_eq!(
        text(&listed),
        "no images open
"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// MG-4: сеанс записи в проект — `rename` → `functions` → `decompile`, затем
/// `set_comment`, `make_function` и снова `functions` — GUI-хост (проект
/// открыт в GUI, образ — его вкладка) отвечает так же, как отдельный
/// `vectre-mcp` со своей копией того же проекта; оба файла после сеанса
/// держат одно и то же.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gui_host_answers_a_project_session_like_vectre_mcp() {
    let Some(sample) = corpus("calls-x64-Od.exe") else { return };
    let dir =
        std::env::temp_dir().join(format!("vect-ui-gui-mirror-project-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ours, theirs) = (dir.join("gui.vectre"), dir.join("headless.vectre"));
    let mut ids = Vec::new();
    for p in [&ours, &theirs] {
        let project = vect_project::Project::create(p).expect("a project");
        ids.push(project.add_image(&sample, None).expect("the sample"));
    }
    assert_eq!(ids[0], ids[1]);

    let (harness, url, token) = start_gui();
    tokio::task::block_in_place(|| {
        harness.open_project(&ours, ids[0]);
        assert!(harness.wait_tab(&sample, HANG).is_some(), "the project tab never got ready");
    });
    let gui = connect(&url, token.as_deref()).await;
    let (headless_url, _guard) = common::headless().await;
    let headless = connect(&headless_url, None).await;
    let shown = sample.display().to_string();
    call(&headless, "project_open", json!({ "path": theirs.display().to_string() })).await;
    let opened = call(&headless, "open", json!({ "path": shown })).await;
    let id = sample.file_name().unwrap().to_str().unwrap();
    assert_eq!(opened.structured_content.unwrap()["image"], id);
    let listed = call(&gui, "images", json!({})).await;
    assert!(text(&listed).starts_with(id), "{}", text(&listed));

    let entry =
        call(&gui, "entry", json!({ "image": "img1" })).await.structured_content.unwrap()["addr"]
            .as_u64()
            .unwrap();
    // Начало блока внутри функции — seed `make_function`.
    let (db, img) = vect_db::open_path(&sample).expect("open");
    let found = vect_db::queries::functions(&db, img).clone();
    let inner = found
        .iter()
        .flat_map(|&f| {
            let g = vect_db::queries::cfg(&db, img, vect_db::queries::Function::new(&db, f));
            g.blocks().map(|(_, b)| b.start).filter(|&s| s != f).collect::<Vec<_>>()
        })
        .find(|s| found.binary_search(s).is_err())
        .expect("an inner block");
    let session = [
        ("rename", json!({ "image": "img1", "addr": entry, "name": "mirror_entry" })),
        ("functions", json!({ "image": "img1", "limit": 10_000 })),
        ("decompile", json!({ "image": "img1", "addr": entry })),
        ("set_comment", json!({ "image": "img1", "addr": entry, "text": "mirrored" })),
        ("make_function", json!({ "image": "img1", "addr": inner })),
        ("make_function", json!({ "image": "img1", "addr": inner })),
        ("functions", json!({ "image": "img1", "limit": 10_000 })),
        ("rename", json!({ "image": "img1", "addr": 0x10, "name": "nowhere" })),
        ("rename", json!({ "image": "img1", "addr": entry, "name": "" })),
        ("functions", json!({ "image": "img1", "limit": 10_000 })),
    ];
    for (tool, args) in session {
        let want = answer(try_call(&headless, tool, args.clone()).await);
        let got = answer(try_call(&gui, tool, args.clone()).await);
        assert_eq!(got, want, "{tool} {args}");
    }
    // MCP-2: знания с происхождением — те же имена и комментарии, тот же
    // агент (время записи у GUI-хоста не публикуется — не сравнивается).
    for tool in ["names", "comments"] {
        let rows = |v: serde_json::Value| -> Vec<(u64, String, String)> {
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    let s = |k: &str| i[k].as_str().unwrap_or_default().to_owned();
                    (i["addr"].as_u64().unwrap(), s("text"), s("origin"))
                })
                .collect()
        };
        let args = json!({ "image": "img1" });
        let want = rows(call(&headless, tool, args.clone()).await.structured_content.unwrap());
        let got = rows(call(&gui, tool, args).await.structured_content.unwrap());
        assert_eq!(got, want, "{tool}");
    }
    let state = |p: &Path| {
        let p = vect_project::open_patiently(p, true, HANG).expect("read");
        (p.names().unwrap(), p.comments().unwrap(), p.user_functions_of_image(ids[0]).unwrap())
    };
    assert_eq!(state(&ours), state(&theirs), "both projects hold the same");
    drop(gui);
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
    let _ = std::fs::remove_dir_all(&dir);
}

/// MP-3: два проекта открыты в GUI, один образец — в обоих. Агент видит оба
/// проекта и два образа (`calls-x64-Od.exe` и `calls-x64-Od.exe@beta`), запись
/// через образ `beta` ложится в `beta.vectre` и только в него, а ответы на
/// нём — те же, что у отдельного `vectre-mcp` со своей копией проекта; путь
/// файла и `undo_origin` без проекта — отказ со списком, не догадка;
/// `project_open` неактивного проекта — его сводка; образ закрытого проекта —
/// «the project changed in the GUI».
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gui_host_addresses_two_projects_like_two_vectre_mcp_projects() {
    let Some(sample) = corpus("calls-x64-Od.exe") else { return };
    let dir = std::env::temp_dir().join(format!("vect-ui-gui-mp3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (alpha, beta, theirs) =
        (dir.join("alpha.vectre"), dir.join("beta.vectre"), dir.join("headless.vectre"));
    let mut record = 0;
    for p in [&alpha, &beta, &theirs] {
        let project = vect_project::Project::create(p).expect("a project");
        record = project.add_image(&sample, None).expect("the sample");
    }
    let (harness, url, token) = start_gui();
    tokio::task::block_in_place(|| {
        for p in [&alpha, &beta] {
            harness.open_project(p, record);
            let tab = harness.wait_tab_in(Some(p), &sample, HANG);
            assert!(tab.is_some(), "{}: the project tab never got ready", p.display());
        }
        assert_eq!(harness.tab_count(&sample), 2, "a tab of each project");
    });
    let gui = connect(&url, token.as_deref()).await;
    let (a, b) = (alpha.display().to_string(), beta.display().to_string());
    let shown = sample.display().to_string();

    // Агент видит оба проекта и проект каждого образа.
    let listed = call(&gui, "images", json!({})).await.structured_content.unwrap();
    let images: Vec<(String, String)> = listed["images"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["image"].as_str().unwrap().into(), i["project"].as_str().unwrap().into()))
        .collect();
    assert_eq!(
        images,
        [("calls-x64-Od.exe".into(), a.clone()), ("calls-x64-Od.exe@beta".into(), b.clone())]
    );
    let info = call(&gui, "server_info", json!({})).await.structured_content.unwrap();
    assert_eq!(info["projects"], json!([a, b]));
    let ours = "calls-x64-Od.exe@beta";

    // Запись через образ `beta` — в `beta.vectre`; ответы — как у отдельного
    // хоста со своей копией проекта.
    let (headless_url, _guard) = common::headless().await;
    let headless = connect(&headless_url, None).await;
    call(&headless, "project_open", json!({ "path": theirs.display().to_string() })).await;
    call(&headless, "open", json!({ "path": shown })).await;
    let entry =
        call(&gui, "entry", json!({ "image": ours })).await.structured_content.unwrap()["addr"]
            .as_u64()
            .unwrap();
    for (tool, args) in [
        ("rename", json!({ "addr": entry, "name": "beta_entry" })),
        ("set_comment", json!({ "addr": entry, "text": "beta only" })),
        ("functions", json!({ "limit": 10_000 })),
        ("decompile", json!({ "addr": entry })),
    ] {
        let mut want_args = args.clone();
        want_args["image"] = json!("calls-x64-Od.exe");
        let mut got_args = args;
        got_args["image"] = json!(ours);
        let want = answer(try_call(&headless, tool, want_args).await);
        let got = answer(try_call(&gui, tool, got_args.clone()).await);
        assert_eq!(got, want, "{tool} {got_args}");
    }
    let names = |p: &Path| {
        let p = vect_project::open_patiently(p, true, HANG).expect("read");
        (p.names().unwrap(), p.comments().unwrap())
    };
    let in_beta = tokio::task::block_in_place(|| names(&beta));
    assert_eq!(
        in_beta,
        tokio::task::block_in_place(|| names(&theirs)),
        "beta == the headless copy"
    );
    let (alpha_names, alpha_comments) = tokio::task::block_in_place(|| names(&alpha));
    assert!(alpha_names.is_empty() && alpha_comments.is_empty(), "nothing reached alpha");

    // Путь файла — две вкладки: отказ со списком; с `project` — образ его.
    let e = protocol_error(try_call(&gui, "open", json!({ "path": shown })).await);
    assert!(e.contains("calls-x64-Od.exe@beta (project beta)"), "{e}");
    let opened = call(&gui, "open", json!({ "path": shown, "project": "beta" })).await;
    assert_eq!(opened.structured_content.unwrap()["image"], ours);
    // `undo_origin` — по названному проекту.
    let e = protocol_error(try_call(&gui, "undo_origin", json!({})).await);
    assert!(e.starts_with("several projects are open in the GUI"), "{e}");
    let undone = call(&gui, "undo_origin", json!({ "project": b })).await;
    assert_ne!(undone.is_error, Some(true), "{}", text(&undone));
    assert_eq!(undone.structured_content.unwrap()["reverted"], 2);
    let (beta_names, _) = tokio::task::block_in_place(|| names(&beta));
    assert!(beta_names.is_empty(), "the agent's rename in beta is undone: {beta_names:?}");
    // `project_open` неактивного проекта — его сводка, не отказ.
    let got = call(&gui, "project_open", json!({ "path": a })).await;
    assert_eq!(text(&got), format!("opened {a}: 1 images"));

    // Проект закрыт — его образ отвечает «the project changed».
    tokio::task::block_in_place(|| harness.close_project(&beta));
    let e = protocol_error(
        try_call(&gui, "rename", json!({ "image": ours, "addr": entry, "name": "late" })).await,
    );
    assert_eq!(e, format!("no such image: {ours} (the project changed in the GUI)"));
    let left = call(&gui, "images", json!({})).await.structured_content.unwrap();
    assert_eq!(left["images"].as_array().unwrap().len(), 1, "{left}");
    drop(gui);
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
    let _ = std::fs::remove_dir_all(&dir);
}

fn protocol_error(r: Result<rmcp::model::CallToolResult, rmcp::ServiceError>) -> String {
    match r {
        Err(rmcp::ServiceError::McpError(e)) => e.message.to_string(),
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

/// Бинарь `vectre` рядом с `vect-ui` в каталоге сборки — тем же профилем.
fn vectre_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let ours = PathBuf::from(env!("CARGO_BIN_EXE_vect-ui"));
        let dir = ours.parent().expect("a binary lives in a directory");
        let mut build = std::process::Command::new(env!("CARGO"));
        build.args(["build", "--workspace", "--bin", "vectre", "--quiet"]);
        // Тем же профилем, что и сам тест (TGT-1, см. `vect-mcp/tests/common`).
        let release = dir.file_name().is_some_and(|d| d == "release");
        build.args(["--profile", if release { "release" } else { "test" }]);
        assert!(build.status().expect("cargo runs").success(), "building vectre");
        let bin = dir.join(format!("vectre{}", std::env::consts::EXE_SUFFIX));
        assert!(bin.exists(), "{} was not built", bin.display());
        bin
    })
}

fn vectre(args: &[&str]) -> (bool, String, String) {
    let out =
        vect_perf::app_dir::test_command(vectre_bin()).args(args).output().expect("vectre runs");
    (
        out.status.success(),
        String::from_utf8(out.stdout).expect("UTF-8"),
        String::from_utf8(out.stderr).expect("UTF-8"),
    )
}

/// Пять системных образов зеркала (release, гейт `gui_mirror_test`): всё,
/// что выше, плюс три сценария — прямо против `vectre`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "release gate: cargo xtask gates gui_mirror_test"]
async fn the_gui_host_answers_the_system_mirror_like_vectre_mcp() {
    let paths: Vec<PathBuf> = present_samples().into_iter().map(PathBuf::from).collect();
    if paths.is_empty() {
        return;
    }
    let (harness, _headless, gui, probes) = mirror(&paths).await;
    for probe in &probes {
        for sc in scenarios(probe) {
            let direct = matches!(
                (sc.group, sc.tool),
                (Group::Functions, "functions")
                    | (Group::Entry, "decompile")
                    | (Group::NotCode, "cfg")
            );
            let Some(cli) = sc.cli_args().filter(|_| direct) else { continue };
            assert_eq!(sc.cli_text, CliText::Exact);
            let got = try_call(&gui, sc.tool, sc.args.clone()).await.expect("an answer");
            let (ok, stdout, stderr) = tokio::task::block_in_place(|| vectre(&cli));
            if got.is_error == Some(true) {
                // Отказ — stdout и сообщение `Error: …` `vectre`, как у
                // `mirror_test`.
                assert!(!ok, "{}: {} refused, vectre did not", probe.path, sc.tool);
                let message = stderr
                    .strip_prefix("Error: ")
                    .and_then(|s| s.strip_suffix('\n'))
                    .unwrap_or_else(|| panic!("unexpected stderr shape: {stderr:?}"));
                assert_eq!(text(&got), format!("{stdout}{message}"), "{}: {cli:?}", probe.path);
            } else {
                assert!(ok, "vectre {cli:?}: {stderr}");
                assert_eq!(text(&got), stdout, "{}: {cli:?}", probe.path);
                if let Some(t) = got.structured_content.as_ref().and_then(|s| s.get("text")) {
                    assert_eq!(t.as_str(), Some(stdout.as_str()), "{}: {cli:?}", probe.path);
                }
            }
        }
    }
    drop(gui);
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
}

/// rmcp 3.11 (#1446): `prompts/list` и `completion/complete` без
/// объявленных возможностей — JSON-RPC -32601 у GUI-хоста, как у
/// `vectre-mcp` (`mirror_test`): ни один хост не объявляет `prompts` и
/// `completions`, ответ — код и текст ошибки, одни и те же.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompts_and_completions_answer_method_not_found_like_vectre_mcp() {
    use rmcp::model::{ArgumentInfo, CompleteRequestParams, ErrorCode, Reference};
    async fn unadvertised(client: &Client) -> Vec<(i32, String)> {
        let prompts = client.list_prompts(None).await.map(drop);
        let complete = client
            .complete(CompleteRequestParams::new(
                Reference::for_prompt("any"),
                ArgumentInfo::new("arg", ""),
            ))
            .await
            .map(drop);
        [prompts, complete]
            .into_iter()
            .map(|r| match r {
                Err(rmcp::ServiceError::McpError(e)) => (e.code.0, e.message.into_owned()),
                other => panic!("expected a JSON-RPC error, got {other:?}"),
            })
            .collect()
    }
    let (harness, url, token) = start_gui();
    let (headless_url, guard) = common::headless().await;
    let headless = connect(&headless_url, None).await;
    let gui = connect(&url, token.as_deref()).await;
    for client in [&headless, &gui] {
        let caps = client.peer_info().expect("server info").capabilities.clone();
        assert!(caps.prompts.is_none() && caps.completions.is_none(), "{caps:?}");
    }
    let want = unadvertised(&headless).await;
    let got = unadvertised(&gui).await;
    assert_eq!(got, want, "the GUI host answers as vectre-mcp");
    for ((code, message), method) in got.iter().zip(["prompts/list", "completion/complete"]) {
        assert_eq!(*code, ErrorCode::METHOD_NOT_FOUND.0, "{method}: {message}");
        assert!(message.contains(method), "{method}: {message}");
    }
    drop((gui, headless, guard));
    assert!(tokio::task::block_in_place(|| harness.shutdown()), "the GUI stopped in time");
}
