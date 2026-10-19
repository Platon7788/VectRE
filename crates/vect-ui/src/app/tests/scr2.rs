//! SCR-2: перенос знаний образа между хранилищем образца и проектом через
//! писателя App — добавление в проект переносит сохранённый анализ (с
//! происхождением импорта, не перезаписывая), уход образца из проекта
//! кладёт знания проекта в хранилище, «Очистить» удаляет хранилище, а у
//! открытой вкладки без проекта — отказывает.

use super::*;
use vect_project::{ItemKind, Project, origin, samples};

/// Ответы пула — в App, пока `until` не скажет «готово» (не дольше 60 с).
fn pump(app: &mut App, until: &dyn Fn(&mut App) -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !until(app) {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for the writer");
        app.poll_worker();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn app_with_store(dir: &Path) -> App {
    let mut settings = crate::settings::Settings::default();
    settings.application.artifacts_dir = dir.display().to_string();
    App::headless(settings, || {})
}

/// Образ на диске и его хранилище с именем, комментарием и seed'ом.
fn stored_sample(dir: &Path) -> (PathBuf, [u8; 32], PathBuf) {
    let img = dir.join("moved.dmp");
    std::fs::write(&img, b"MDMP\0\x02").unwrap();
    let prepared = vect_project::prepare_image(&img, None).unwrap();
    let sha = prepared.sha256();
    let store = samples::store_path(&dir.join("samples"), &sha);
    let p = samples::ensure(&store, &prepared).unwrap();
    let id = p.sample_image_id().unwrap();
    p.rename_function(id, 0x1000, "from_store").unwrap();
    p.set_comment(id, 0x1004, "kept note").unwrap();
    p.add_user_function(id, 0x2000).unwrap();
    (img, sha, store)
}

fn read<T>(path: &Path, f: impl FnOnce(&Project) -> T) -> T {
    let held = vect_project::open_patiently(path, true, vect_project::PEER_WAIT).unwrap();
    f(&held)
}

fn toasts_contain(app: &mut App, needle: &str) -> bool {
    app.toasts.texts().iter().any(|t| t.contains(needle))
}

#[test]
fn adding_a_sample_to_a_project_brings_its_saved_analysis() {
    let dir = vect_perf::app_dir::for_tests();
    let (img, sha, _store) = stored_sample(&dir);
    let project = dir.join("into.vectre");
    drop(Project::create(&project).unwrap());

    let mut app = app_with_store(&dir);
    app.queue_add_image(project.clone(), img.clone());
    let done = app.locale().t(Key::KnowledgeImported).split('«').next().unwrap().to_owned();
    pump(&mut app, &|a| toasts_contain(a, &done));
    assert!(app.shutdown());

    let (names, comments, seeds, owner) = read(&project, |p| {
        let rec = p.images().unwrap().into_iter().find(|r| r.sha256 == sha).unwrap();
        (
            p.names_of_image(rec.id).unwrap(),
            p.comments_of_image(rec.id).unwrap(),
            p.user_functions_of_image(rec.id).unwrap(),
            p.owner_of(ItemKind::Name, rec.id, 0x1000).unwrap(),
        )
    });
    assert_eq!(names.get(&0x1000).map(String::as_str), Some("from_store"));
    assert_eq!(comments.get(&0x1004).map(String::as_str), Some("kept note"));
    assert_eq!(seeds, [0x2000]);
    assert!(origin::is_import(&owner.unwrap().origin));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_sample_leaving_a_project_keeps_its_knowledge_and_clear_removes_it() {
    let dir = vect_perf::app_dir::for_tests();
    let img = dir.join("leaving.dmp");
    std::fs::write(&img, b"MDMP\0\x03").unwrap();
    let project = dir.join("from.vectre");
    let (record, sha) = {
        let p = Project::create(&project).unwrap();
        let prepared = vect_project::prepare_image(&img, None).unwrap();
        let id = p.add_prepared(&prepared).unwrap();
        p.rename_function(id, 0x3000, "project_name").unwrap();
        (id, prepared.sha256())
    };
    let store = samples::store_path(&dir.join("samples"), &sha);

    let mut app = app_with_store(&dir);
    app.export_before_remove(&project, record);
    let done = app.locale().t(Key::KnowledgeExported).split('«').next().unwrap().to_owned();
    pump(&mut app, &|a| toasts_contain(a, &done));
    let names = read(&store, |p| p.sample_knowledge().unwrap().names);
    assert_eq!(names.get(&0x3000).map(String::as_str), Some("project_name"));

    // Открытая вкладка без проекта этого образца — «Очистить» отказывает.
    let tab = crate::view::ImageTab::from_path_with_hash(
        crate::view::scratch_image_id(&sha),
        &img,
        vect_project::ImageKind::Minidump,
        sha,
    );
    app.handle_msg(Msg::OpenedScratch { image: tab });
    app.toasts = ToastState::default();
    app.clear_stored(&img, &sha);
    let refused = app.locale().t(Key::StoreClearOpenTab).replace("{name}", "leaving.dmp");
    assert!(toasts_contain(&mut app, &refused), "{:?}", app.toasts.texts());
    assert!(store.is_file());
    app.close_sample_tab(crate::view::scratch_image_id(&sha));

    app.clear_stored(&img, &sha);
    let cleared = app.locale().t(Key::StoreCleared).to_owned();
    pump(&mut app, &|a| toasts_contain(a, &cleared));
    assert!(!store.exists());
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(dir);
}

/// SCR-2b: удаление проекта шагом хаба — знания каждого его образца
/// (сначала писатель, потом файл) ложатся в хранилище образца, как при
/// уходе одного образца в свободные; образец без знаний хранилища не
/// получает.
#[test]
fn deleting_a_project_keeps_its_samples_knowledge_in_their_stores() {
    let dir = vect_perf::app_dir::for_tests();
    let project = dir.join("doomed.vectre");
    let sample = |name: &str, magic: &[u8]| {
        let img = dir.join(name);
        std::fs::write(&img, magic).unwrap();
        vect_project::prepare_image(&img, None).unwrap()
    };
    let (named, bare) = (sample("named.dmp", b"MDMP\0\x04"), sample("bare.dmp", b"MDMP\0\x05"));
    {
        let p = Project::create(&project).unwrap();
        let id = p.add_prepared(&named).unwrap();
        p.rename_function(id, 0x4000, "survives").unwrap();
        p.set_comment(id, 0x4004, "so does this").unwrap();
        p.add_prepared(&bare).unwrap();
    }
    let stores = dir.join("samples");

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    let op =
        ProjectFileOp::Delete { path: project.clone(), unreadable_ok: false, samples_dir: None };
    app.project_modal.exec_for_test(vec![project_hub::Action::File(op)]);
    app.drive_hub();
    let done = app.locale().t(Key::KnowledgeExportedProject).split('«').next().unwrap().to_owned();
    // Кадр App ведёт план хаба (`drive_hub`) — здесь это делает ожидание.
    pump(&mut app, &|a| {
        a.drive_hub();
        toasts_contain(a, &done) && !a.project_modal.is_busy()
    });
    assert!(!project.exists(), "the project file is deleted after its knowledge is kept");
    assert!(app.shutdown());

    let store = samples::store_path(&stores, &named.sha256());
    let (knowledge, owner) = read(&store, |p| {
        let id = p.sample_image_id().unwrap();
        (p.sample_knowledge().unwrap(), p.owner_of(ItemKind::Name, id, 0x4000).unwrap())
    });
    assert_eq!(knowledge.names.get(&0x4000).map(String::as_str), Some("survives"));
    assert_eq!(knowledge.comments.get(&0x4004).map(String::as_str), Some("so does this"));
    assert!(origin::is_import(&owner.unwrap().origin), "carried with an import origin");
    assert!(!samples::store_path(&stores, &bare.sha256()).exists(), "nothing to keep — no store");
    let _ = std::fs::remove_dir_all(dir);
}
