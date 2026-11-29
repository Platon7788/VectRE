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
    app.phase = Phase::Main;
    app.project_open = true;
    detach_via_hub(&mut app, &project, record);
    let done = app.locale().t(Key::KnowledgeExported).split('«').next().unwrap().to_owned();
    assert!(toasts_contain(&mut app, &done), "{:?}", app.toasts.texts());
    let names = read(&store, |p| p.sample_knowledge().unwrap().names);
    assert_eq!(names.get(&0x3000).map(String::as_str), Some("project_name"));
    assert!(read(&project, |p| p.images().unwrap()).is_empty(), "the record left the project");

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

/// Удаление проекта шагом хаба, ожидание конца плана.
fn delete_via_hub(app: &mut App, project: &Path) {
    let op = ProjectFileOp::Delete {
        path: project.to_path_buf(),
        unreadable_ok: false,
        samples_dir: None,
    };
    app.project_modal.exec_for_test(vec![project_hub::Action::File(op)]);
    app.drive_hub();
    pump(app, &|a| {
        a.drive_hub();
        !a.project_modal.is_busy()
    });
}

/// NOMIGR-R #7: хранилище образца старого формата — удаление проекта с
/// этим образцом отказывает словами хранилища (очистить сохранённый
/// анализ, не «пересоздать проект»), хранилище байт в байт то же;
/// «Очистить сохранённый анализ» образца проекта (не свободного) его
/// убирает, и следующее удаление кладёт знания проекта в новое хранилище.
#[test]
fn an_old_store_refuses_the_project_delete_in_store_terms_until_it_is_cleared() {
    let dir = vect_perf::app_dir::for_tests();
    let project = dir.join("keeps.vectre");
    let img = dir.join("old.dmp");
    std::fs::write(&img, b"MDMP\0\x06").unwrap();
    let prepared = vect_project::prepare_image(&img, None).unwrap();
    let sha = prepared.sha256();
    {
        let p = Project::create(&project).unwrap();
        let id = p.add_prepared(&prepared).unwrap();
        p.rename_function(id, 0x4000, "kept").unwrap();
    }
    let store = samples::store_path(&dir.join("samples"), &sha);
    drop(samples::ensure(&store, &prepared).unwrap());
    vect_project::set_schema_for_tests(&store, 6, false).unwrap();
    let bytes = std::fs::read(&store).unwrap();

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    delete_via_hub(&mut app, &project);
    let texts = app.toasts.texts().join("\n");
    assert!(texts.contains("the saved analysis of «old.dmp» is not usable"), "{texts}");
    assert!(texts.contains("clear the saved analysis"), "{texts}");
    assert!(!texts.contains("recreate the project"), "a store is not a project: {texts}");
    assert!(project.exists(), "not deleted: its knowledge has nowhere to go");
    assert_eq!(std::fs::read(&store).unwrap(), bytes, "the old store is byte-identical");

    // Образец проекта — не свободный: хранилище находится по sha.
    app.toasts = ToastState::default();
    app.clear_stored(&img, &sha);
    let cleared = app.locale().t(Key::StoreCleared).to_owned();
    pump(&mut app, &|a| toasts_contain(a, &cleared));
    assert!(!store.exists());

    delete_via_hub(&mut app, &project);
    assert!(!project.exists(), "deleted once the old store is cleared");
    assert!(app.shutdown());
    let names = read(&store, |p| p.sample_knowledge().unwrap().names);
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"));
    let _ = std::fs::remove_dir_all(dir);
}

/// NOMIGR-R #1 / NOMIGR-R2: проект другой схемы, не закрытый чисто
/// (убитый писатель старой сборки), удаляется с первого раза: redb
/// восстанавливает его на месте, схема — другая, и он удаляется, не
/// открываясь проектом; рядом ничего не остаётся.
#[test]
fn an_unclean_project_of_another_schema_is_deleted_at_the_first_attempt() {
    let dir = vect_perf::app_dir::for_tests();
    // Свой каталог проекта: в каталоге артефактов App сам, в своё время,
    // заводит кэш анализа — он не «рядом с проектом».
    let projects = dir.join("projects");
    std::fs::create_dir_all(&projects).unwrap();
    let project = projects.join("crashed.vectre");
    drop(Project::create(&project).unwrap());
    vect_project::set_schema_for_tests(&project, 6, true).unwrap();
    let listing = || {
        let mut v: Vec<_> =
            std::fs::read_dir(&projects).unwrap().flatten().map(|e| e.file_name()).collect();
        v.sort();
        v
    };
    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    let mut before = listing();
    before.retain(|n| n.to_string_lossy() != "crashed.vectre");
    delete_via_hub(&mut app, &project);
    assert!(!project.exists(), "deleted without opening it");
    assert_eq!(listing(), before, "nothing is left next to it");
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(dir);
}

/// Образец `record` уходит из проекта `project` в свободные шагом хаба,
/// ожидание конца плана.
fn detach_via_hub(app: &mut App, project: &Path, record: u64) {
    let remove = project_hub::Action::Remove { project: project.to_path_buf(), image_id: record };
    app.project_modal.exec_for_test(vec![remove]);
    app.drive_hub();
    pump(app, &|a| {
        a.drive_hub();
        !a.project_modal.is_busy()
    });
}

/// Проект с образцом `name` и именем `kept` на 0x4000: путь проекта,
/// образ, номер записи.
fn project_with_named(dir: &Path, name: &str, magic: &[u8]) -> (PathBuf, PathBuf, u64) {
    let project = dir.join("keeps.vectre");
    let img = dir.join(name);
    std::fs::write(&img, magic).unwrap();
    let prepared = vect_project::prepare_image(&img, None).unwrap();
    let p = Project::create(&project).unwrap();
    let id = p.add_prepared(&prepared).unwrap();
    p.rename_function(id, 0x4000, "kept").unwrap();
    (project, img, id)
}

/// NOMIGR-R2 #4: уход образца в свободные, когда его хранилище старого
/// формата, — отказ словами хранилища: запись и её имена остаются в
/// проекте, хранилище байт в байт то же.
#[test]
fn detaching_a_sample_whose_store_is_old_keeps_the_record_and_its_names() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, img, record) = project_with_named(&dir, "old.dmp", b"MDMP ");
    let prepared = vect_project::prepare_image(&img, None).unwrap();
    let store = samples::store_path(&dir.join("samples"), &prepared.sha256());
    drop(samples::ensure(&store, &prepared).unwrap());
    vect_project::set_schema_for_tests(&store, 6, false).unwrap();
    let bytes = std::fs::read(&store).unwrap();

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    detach_via_hub(&mut app, &project, record);
    let status = app.project_modal.status_text().unwrap_or_default().to_owned();
    assert!(status.contains("is not detached"), "the step failed: {status}");
    assert!(status.contains("clear the saved analysis"), "in store terms: {status}");
    assert!(!status.contains("recreate the project"), "{status}");
    assert!(app.shutdown());
    let names = read(&project, |p| {
        assert_eq!(p.images().unwrap().len(), 1, "the record stays");
        p.names_of_image(record).unwrap()
    });
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"));
    assert_eq!(std::fs::read(&store).unwrap(), bytes, "the old store is byte-identical");
    let _ = std::fs::remove_dir_all(dir);
}

/// NOMIGR-R2 #4: хранилище не создаётся (на месте каталога хранилищ —
/// файл): экспорт не удался — запись и её имена остаются.
#[test]
fn a_failed_export_keeps_the_record() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, _img, record) = project_with_named(&dir, "stuck.dmp", b"MDMP ");
    std::fs::write(dir.join("samples"), b"not a directory").unwrap();

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    detach_via_hub(&mut app, &project, record);
    let status = app.project_modal.status_text().unwrap_or_default().to_owned();
    assert!(status.contains("is not detached"), "the step failed: {status}");
    assert!(app.shutdown());
    let names = read(&project, |p| {
        assert_eq!(p.images().unwrap().len(), 1, "the record stays");
        p.names_of_image(record).unwrap()
    });
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"));
    let _ = std::fs::remove_dir_all(dir);
}

/// Хранилище образца `img` с именем `name` на 0x4000 (и `extra` на 0x5000).
fn store_with_name(dir: &Path, img: &Path, name: &str, extra: Option<&str>) -> PathBuf {
    let prepared = vect_project::prepare_image(img, None).unwrap();
    let store = samples::store_path(&dir.join("samples"), &prepared.sha256());
    let p = samples::ensure(&store, &prepared).unwrap();
    let id = p.sample_image_id().unwrap();
    p.rename_function(id, 0x4000, name).unwrap();
    if let Some(extra) = extra {
        p.rename_function(id, 0x5000, extra).unwrap();
    }
    store
}

/// NOMIGR-R3 #1: в хранилище на том же адресе уже другое имя — импорт его
/// не перезаписывает, и удаление записи потеряло бы имя проекта: уход
/// образца в свободные отказывает с числом таких адресов, запись и её имя
/// остаются, тост говорит, сколько значений не заменено.
#[test]
fn detaching_with_other_values_in_the_store_keeps_the_record() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, img, record) = project_with_named(&dir, "conflict.dmp", b"MDMP\x00\x21");
    let store = store_with_name(&dir, &img, "store_name", None);

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    detach_via_hub(&mut app, &project, record);
    let status = app.project_modal.status_text().unwrap_or_default().to_owned();
    assert!(status.contains("is not detached"), "the step failed: {status}");
    assert!(status.contains("already holds other values at 1 address"), "{status}");
    let kept = app.locale().t(Key::KnowledgeExportKept).replace("{kept}", "1");
    assert!(toasts_contain(&mut app, &kept), "{:?}", app.toasts.texts());
    assert!(app.shutdown());
    let names = read(&project, |p| {
        assert_eq!(p.images().unwrap().len(), 1, "the record stays");
        p.names_of_image(record).unwrap()
    });
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"), "the project's name stays");
    let stored = read(&store, |p| p.sample_knowledge().unwrap().names);
    assert_eq!(stored.get(&0x4000).map(String::as_str), Some("store_name"));
    let _ = std::fs::remove_dir_all(dir);
}

/// NOMIGR-R3 #1: в хранилище то же имя и другие адреса — конфликта нет,
/// образец уходит, хранилище — объединение.
#[test]
fn detaching_with_equal_values_in_the_store_detaches() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, img, record) = project_with_named(&dir, "agree.dmp", b"MDMP\x00\x22");
    let store = store_with_name(&dir, &img, "kept", Some("store_only"));

    let mut app = app_with_store(&dir);
    app.phase = Phase::Main;
    app.project_open = true;
    detach_via_hub(&mut app, &project, record);
    let status = app.project_modal.status_text().unwrap_or_default().to_owned();
    assert!(!status.contains("is not detached"), "{status}");
    assert!(app.shutdown());
    assert!(read(&project, |p| p.images().unwrap()).is_empty(), "the record left the project");
    let stored = read(&store, |p| p.sample_knowledge().unwrap().names);
    assert_eq!(stored.get(&0x4000).map(String::as_str), Some("kept"));
    assert_eq!(stored.get(&0x5000).map(String::as_str), Some("store_only"));
    let _ = std::fs::remove_dir_all(dir);
}
