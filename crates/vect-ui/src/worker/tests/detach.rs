//! Уход образца из проекта в свободные (`Job::RemoveImage` со
//! `samples_dir`): запись удаляется, только если знания проекта о нём
//! целиком легли в хранилище образца и не менялись до самого удаления.

use super::*;
use vect_project::samples;

/// Проект с образцом и именем «kept» на 0x4000: путь проекта, номер записи,
/// каталог хранилищ.
fn project_with_name(dir: &Path) -> (PathBuf, u64, PathBuf) {
    let project = dir.join("race.vectre");
    let img = dir.join("race.dmp");
    std::fs::write(&img, b"MDMP\x00\x07").expect("sample");
    let prepared = vect_project::prepare_image(&img, None).expect("prepare");
    let p = Project::create(&project).expect("create");
    let id = p.add_prepared(&prepared).expect("add");
    p.rename_function(id, 0x4000, "kept").expect("rename");
    (project, id, dir.join("samples"))
}

/// Ответ писателя на уход записи `record`: `Ok` — удалена, `Err` — текст.
fn detach(worker: &Worker, project: &Path, record: u64, samples_dir: &Path) -> Result<(), String> {
    worker.send(Job::RemoveImage {
        project: project.to_path_buf(),
        image_id: record,
        samples_dir: Some(samples_dir.to_path_buf()),
    });
    match recv_until(worker, |m| matches!(m, Msg::RemovedImage { .. } | Msg::OpenFailed { .. })) {
        Some(Msg::RemovedImage { .. }) => Ok(()),
        Some(Msg::OpenFailed { err }) => Err(err),
        _ => panic!("no reply to RemoveImage"),
    }
}

/// Пока писатель кладёт знания в хранилище, проект он отпускает: правка
/// другого процесса (`vectre-mcp`) в это окно не должна пропасть вместе с
/// записью — удаление отказывает, запись и правка остаются.
#[test]
fn a_peer_edit_between_the_export_and_the_removal_keeps_the_record() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, record, samples_dir) = project_with_name(&dir);
    let peer = project.clone();
    super::project_jobs::BEFORE_REMOVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((
            project.clone(),
            Box::new(move || {
                let p = Project::open(&peer).expect("the project is not held during the export");
                p.rename_function(record, 0x5000, "peer").expect("peer rename");
            }),
        ));
    let worker = Worker::spawn(|| {});
    let err = detach(&worker, &project, record, &samples_dir).expect_err("refused");
    assert!(err.contains("is not detached"), "{err}");
    assert!(err.contains("knowledge changed while it was being kept"), "{err}");
    drop(worker);
    let held = vect_project::open_patiently(&project, true, vect_project::PEER_WAIT).expect("open");
    assert_eq!(held.images().expect("images").len(), 1, "the record stays");
    let names = held.names_of_image(record).expect("names");
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"));
    assert_eq!(names.get(&0x5000).map(String::as_str), Some("peer"), "the peer edit stays");
    drop(held);
    let _ = std::fs::remove_dir_all(dir);
}

/// Без правок между переносом и удалением — запись уходит, знания — в
/// хранилище.
#[test]
fn an_untouched_record_is_detached_with_its_knowledge_in_the_store() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, record, samples_dir) = project_with_name(&dir);
    let worker = Worker::spawn(|| {});
    detach(&worker, &project, record, &samples_dir).expect("detached");
    drop(worker);
    let held = vect_project::open_patiently(&project, true, vect_project::PEER_WAIT).expect("open");
    assert!(held.images().expect("images").is_empty(), "the record left the project");
    drop(held);
    let stores = samples::list(&samples_dir);
    assert_eq!(stores.len(), 1, "{stores:?}");
    let store = vect_project::open_patiently(&stores[0], true, vect_project::PEER_WAIT).expect("s");
    let names = store.sample_knowledge().expect("knowledge").names;
    assert_eq!(names.get(&0x4000).map(String::as_str), Some("kept"));
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}
