//! Образец покидает проект — в свободные (`Job::RemoveImage`) или в другой
//! проект (`Job::MoveImage`): запись уходит, только если знания о ней целиком
//! на новом месте. Пока писатель ждёт второй файл, проект правит другой процесс.

use super::*;
use vect_project::{ListingBookmark, PreparedImage, samples};

struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    samples: PathBuf,
    image: PreparedImage,
    id: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Проект с образцом и именем «kept» на 0x4000.
fn fixture() -> Fixture {
    let dir = vect_perf::app_dir::for_tests();
    let (project, img) = (dir.join("race.vectre"), dir.join("race.dmp"));
    std::fs::write(&img, b"MDMP\x00\x07").expect("sample");
    let image = vect_project::prepare_image(&img, None).expect("prepare");
    let p = Project::create(&project).expect("create");
    let id = p.add_prepared(&image).expect("add");
    p.rename_function(id, 0x4000, "kept").expect("rename");
    Fixture { samples: dir.join("samples"), dir, project, image, id }
}

fn open(path: &Path) -> vect_project::Held {
    vect_project::open_patiently(path, false, vect_project::PEER_WAIT).expect("open")
}

fn names(p: &Project) -> Vec<String> {
    let id = p.images().expect("images")[0].id;
    p.names_of_image(id).expect("names").into_values().collect()
}

/// Ответ писателя на уход образа: `Ok` — ушёл, `Err` — текст.
fn reply(worker: &Worker) -> Result<(), String> {
    match recv_until(worker, |m| {
        matches!(m, Msg::RemovedImage { .. } | Msg::MovedImage { .. } | Msg::OpenFailed { .. })
    }) {
        Some(Msg::RemovedImage { .. } | Msg::MovedImage { .. }) => Ok(()),
        Some(Msg::OpenFailed { err }) => Err(err),
        _ => panic!("no reply"),
    }
}

impl Fixture {
    fn store(&self) -> PathBuf {
        samples::store_path(&self.samples, &self.image.sha256())
    }

    fn remove(&self, samples_dir: Option<PathBuf>) -> Job {
        Job::RemoveImage { project: self.project.clone(), image_id: self.id, samples_dir }
    }

    fn detach(&self) -> Result<(), String> {
        let worker = Worker::spawn(|| {});
        worker.send(self.remove(Some(self.samples.clone())));
        reply(&worker)
    }

    /// `job` с занятым вторым файлом `target`: пока писатель его ждёт, другой
    /// процесс правит проект, потом отпускает `target`.
    fn with_a_peer_edit(&self, target: &Path, job: Job) -> Result<(), String> {
        let held = open(target);
        let worker = Worker::spawn(|| {});
        worker.send(job);
        // Заявок писатель не подаёт: о том, что он дошёл до `target`, судить
        // не по чему — за это время он прочёл всё, что читает заранее.
        std::thread::sleep(Duration::from_millis(600));
        open(&self.project).rename_function(self.id, 0x4000, "peer").expect("peer rename");
        drop(held);
        reply(&worker)
    }
}

#[test]
fn a_detached_sample_takes_everything_into_its_saved_analysis() {
    let f = fixture();
    let pdb = f.dir.join("elsewhere.pdb");
    std::fs::write(&pdb, b"pdb").expect("pdb");
    let told = {
        // Запись с PDB, указанным отдельно, — вместо первой.
        let p = open(&f.project);
        p.remove_image(f.id).expect("remove");
        let id = p.add_image(f.image.path(), Some(&pdb)).expect("add");
        p.rename_function(id, 0x4000, "kept").expect("rename");
        p.set_encoding_policy(id, Some("windows-1251")).expect("encoding");
        p.set_class_name(id, "00ab", "CActor").expect("class");
        (id, p.image_knowledge(id).expect("knowledge"))
    };
    assert!(told.1.pdb.is_some());
    let worker = Worker::spawn(|| {});
    worker.send(Job::RemoveImage {
        project: f.project.clone(),
        image_id: told.0,
        samples_dir: Some(f.samples.clone()),
    });
    assert_eq!(reply(&worker), Ok(()));
    assert!(open(&f.project).images().expect("images").is_empty(), "the record left the project");
    assert_eq!(open(&f.store()).sample_knowledge().expect("knowledge"), told.1);
}

#[test]
fn a_peer_edit_during_a_detach_goes_with_the_sample() {
    let f = fixture();
    drop(samples::ensure(&f.store(), &f.image).expect("store"));
    let done = f.with_a_peer_edit(&f.store(), f.remove(Some(f.samples.clone())));
    assert_eq!(done, Ok(()));
    assert!(open(&f.project).images().expect("images").is_empty());
    assert_eq!(names(&open(&f.store())), ["peer"]);
}

#[test]
fn a_peer_edit_during_a_move_goes_with_the_sample() {
    let f = fixture();
    let to = f.dir.join("to.vectre");
    drop(Project::create(&to).expect("create"));
    let job = Job::MoveImage { from: f.project.clone(), image_id: f.id, to: to.clone() };
    assert_eq!(f.with_a_peer_edit(&to, job), Ok(()));
    assert!(open(&f.project).images().expect("images").is_empty());
    assert_eq!(names(&open(&to)), ["peer"]);
}

/// В сохранённом анализе другое значение (здесь — слот закладки): отказ, и ни
/// одно из остальных туда не легло — повтор не споткнётся о свой же след.
#[test]
fn a_refused_detach_changes_neither_file() {
    let f = fixture();
    let mark = |label: &str| ListingBookmark { slot: Some(1), label: label.to_owned() };
    open(&f.project).set_listing_bookmark(f.id, 0x1000, Some(&mark("ours"))).expect("bookmark");
    {
        let s = samples::ensure(&f.store(), &f.image).expect("store");
        let id = s.sample_image_id().expect("id");
        s.set_listing_bookmark(id, 0x9000, Some(&mark("theirs"))).expect("bookmark");
    }
    let stored = open(&f.store()).sample_knowledge().expect("knowledge");
    let err = f.detach().expect_err("refused");
    assert!(err.contains("is not detached") && err.contains(" 1 other value"), "{err}");
    assert_eq!(open(&f.store()).sample_knowledge().expect("knowledge"), stored);
    assert_eq!(names(&open(&f.project)), ["kept"]);

    // Слот освобождён — уходит всё.
    open(&f.project)
        .set_listing_bookmark(
            f.id,
            0x1000,
            Some(&ListingBookmark { slot: None, label: "ours".into() }),
        )
        .expect("bookmark");
    assert_eq!(f.detach(), Ok(()));
    assert_eq!(names(&open(&f.store())), ["kept"]);
}

/// В сохранённом анализе указан другой PDB: человек запись не правит, и уходу
/// образца это не мешает; ответ говорит, что PDB проекта не записан.
#[test]
fn another_pdb_in_the_saved_analysis_does_not_stop_a_detach() {
    let f = fixture();
    let pdb = |name: &str| {
        let path = f.dir.join(name);
        std::fs::write(&path, b"pdb").expect("pdb");
        path
    };
    let (theirs, ours) = (pdb("theirs.pdb"), pdb("ours.pdb"));
    let stored = vect_project::prepare_image(f.image.path(), Some(&theirs)).expect("prepare");
    drop(samples::ensure(&f.store(), &stored).expect("store"));
    let id = {
        let p = open(&f.project);
        p.remove_image(f.id).expect("remove");
        let id = p.add_image(f.image.path(), Some(&ours)).expect("add");
        p.rename_function(id, 0x4000, "kept").expect("rename");
        id
    };
    let worker = Worker::spawn(|| {});
    worker.send(Job::RemoveImage {
        project: f.project.clone(),
        image_id: id,
        samples_dir: Some(f.samples.clone()),
    });
    match recv_until(&worker, |m| matches!(m, Msg::KnowledgeKept { .. } | Msg::OpenFailed { .. })) {
        Some(Msg::KnowledgeKept { kept, .. }) => assert!(kept.report.other_pdb),
        Some(Msg::OpenFailed { err }) => panic!("{err}"),
        _ => panic!("no reply"),
    }
    let store = open(&f.store());
    assert_eq!(names(&store), ["kept"]);
    let kept = store.images().expect("images").remove(0).pdb.expect("pdb");
    assert!(kept.ends_with("theirs.pdb"), "{kept:?}");
}

/// Каталога хранилищ нет — знания сохранить негде: запись остаётся.
#[test]
fn without_a_place_for_its_knowledge_a_sample_stays() {
    let f = fixture();
    let worker = Worker::spawn(|| {});
    worker.send(f.remove(None));
    let err = reply(&worker).expect_err("refused");
    assert!(err.contains("no folder for saved analyses"), "{err}");
    assert_eq!(names(&open(&f.project)), ["kept"]);
}
