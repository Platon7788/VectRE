//! Удаление проекта (`worker::project_delete`): файл — в корзине, знания его
//! образцов добавлены в их сохранённый анализ; корзина не взяла — файл на месте.

use super::*;
use crate::file_moves::bin_double;
use crate::worker::Kept;
use vect_project::{ImageKind, PreparedImage, samples};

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

/// Проект с одним образцом и именем «ours» на 0x4000.
fn fixture() -> Fixture {
    let dir = vect_perf::app_dir::for_tests();
    let (project, img) = (dir.join("gone.vectre"), dir.join("gone.dmp"));
    std::fs::write(&img, b"MDMP\0\x08").expect("sample");
    let image = vect_project::prepare_image(&img, None).expect("prepare");
    let p = Project::create(&project).expect("create");
    let id = p.add_prepared(&image).expect("add");
    p.rename_function(id, 0x4000, "ours").expect("rename");
    Fixture { samples: dir.join("samples"), dir, project, image, id }
}

/// Итог удаления и что писатель сказал о знаниях.
type Reply = (Result<(), String>, Option<Kept>);

fn delete(path: &Path, samples_dir: Option<PathBuf>) -> Reply {
    let worker = Worker::spawn(|| {});
    let op = ProjectFileOp::Delete { path: path.to_path_buf(), samples_dir };
    worker.send(Job::ProjectFile { op });
    let mut told = None;
    loop {
        match recv_until(&worker, |m| {
            matches!(m, Msg::ProjectFileDone { .. } | Msg::KnowledgeKept { .. })
        }) {
            Some(Msg::KnowledgeKept { kept, deleted: true, .. }) => told = Some(kept),
            Some(Msg::ProjectFileDone { result, .. }) => return (result, told),
            _ => panic!("no reply to the delete"),
        }
    }
}

impl Fixture {
    fn store(&self) -> PathBuf {
        samples::store_path(&self.samples, &self.image.sha256())
    }

    fn delete(&self) -> Reply {
        delete(&self.project, Some(self.samples.clone()))
    }
}

/// Писатель отпускает файл чуть позже ответа.
fn open(path: &Path) -> vect_project::Held {
    vect_project::open_patiently(path, true, vect_project::PEER_WAIT).expect("open")
}

/// Что файл `path` знает о своём образце: имена по возрастанию адреса.
fn names_in(path: &Path) -> Vec<String> {
    let p = open(path);
    let id = p.images().expect("images")[0].id;
    p.names_of_image(id).expect("names").into_values().collect()
}

#[test]
fn a_deleted_project_is_in_the_recycle_bin_and_its_knowledge_in_the_saved_analysis() {
    let f = fixture();
    let told = {
        let p = Project::open(&f.project).expect("open");
        p.set_encoding_policy(f.id, Some("windows-1251")).expect("encoding");
        p.set_class_name(f.id, "00ab", "CActor").expect("class");
        p.image_knowledge(f.id).expect("knowledge")
    };
    let (result, kept) = f.delete();
    assert_eq!(result, Ok(()));
    assert!(!f.project.exists());
    assert_eq!(kept.map(|k| (k.report.imported(), k.report.kept)), Some((3, 0)));
    let store = open(&f.store());
    assert_eq!(store.sample_knowledge().expect("knowledge"), told);
    bin_double::restore(&f.project);
    assert_eq!(names_in(&f.project), ["ours"], "the restored file is the whole project");
}

/// В сохранённом анализе другое значение: оно остаётся, удаление идёт, а ответ
/// называет образец; значение проекта — в файле в корзине.
#[test]
fn a_clash_with_the_saved_analysis_is_reported_and_does_not_stop_the_delete() {
    let f = fixture();
    {
        let s = samples::ensure(&f.store(), &f.image).expect("store");
        let id = s.sample_image_id().expect("id");
        s.rename_function(id, 0x4000, "theirs").expect("rename");
    }
    let (result, kept) = f.delete();
    assert_eq!(result, Ok(()));
    let kept = kept.expect("reported");
    assert_eq!((kept.clashing, kept.report.kept), (vec!["«gone.dmp»".to_owned()], 1));
    assert_eq!(names_in(&f.store()), ["theirs"], "not overwritten");
    bin_double::restore(&f.project);
    assert_eq!(names_in(&f.project), ["ours"]);
}

#[test]
fn a_project_the_recycle_bin_refuses_changes_nothing() {
    let f = fixture();
    bin_double::expect(&f.project, bin_double::Entry::Refuses);
    let (result, kept) = f.delete();
    assert!(result.as_ref().is_err_and(|e| e.contains("no Recycle Bin here")), "{result:?}");
    assert!(kept.is_none(), "no word about a file in the bin");
    assert!(!f.store().exists(), "nothing was written to the saved analysis");
    assert_eq!(names_in(&f.project), ["ours"]);
}

/// Знания одного образца сохранить не удалось: удаление идёт, знания другого
/// ложатся, ответ называет, что осталось только в файле в корзине.
#[test]
fn knowledge_that_cannot_be_kept_is_reported_and_does_not_stop_the_delete() {
    let f = fixture();
    let late = f.dir.join("late.dmp");
    std::fs::write(&late, b"MDMP\0\x09").expect("sample");
    let other = vect_project::prepare_image(&late, None).expect("prepare");
    {
        let p = Project::open(&f.project).expect("open");
        let id = p.add_prepared(&other).expect("add");
        p.rename_function(id, 0x10, "other").expect("rename");
    }
    // На месте каталога хранилища первого образца — файл.
    std::fs::create_dir_all(&f.samples).expect("dir");
    std::fs::write(f.store().parent().expect("parent"), b"x").expect("file");
    let (result, kept) = f.delete();
    assert_eq!(result, Ok(()));
    let kept = kept.expect("reported");
    assert!(kept.failed.len() == 1 && kept.failed[0].contains("«gone.dmp»"), "{kept:?}");
    assert_eq!(names_in(&samples::store_path(&f.samples, &other.sha256())), ["other"]);
    bin_double::restore(&f.project);
    assert_eq!(names_in(&f.project), ["ours"]);
}

/// Копия сохранённого анализа — обычный файл: удаляется, а сам анализ не меняет.
#[test]
fn a_copy_of_a_saved_analysis_is_deleted_like_any_file() {
    let f = fixture();
    let copy = f.dir.join("copy.vectre");
    {
        let s = samples::ensure(&f.store(), &f.image).expect("store");
        s.rename_function(s.sample_image_id().expect("id"), 0x4000, "old").expect("rename");
    }
    std::fs::copy(f.store(), &copy).expect("copy");
    {
        let s = Project::open(&f.store()).expect("store");
        s.rename_function(s.sample_image_id().expect("id"), 0x4000, "new").expect("rename");
    }
    let (result, kept) = delete(&copy, Some(f.samples.clone()));
    assert_eq!((result, kept), (Ok(()), Some(Kept::default())));
    assert_eq!(names_in(&f.store()), ["new"]);
    bin_double::restore(&copy);
    assert_eq!(names_in(&copy), ["old"]);
}

/// Занятый другой программой — не «нечитаемый»: его знания ещё прочтутся.
#[test]
fn a_busy_project_is_not_deleted() {
    let f = fixture();
    let peer = Project::open(&f.project).expect("open");
    assert!(f.delete().0.is_err_and(|e| e.contains("locked")));
    drop(peer);
    assert_eq!(names_in(&f.project), ["ours"]);
}

/// Сохранённый анализ, открытый проектом: ни удалить, ни переименовать, ни
/// убрать из него образец, ни унести его в проект.
#[test]
fn a_saved_analysis_opened_as_a_project_cannot_be_taken_apart() {
    let f = fixture();
    let store = f.store();
    {
        let s = samples::ensure(&store, &f.image).expect("store");
        s.rename_function(s.sample_image_id().expect("id"), 0x4000, "saved").expect("rename");
    }
    {
        let path = &store;
        let worker = Worker::spawn(|| {});
        let samples_dir = Some(f.samples.clone());
        let rename = ProjectFileOp::Rename { from: path.clone(), to: f.dir.join("moved.vectre") };
        for job in [
            Job::ProjectFile {
                op: ProjectFileOp::Delete { path: path.clone(), samples_dir: samples_dir.clone() },
            },
            Job::ProjectFile { op: rename },
            Job::RemoveImage { project: path.clone(), image_id: 1, samples_dir },
            Job::MoveImage { from: path.clone(), image_id: 1, to: f.project.clone() },
            Job::MoveImage { from: f.project.clone(), image_id: f.id, to: path.clone() },
        ] {
            worker.send(job);
            let err = match recv_until(&worker, |m| {
                matches!(
                    m,
                    Msg::ProjectFileDone { .. }
                        | Msg::RemovedImage { .. }
                        | Msg::MovedImage { .. }
                        | Msg::OpenFailed { .. }
                )
            }) {
                Some(Msg::ProjectFileDone { result: Err(err), .. } | Msg::OpenFailed { err }) => {
                    err
                }
                _ => panic!("{}: not refused", path.display()),
            };
            assert!(err.contains("saved analysis"), "{err}");
        }
        drop(worker);
        assert_eq!(names_in(path), ["saved"]);
        assert_eq!(names_in(&f.project), ["ours"]);
    }
    assert_eq!(open(&f.project).images().expect("images").len(), 1);
}

/// Файл сырого региона недоступен (перенесён, диск отключён): хранилище
/// создаётся по записи проекта и читается.
#[test]
fn a_region_whose_file_is_gone_gets_a_readable_saved_analysis() {
    let f = fixture();
    let file = f.dir.join("region_0000000000900000_00001000_RX.bin");
    std::fs::write(&file, [0xC3; 0x1000]).expect("region");
    let region = vect_project::prepare_image(&file, None).expect("prepare");
    {
        let p = Project::open(&f.project).expect("open");
        let id = p.add_prepared(&region).expect("add");
        p.rename_function(id, 0x10, "in_region").expect("rename");
    }
    std::fs::remove_file(&file).expect("the file is gone");
    assert_eq!(f.delete().0, Ok(()));
    let store = samples::store_path(&f.samples, &region.sha256());
    assert_eq!(names_in(&store), ["in_region"]);
    let record = open(&store).images().expect("images").remove(0);
    assert_eq!((record.kind, record.region), (ImageKind::Region, region.region()));
}
