//! Добавление образа в проект: пути записей сверяются без открытого проекта и
//! только там, где ответ записи может быть другим.

use std::cell::RefCell;

use super::super::project_add::{add_image_by, add_images_by};
use super::*;
use crate::project_writer::ProjectWriter;
use vect_project::{ImageKind, PEER_WAIT, PreparedImage, open_patiently};

/// Проект с PE, минидампом, папкой дампа и регионом — путями, которых (кроме региона) нет.
fn project_of_every_kind(dir: &Path) -> (PathBuf, Vec<PathBuf>) {
    let project = dir.join("kinds.vectre");
    let p = Project::create(&project).expect("create");
    let region = dir.join("region_0000000000900000_00001000_RX.bin");
    std::fs::write(&region, [0xC3; 0x1000]).expect("region");
    let records = [
        (dir.join("a.exe"), ImageKind::Pe),
        (dir.join("b.dmp"), ImageKind::Minidump),
        (dir.join("folder"), ImageKind::Snapshot),
        (region, ImageKind::Region),
    ];
    for (n, (path, kind)) in records.iter().enumerate() {
        let image = PreparedImage::known(path, *kind, [n as u8 + 1; 32]).expect("known");
        p.add_prepared(&image).expect("add");
    }
    (project, records.into_iter().map(|(p, _)| p).collect())
}

fn sink(writer: &ProjectWriter) -> ProjectSink {
    ProjectSink { writer: writer.handle(), tx: mpsc::channel().0, wake: Arc::new(|| {}) }
}

#[test]
fn paths_are_compared_with_the_project_released_and_only_where_an_answer_may_differ() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, paths) = project_of_every_kind(&dir);
    let sample = dir.join("new.dmp");
    std::fs::write(&sample, b"MDMP\0\x0a").expect("sample");
    let writer = ProjectWriter::spawn();
    let asked = RefCell::new(Vec::new());
    let same = |stored: &Path, _: &Path| {
        // Ответ на чтение уходит чуть раньше, чем писатель отпускает файл.
        let held = open_patiently(&project, false, PEER_WAIT).err();
        assert!(held.is_none(), "the project is held while a path is compared: {held:?}");
        asked.borrow_mut().push(stored.to_path_buf());
        false
    };
    let added = add_image_by(&sink(&writer), &project, &sample, &same);
    assert!(added.is_ok_and(|(_, existed)| !existed));
    // Минидамп не спорит ни с PE, ни с папкой дампа; у региона — свой ответ.
    assert_eq!(asked.into_inner(), [paths[3].clone()]);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Список образов поправил другой процесс, пока сверялись пути: новая запись
/// сверяется тоже — до того, как образ записан.
#[test]
fn a_record_added_meanwhile_is_compared_too() {
    let dir = vect_perf::app_dir::for_tests();
    let (project, paths) = project_of_every_kind(&dir);
    let sample = dir.join("new.dmp");
    std::fs::write(&sample, b"MDMP\0\x0b").expect("sample");
    let late = dir.join("region_0000000000a00000_00001000_RX.bin");
    std::fs::write(&late, [0xCC; 0x1000]).expect("region");
    let writer = ProjectWriter::spawn();
    let asked = RefCell::new(Vec::new());
    let same = |stored: &Path, _: &Path| {
        if asked.borrow().is_empty() {
            let image = PreparedImage::known(&late, ImageKind::Region, [9; 32]).expect("known");
            let peer = open_patiently(&project, false, PEER_WAIT).expect("open");
            peer.add_prepared(&image).expect("a peer adds it");
        }
        asked.borrow_mut().push(stored.to_path_buf());
        stored == late
    };
    let added = add_image_by(&sink(&writer), &project, &sample, &same);
    assert!(added.is_err(), "the late record is this path under another answer");
    assert_eq!(asked.into_inner(), [paths[3].clone(), paths[3].clone(), late]);
    drop(writer);
    let p = open_patiently(&project, true, PEER_WAIT).expect("open");
    assert_eq!(p.images().expect("images").len(), 5, "only the peer's record was added");
    drop(p);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Пачка из разных случаев: новый образ, тот же образ под другим путём,
/// образ, уже записанный в проект, и пропавший файл. Ответы — в порядке
/// путей, пропавший отказан по имени, остальные записаны одной записью.
#[test]
fn a_mixed_batch_answers_each_path_in_order() {
    let dir = vect_perf::app_dir::for_tests();
    let project = dir.join("batch.vectre");
    drop(Project::create(&project).expect("create"));
    let old = dir.join("old.dmp");
    std::fs::write(&old, b"MDMP\0\x01").expect("old");
    let writer = ProjectWriter::spawn();
    let never = |_: &Path, _: &Path| false;
    let first = add_image_by(&sink(&writer), &project, &old, &never);
    assert!(first.is_ok_and(|(_, existed)| !existed));

    let new = dir.join("new.dmp");
    std::fs::write(&new, b"MDMP\0\x02").expect("new");
    let copy = dir.join("copy.dmp");
    std::fs::write(&copy, b"MDMP\0\x02").expect("copy");
    let old_again = dir.join("old-again.dmp");
    std::fs::write(&old_again, b"MDMP\0\x01").expect("old again");
    let missing = dir.join("missing.dmp");
    let paths = [new, missing, copy, old_again];
    let seen = RefCell::new(Vec::new());
    let progress = |done: usize, total: usize| seen.borrow_mut().push((done, total));
    let added = add_images_by(&sink(&writer), &project, &paths, &never, &progress);
    let existed: Vec<Option<bool>> =
        added.iter().map(|a| a.as_ref().ok().map(|(_, existed)| *existed)).collect();
    assert_eq!(existed, [Some(false), None, Some(true), Some(true)]);
    assert_eq!(seen.into_inner().last(), Some(&(4, 4)), "progress counts every file");
    drop(writer);
    let p = open_patiently(&project, true, PEER_WAIT).expect("open");
    assert_eq!(p.images().expect("images").len(), 2, "one new record beside the old one");
    drop(p);
    let _ = std::fs::remove_dir_all(&dir);
}
