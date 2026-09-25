//! `function_index` отдаётся только тому образу, из которого посчитан:
//! тот же sha256, тот же файл на диске, те же seed'ы пользователя.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::{FunctionIndex, FunctionIndexRow, Project};

fn tmp(name: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("vectre-fn-index-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

struct Guard(Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn write_mdmp(path: &Path, tail: &[u8]) {
    let mut bytes = b"MDMP".to_vec();
    bytes.extend_from_slice(tail);
    std::fs::write(path, bytes).unwrap();
}

fn sample_index() -> FunctionIndex {
    FunctionIndex {
        bits: 64,
        base: 0x140000000,
        entry: Some(0x140001000),
        rows: vec![
            FunctionIndexRow { rva: 0x1000, addr: 0x140001000, name: "entry".into() },
            FunctionIndexRow { rva: 0x2000, addr: 0x140002000, name: "foo::bar".into() },
        ],
        facts: "discovery-facts/1:test".into(),
    }
}

#[test]
fn function_index_round_trips() {
    let path = tmp("round.vectre");
    let img = tmp("round.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    let index = sample_index();
    project.set_function_index(id, &index).unwrap();
    drop(project);

    let project = Project::open(&path).unwrap();
    let got = project.function_index(id).unwrap().expect("cached");
    assert_eq!(got, index);
    assert!(project.function_index(99).unwrap().is_none());
}

#[test]
fn empty_project_has_no_function_index() {
    let path = tmp("empty.vectre");
    let _g = Guard(vec![path.clone()]);
    let project = Project::create(&path).unwrap();
    assert!(project.function_index(1).unwrap().is_none());
}

#[test]
fn setting_an_index_for_an_unknown_image_is_an_error() {
    let path = tmp("unknown.vectre");
    let _g = Guard(vec![path.clone()]);
    let project = Project::create(&path).unwrap();
    assert!(project.set_function_index(7, &sample_index()).is_err());
}

#[test]
fn a_user_seed_invalidates_the_index_and_undo_does_not_resurrect_it() {
    let path = tmp("seeds.vectre");
    let img = tmp("seeds.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index()).unwrap();
    assert!(project.function_index(id).unwrap().is_some());

    project.add_user_function(id, 0x3000).unwrap();
    assert!(project.function_index(id).unwrap().is_none(), "seed added → stale");

    // Индекс, посчитанный уже с seed'ом, живёт, пока seed'ы те же.
    project.set_function_index(id, &sample_index()).unwrap();
    assert!(project.function_index(id).unwrap().is_some());
    project.undo().unwrap();
    assert!(project.function_index(id).unwrap().is_none(), "undo removed the seed → stale");
}

#[test]
fn a_changed_file_on_disk_invalidates_the_index() {
    let path = tmp("changed.vectre");
    let img = tmp("changed.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index()).unwrap();

    // Другие байты и другой размер.
    write_mdmp(&img, b"\x01\x02\x03");
    assert!(project.function_index(id).unwrap().is_none());
}

#[test]
fn same_bytes_with_a_new_mtime_keep_the_index() {
    let path = tmp("touch.vectre");
    let img = tmp("touch.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index()).unwrap();

    std::thread::sleep(std::time::Duration::from_millis(20));
    write_mdmp(&img, b"\0\0");
    assert_eq!(project.function_index(id).unwrap(), Some(sample_index()));
}

#[test]
fn a_removed_image_takes_its_index_along() {
    let path = tmp("removed.vectre");
    let img = tmp("removed.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index()).unwrap();
    project.remove_image(id).unwrap();
    let again = project.add_image(&img, None).unwrap();
    assert_ne!(again, id, "ids are never reused");
    assert!(project.function_index(id).unwrap().is_none());
    assert!(project.function_index(again).unwrap().is_none());
}
