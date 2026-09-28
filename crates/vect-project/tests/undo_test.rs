//! Undo по журналу `ops`: inverse последней rename, пустой журнал — ошибка.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::Project;

fn temp_vectre(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vect-project-{}-{n}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

fn write_mdmp(path: &Path) {
    std::fs::write(path, b"MDMP\x00\x00").unwrap();
}

#[test]
fn undo_rename_restores_old_name() {
    let path = temp_vectre("undo");
    let _g = Guard(&path);
    let img = path.with_extension("img.dmp");
    write_mdmp(&img);
    let _gi = Guard(&img);
    {
        let project = Project::create(&path).unwrap();
        assert_eq!(project.add_image(&img, None).unwrap(), 1);
        project.rename_function(1, 0x140001000, "parse_header").unwrap();
        project.rename_function(1, 0x140001000, "read_header").unwrap();
        assert_eq!(project.name_of(1, 0x140001000).unwrap().as_deref(), Some("read_header"));
        project.undo().unwrap();
        assert_eq!(project.name_of(1, 0x140001000).unwrap().as_deref(), Some("parse_header"));
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(1, 0x140001000).unwrap().as_deref(), Some("parse_header"));
    project.undo().unwrap();
    assert_eq!(project.name_of(1, 0x140001000).unwrap(), None);
}

#[test]
fn undo_rename_on_one_image_leaves_the_other() {
    let path = temp_vectre("undo-two");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    let b = path.with_extension("b.dmp");
    write_mdmp(&a);
    write_mdmp(&b);
    let _ga = Guard(&a);
    let _gb = Guard(&b);
    let project = Project::create(&path).unwrap();
    let id_a = project.add_image(&a, None).unwrap();
    let id_b = project.add_image(&b, None).unwrap();
    let rva = 0x1000;
    project.rename_function(id_a, rva, "alpha").unwrap();
    project.rename_function(id_b, rva, "beta").unwrap();
    project.undo().unwrap();
    assert_eq!(project.name_of(id_a, rva).unwrap().as_deref(), Some("alpha"));
    assert_eq!(project.name_of(id_b, rva).unwrap(), None);
}

#[test]
fn undo_empty_log_is_an_error_not_a_panic() {
    let path = temp_vectre("undo-empty");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    let err = project.undo().unwrap_err();
    let text = err.to_string();
    assert!(text.contains("undo") || text.contains("empty"), "{text}");
}
