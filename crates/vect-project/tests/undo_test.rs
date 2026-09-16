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

#[test]
fn undo_rename_restores_old_name() {
    let path = temp_vectre("undo");
    let _g = Guard(&path);
    {
        let project = Project::create(&path).unwrap();
        project.rename_function(0x140001000, "parse_header").unwrap();
        project.rename_function(0x140001000, "read_header").unwrap();
        assert_eq!(project.name_of(0x140001000).unwrap().as_deref(), Some("read_header"));
        project.undo().unwrap();
        assert_eq!(project.name_of(0x140001000).unwrap().as_deref(), Some("parse_header"));
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(0x140001000).unwrap().as_deref(), Some("parse_header"));
    project.undo().unwrap();
    assert_eq!(project.name_of(0x140001000).unwrap(), None);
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
