//! Overlay имён функций: `rename_function` переживает reopen.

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
fn rename_survives_reopen() {
    let path = temp_vectre("rename");
    let _g = Guard(&path);
    {
        let project = Project::create(&path).unwrap();
        assert_eq!(project.name_of(0x140001000).unwrap(), None);
        project.rename_function(0x140001000, "parse_header").unwrap();
        assert_eq!(project.name_of(0x140001000).unwrap().as_deref(), Some("parse_header"));
        assert_eq!(project.name_of(0x140001001).unwrap(), None);
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(0x140001000).unwrap().as_deref(), Some("parse_header"));
    assert_eq!(project.name_of(0x140001001).unwrap(), None);
}
