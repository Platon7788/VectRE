//! remove_image drops the row and overlay; reopen stays clean.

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

fn corpus_build(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name)
}

#[test]
fn remove_image_drops_row_and_survives_reopen() {
    let path = temp_vectre("remove");
    let _g = Guard(&path);
    let exe = corpus_build("cond-x64-Od.exe");
    assert!(exe.is_file(), "{}", exe.display());
    let id = {
        let project = Project::create(&path).unwrap();
        let id = project.add_image(&exe, None).unwrap();
        project.rename_function(id, 0x1000, "tmp_name").unwrap();
        assert_eq!(project.images().unwrap().len(), 1);
        assert_eq!(project.name_of(id, 0x1000).unwrap().as_deref(), Some("tmp_name"));
        project.remove_image(id).unwrap();
        assert!(project.images().unwrap().is_empty());
        assert_eq!(project.name_of(id, 0x1000).unwrap(), None);
        id
    };
    let project = Project::open(&path).unwrap();
    assert!(project.images().unwrap().is_empty());
    assert_eq!(project.name_of(id, 0x1000).unwrap(), None);
}

#[test]
fn remove_missing_image_id_is_an_error() {
    let path = temp_vectre("remove-missing");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    let err = project.remove_image(42).unwrap_err().to_string();
    assert!(err.contains("42"), "{err}");
}
