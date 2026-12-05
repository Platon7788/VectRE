//! Пустой `.vectre`: create, reopen, усечённый файл — ошибка, не паника.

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
fn a_created_vectre_can_be_reopened() {
    let path = temp_vectre("reopen");
    let _g = Guard(&path);
    {
        let _project = Project::create(&path).unwrap();
    }
    assert!(path.is_file(), "{}", path.display());
    let _project = Project::open(&path).unwrap();
}

#[test]
fn a_truncated_vectre_is_an_error_not_a_panic() {
    let path = temp_vectre("truncated");
    let _g = Guard(&path);
    {
        let _project = Project::create(&path).unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() > 16, "redb file too small to truncate: {}", bytes.len());
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    let len = std::fs::metadata(&path).unwrap().len();
    let err = match Project::open(&path) {
        Ok(_) => panic!("truncated .vectre opened"),
        Err(e) => e,
    };
    let text = err.to_string();
    assert!(text.contains("vectre"), "error must name vectre: {text}");
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        len,
        "open must not rewrite a truncated file"
    );

    let garbage = temp_vectre("garbage");
    let _g2 = Guard(&garbage);
    std::fs::write(&garbage, b"not a vectre").unwrap();
    assert!(Project::open(&garbage).is_err());
}

#[cfg(windows)]
#[path = "../../vect-perf/tests/common/odd_link.rs"]
mod odd_link;

/// Проект прислали вместе со ссылкой `<проект>.wait`: заявка ожидания не пишет
/// через неё, не удаляет её и не считает её чужой заявкой.
#[cfg(windows)]
#[test]
fn a_wait_marker_that_is_a_link_is_not_followed() {
    let dir = std::env::temp_dir().join(format!("vect-wait-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (project, victim) = (dir.join("p.vectre"), dir.join("victim.txt"));
    std::fs::write(&victim, "theirs").unwrap();
    let marker = vect_project::wait_marker_path(&project);
    if odd_link::odd_link(&victim, &marker) {
        let notice = vect_project::WaitNotice::announce(&project);
        notice.refresh();
        assert!(!vect_project::someone_waits(&project), "a fresh file behind a link");
        drop(notice);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "theirs");
        assert!(std::fs::symlink_metadata(&marker).unwrap().is_symlink(), "left alone");
        std::fs::remove_file(&marker).unwrap();
    }
    let notice = vect_project::WaitNotice::announce(&project);
    assert!(vect_project::someone_waits(&project), "an ordinary marker works");
    drop(notice);
    assert!(!marker.exists());
    std::fs::remove_dir_all(dir).unwrap();
}
