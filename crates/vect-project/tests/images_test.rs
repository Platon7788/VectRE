//! Образы в `.vectre`: путь, kind, pdb, sha256 переживают reopen.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use vect_project::{ImageKind, Project};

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

fn sha256_file(path: &Path) -> [u8; 32] {
    Sha256::digest(std::fs::read(path).unwrap()).into()
}

#[test]
fn added_image_survives_reopen() {
    let path = temp_vectre("reopen-image");
    let _g = Guard(&path);
    let exe = corpus_build("cond-x64-Od.exe");
    let pdb = corpus_build("cond-x64-Od.pdb");
    assert!(exe.is_file(), "{}", exe.display());
    assert!(pdb.is_file(), "{}", pdb.display());
    let expected_sha = sha256_file(&exe);
    // Stored paths are canonical (no `..`, no verbatim `\\?\` prefix).
    let exe = vect_project::canonical_path(&exe).unwrap();
    let pdb = vect_project::canonical_path(&pdb).unwrap();
    {
        let project = Project::create(&path).unwrap();
        project.add_image(&exe, Some(&pdb)).unwrap();
        let images = project.images().unwrap();
        assert_eq!(images.len(), 1, "{}", path.display());
        assert_eq!(images[0].path, exe);
        assert_eq!(images[0].kind, ImageKind::Pe);
        assert_eq!(images[0].pdb.as_deref(), Some(pdb.as_path()));
        assert_eq!(images[0].sha256, expected_sha);
    }
    let project = Project::open(&path).unwrap();
    let images = project.images().unwrap();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].path, exe);
    assert_eq!(images[0].kind, ImageKind::Pe);
    assert_eq!(images[0].pdb.as_deref(), Some(pdb.as_path()));
    assert_eq!(images[0].sha256, expected_sha);
}

#[test]
fn missing_image_path_is_an_error_not_a_wipe() {
    let path = temp_vectre("missing");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    let missing = path.with_extension("no-such.exe");
    let err = project.add_image(&missing, None).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("missing") || text.contains(&missing.display().to_string()), "{text}");
    assert!(project.images().unwrap().is_empty());

    let exe = corpus_build("cond-x64-Od.exe");
    project.add_image(&exe, None).unwrap();
    assert_eq!(project.images().unwrap().len(), 1);
    project.add_image(&missing, None).unwrap_err();
    assert_eq!(project.images().unwrap().len(), 1, "failed add must not wipe");

    let copy = path.with_extension("copy.exe");
    std::fs::copy(&exe, &copy).unwrap();
    let _gc = Guard(&copy);
    project.add_image(&copy, None).unwrap();
    std::fs::remove_file(&copy).unwrap();
    let listed = project.images().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().any(|i| i.path == copy), "lost path must stay in the project");
}

#[test]
fn minidump_kind_survives_reopen() {
    let path = temp_vectre("mdmp");
    let _g = Guard(&path);
    let dump = path.with_extension("dmp");
    std::fs::write(&dump, b"MDMP\x00\x00").unwrap();
    let _gd = Guard(&dump);
    {
        let project = Project::create(&path).unwrap();
        project.add_image(&dump, None).unwrap();
        assert_eq!(project.images().unwrap()[0].kind, ImageKind::Minidump);
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.images().unwrap()[0].kind, ImageKind::Minidump);
}
