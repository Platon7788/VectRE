//! NOMIGR-R3 #4: путь записи проекта и канонический путь образа — одно
//! сравнение для UI и `vectre-mcp` ([`vect_project::same_image_path`]):
//! путь, записанный не байт в байт так, как его сегодня даёт
//! `canonicalize`, — тот же образ; сеть, устройство и чужой файл — нет.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::{ImageKind, PreparedImage, Project, canonical_path, same_image_path};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Каталог с проектом и образом `sub/x.dmp`: каталог, канонический путь
/// образа.
fn fixture(tag: &str) -> (Dir, PathBuf) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vect-same-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("x.dmp"), b"MDMP\x00\x00").unwrap();
    let canon = canonical_path(&dir.join("sub").join("x.dmp")).unwrap();
    (Dir(dir), canon)
}

/// Путь записи `stored`, каким его вернёт [`Project::images`].
fn record_path(dir: &Path, stored: &Path) -> PathBuf {
    let project = dir.join("p.vectre");
    let p = Project::create(&project).unwrap();
    p.add_prepared(&PreparedImage::known(stored, ImageKind::Minidump, [1; 32]).unwrap()).unwrap();
    let path = p.images().unwrap().remove(0).path;
    drop(p);
    std::fs::remove_file(&project).unwrap();
    path
}

#[test]
fn a_relative_record_path_is_the_same_image() {
    let (dir, canon) = fixture("relative");
    let stored = record_path(&dir.0, Path::new("./sub/../sub/x.dmp"));
    assert!(same_image_path(&stored, &canon), "{}", stored.display());
}

#[cfg(windows)]
#[test]
fn a_case_only_difference_is_the_same_image() {
    let (_dir, canon) = fixture("case");
    let upper = PathBuf::from(canon.to_string_lossy().to_uppercase());
    assert_ne!(upper, canon);
    assert!(same_image_path(&upper, &canon), "{}", upper.display());
    let verbatim = PathBuf::from(format!(r"\\?\{}", canon.display()));
    assert!(same_image_path(&verbatim, &canon), "{}", verbatim.display());
}

/// Файла по пути записи нет — сравнение по тексту (`\\?\`; на
/// Windows — без регистра); другой файл — не тот же.
#[test]
fn a_missing_or_other_path_is_compared_by_text() {
    let (dir, canon) = fixture("text");
    let gone = dir.0.join("sub").join("gone.dmp");
    let key = canon.parent().unwrap().join("gone.dmp");
    assert!(same_image_path(&gone, &key), "{}", gone.display());
    if cfg!(windows) {
        let upper = PathBuf::from(gone.to_string_lossy().to_uppercase());
        assert!(same_image_path(&upper, &key), "{}", upper.display());
    }
    std::fs::write(dir.0.join("sub").join("y.dmp"), b"MDMP\x00\x01").unwrap();
    assert!(!same_image_path(&dir.0.join("sub").join("y.dmp"), &canon));
    assert!(!same_image_path(&key, &canon));
}

#[test]
fn a_path_that_is_not_plain_and_local_is_never_the_same() {
    let (dir, key) = fixture("odd");
    // Windows открывает эти пути как тот же файл: сверка на диске нашла бы его.
    let nt = PathBuf::from(format!(r"\??\{}", key.display()));
    let climbs = dir.0.join("sub").join("..").join("sub").join("x.dmp");
    for odd in [nt, climbs] {
        assert_eq!(std::fs::read(&odd).unwrap(), std::fs::read(&key).unwrap());
        assert!(!same_image_path(&odd, &key), "{}", odd.display());
    }
    assert!(same_image_path(&key, &key));
}
