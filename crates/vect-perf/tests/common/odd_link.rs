//! Ссылка, которую правило путей не пропускает, без сети: цель записана от
//! корня диска (`\папка\файл`). Windows её открывает, и она на этом диске:
//! прочитал код файл через неё — сторожа на его месте нет.

use std::path::Path;

/// Положить в `link` такую ссылку на `to`. `false` — эта учётная запись ссылок
/// не создаёт и теста нет; в `VECTRE_GATES_STRICT=1` это отказ.
#[must_use]
pub fn odd_link(to: &Path, link: &Path) -> bool {
    let to = to.to_str().expect("a text path").trim_start_matches(r"\\?\");
    let (_, from_root) = to.split_at(2);
    let made = if Path::new(to).is_dir() {
        std::os::windows::fs::symlink_dir(from_root, link)
    } else {
        std::os::windows::fs::symlink_file(from_root, link)
    };
    if let Err(e) = made {
        let strict = std::env::var_os("VECTRE_GATES_STRICT").is_some_and(|v| v == "1");
        assert!(!strict, "this account does not create symbolic links: {e}");
        eprintln!("skipping: this account does not create symbolic links ({e})");
        return false;
    }
    assert!(std::fs::metadata(link).is_ok(), "Windows follows {}", link.display());
    true
}
