//! Каталог приложения VectRE (APPDIR-1) — одно правило на все хосты:
//! [`APP_DIR_ENV`] (`VECTRE_APP_DIR`), если задан и не пуст, иначе
//! `%LOCALAPPDATA%\VectRE`. Под ним — крошки сторожа (`crumbs\`), ключи
//! агентов (`mcp\credentials.json`), файл обнаружения GUI (`gui-host.json`),
//! каталог артефактов по умолчанию (`scratch\`).
//!
//! Правило раньше было списано в четыре места, и крошки его не знали: тест,
//! запускавший `vectre` с `VECTRE_APP_DIR`, всё равно читал и **удалял**
//! крошки пользователя из `%LOCALAPPDATA%\VectRE\crumbs` — печатал чужой
//! «прошлый запуск кончился посреди …» в свой stderr и съедал отчёт о
//! падении у владельца.
//!
//! Тесты, запускающие наши бинари, дают ребёнку свой каталог:
//! [`test_command`] или [`for_tests`] (`std::env::temp_dir()`, у нас — TMP
//! на D:).

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Переменная окружения каталога приложения (тесты, переносная установка).
pub const APP_DIR_ENV: &str = "VECTRE_APP_DIR";

/// Каталог приложения: [`APP_DIR_ENV`] или `%LOCALAPPDATA%\VectRE`; нет ни
/// того, ни другого — `None`.
#[must_use]
pub fn app_dir() -> Option<PathBuf> {
    resolve(std::env::var_os(APP_DIR_ENV), std::env::var_os("LOCALAPPDATA"))
}

fn resolve(over: Option<OsString>, local: Option<OsString>) -> Option<PathBuf> {
    match over.filter(|d| !d.is_empty()) {
        Some(dir) => Some(PathBuf::from(dir)),
        None => local.filter(|d| !d.is_empty()).map(|d| PathBuf::from(d).join("VectRE")),
    }
}

/// Тесты: новый пустой каталог приложения для одного запуска ребёнка —
/// `<temp>\vectre-test-app\<pid>-<n>`. Свой на каждый вызов: убитый тестом
/// ребёнок оставляет крошку, и соседний запуск не должен её увидеть.
/// Каталоги старше суток от прошлых прогонов убираются при первом вызове.
#[doc(hidden)]
#[must_use]
pub fn for_tests() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join("vectre-test-app");
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    if n == 0 {
        sweep_stale(&root);
    }
    let dir = root.join(format!("{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a test app dir under the temp dir");
    dir
}

/// Тесты: `Command` нашего бинаря со своим каталогом приложения
/// ([`for_tests`]) — крошки, ключи и файл GUI пользователя не видны.
#[doc(hidden)]
#[must_use]
pub fn test_command(bin: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut cmd = std::process::Command::new(bin);
    cmd.env(APP_DIR_ENV, for_tests());
    cmd
}

fn sweep_stale(root: &std::path::Path) {
    const DAY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
    let Ok(entries) = std::fs::read_dir(root) else { return };
    for e in entries.flatten() {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if old.is_some_and(|age| age > DAY) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_override_wins_and_an_empty_one_is_ignored() {
        let local = Some(OsString::from(r"X:\Local"));
        assert_eq!(resolve(Some(r"D:\app".into()), local.clone()), Some(PathBuf::from(r"D:\app")));
        assert_eq!(
            resolve(Some("".into()), local.clone()),
            Some(PathBuf::from(r"X:\Local\VectRE"))
        );
        assert_eq!(resolve(None, local), Some(PathBuf::from(r"X:\Local\VectRE")));
        assert_eq!(resolve(None, None), None);
        assert_eq!(resolve(Some("".into()), Some("".into())), None);
    }

    #[test]
    fn every_test_app_dir_is_new_and_empty() {
        let a = for_tests();
        let b = for_tests();
        assert_ne!(a, b);
        assert!(a.is_dir() && b.is_dir());
        assert!(a.starts_with(std::env::temp_dir()));
        let _ = std::fs::remove_dir_all(a);
        let _ = std::fs::remove_dir_all(b);
    }
}
