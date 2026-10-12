//! Каталог приложения VectRE — **одно правило на все хосты** (GUI,
//! `vectre`, `vectre-mcp`) и все файлы установки: настройки GUI
//! (`VectRE.app`), реестр свободных образцов (`VectRE.samples.json`),
//! `locations.txt`, крошки сторожа (`crumbs\`), ключи агентов
//! (`mcp\credentials.json`), файл обнаружения GUI (`gui-host.json`), журналы
//! (`logs\`), каталог артефактов по умолчанию (`scratch\`).
//!
//! Порядок ([`resolved`]):
//! 1. [`APP_DIR_ENV`] (`VECTRE_APP_DIR`), если задан и не пуст;
//! 2. папка исполняемого файла — **переносная установка**, — если в неё можно
//!    писать и она не под `Program Files` / `Windows` ([`exe_dir_usable`]);
//!    хосты из одной папки так видят одни файлы;
//! 3. `%LOCALAPPDATA%\VectRE` — последнее средство (установка, куда писать
//!    нельзя).
//!
//! APPDIR (2026-10-12): до него настройки GUI шли рядом с exe, а
//! `locations.txt`, крошки и ключи — всегда в `%LOCALAPPDATA%\VectRE` (два
//! разных правила), то есть на C: у переносной установки на D:. Старое
//! содержимое переезжает один раз ([`migrate_legacy`]).
//!
//! APPDIR-1: тесты, запускающие наши бинари, дают ребёнку свой каталог:
//! [`test_command`] или [`for_tests`] (`std::env::temp_dir()`, у нас — TMP
//! на D:).

mod migrate;

pub use migrate::{Migration, last_migration, migrate, migrate_legacy};

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Переменная окружения каталога приложения (тесты, своя раскладка).
pub const APP_DIR_ENV: &str = "VECTRE_APP_DIR";

/// Откуда взят каталог приложения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// [`APP_DIR_ENV`].
    Env,
    /// Папка исполняемого файла (переносная установка).
    ExeDir,
    /// `%LOCALAPPDATA%\VectRE`.
    LocalAppData,
}

impl Origin {
    /// Слово для людей и `server_info` (не переводится).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Env => APP_DIR_ENV,
            Self::ExeDir => "next to the executable (portable)",
            Self::LocalAppData => {
                "%LOCALAPPDATA%\\VectRE (the executable's folder is not writable)"
            }
        }
    }
}

/// Разрешённый каталог приложения и откуда он.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDir {
    pub path: PathBuf,
    pub origin: Origin,
}

/// Каталог приложения ([`resolved`]); нет ни одного кандидата — `None`.
#[must_use]
pub fn app_dir() -> Option<PathBuf> {
    resolved().map(|d| d.path)
}

/// Каталог приложения и откуда он: [`APP_DIR_ENV`] → папка exe → LocalAppData.
#[must_use]
pub fn resolved() -> Option<AppDir> {
    resolve(std::env::var_os(APP_DIR_ENV), portable_exe_dir(), std::env::var_os("LOCALAPPDATA"))
}

/// Прежний (до APPDIR) каталог: `%LOCALAPPDATA%\VectRE`.
#[must_use]
pub fn legacy_dir() -> Option<PathBuf> {
    local_dir(std::env::var_os("LOCALAPPDATA"))
}

fn local_dir(local: Option<OsString>) -> Option<PathBuf> {
    local.filter(|d| !d.is_empty()).map(|d| PathBuf::from(d).join("VectRE"))
}

fn resolve(
    over: Option<OsString>,
    exe_dir: Option<PathBuf>,
    local: Option<OsString>,
) -> Option<AppDir> {
    if let Some(dir) = over.filter(|d| !d.is_empty()) {
        return Some(AppDir { path: PathBuf::from(dir), origin: Origin::Env });
    }
    if let Some(path) = exe_dir {
        return Some(AppDir { path, origin: Origin::ExeDir });
    }
    local_dir(local).map(|path| AppDir { path, origin: Origin::LocalAppData })
}

/// Папка exe, если она годится каталогом приложения; решение одно на
/// процесс (папка exe не меняется, проба записи — файл на диске).
fn portable_exe_dir() -> Option<PathBuf> {
    static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
    CELL.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?.to_path_buf();
        exe_dir_usable(&dir, &system_roots()).then_some(dir)
    })
    .clone()
}

/// Каталоги, куда переносная установка не пишет даже с правами
/// администратора: `Program Files` (обе), `Windows`.
fn system_roots() -> Vec<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot", "windir"]
        .iter()
        .filter_map(std::env::var_os)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Годится ли `dir` (папка exe) каталогом приложения: не под одним из
/// `system` и запись в него проходит (пробный файл создаётся и удаляется).
#[must_use]
pub fn exe_dir_usable(dir: &Path, system: &[PathBuf]) -> bool {
    !system.iter().any(|root| is_under(dir, root)) && writable(dir)
}

/// `dir` — это `root` или под ним (без учёта регистра, как в Windows).
pub(crate) fn is_under(dir: &Path, root: &Path) -> bool {
    let (d, r) = (norm(dir), norm(root));
    !r.is_empty() && (d == r || d.strip_prefix(&r).is_some_and(|rest| rest.starts_with('\\')))
}

fn norm(p: &Path) -> String {
    let mut s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    while s.ends_with('\\') {
        s.pop();
    }
    s
}

fn writable(dir: &Path) -> bool {
    static N: AtomicU64 = AtomicU64::new(0);
    let probe = dir.join(format!(
        ".vectre-write-probe-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let ok = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok();
    if ok {
        let _ = std::fs::remove_file(&probe);
    }
    ok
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

fn sweep_stale(root: &Path) {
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
    fn the_override_wins_then_the_exe_dir_then_local_app_data() {
        let local = Some(OsString::from(r"X:\Local"));
        let exe = Some(PathBuf::from(r"D:\Tools\VectRE"));
        let at = |over: Option<&str>, exe: Option<PathBuf>, local: Option<OsString>| {
            resolve(over.map(OsString::from), exe, local).map(|d| (d.path, d.origin))
        };
        assert_eq!(
            at(Some(r"E:\app"), exe.clone(), local.clone()),
            Some((PathBuf::from(r"E:\app"), Origin::Env))
        );
        assert_eq!(
            at(Some(""), exe.clone(), local.clone()),
            Some((PathBuf::from(r"D:\Tools\VectRE"), Origin::ExeDir)),
            "an empty override is ignored"
        );
        assert_eq!(
            at(None, None, local.clone()),
            Some((PathBuf::from(r"X:\Local\VectRE"), Origin::LocalAppData))
        );
        assert_eq!(at(None, None, None), None);
        assert_eq!(at(Some(""), None, Some("".into())), None);
    }

    #[test]
    fn a_writable_exe_dir_is_portable_unless_under_a_system_root() {
        let dir = for_tests();
        assert!(exe_dir_usable(&dir, &[]), "a writable dir is portable");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the write probe is removed");
        let parent = dir.parent().unwrap().to_path_buf();
        assert!(!exe_dir_usable(&dir, std::slice::from_ref(&parent)), "under Program Files");
        let upper = PathBuf::from(parent.display().to_string().to_uppercase() + "\\");
        assert!(!exe_dir_usable(&dir, &[upper]), "case and a trailing separator do not matter");
        assert!(!exe_dir_usable(&dir.join("absent"), &[]), "an unwritable dir is not portable");
        assert!(!is_under(Path::new(r"C:\Program Files2\x"), Path::new(r"C:\Program Files")));
        assert!(is_under(Path::new(r"c:/program files/VectRE"), Path::new(r"C:\Program Files")));
        let _ = std::fs::remove_dir_all(dir);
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
