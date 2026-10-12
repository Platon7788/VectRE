//! APPDIR: однократный переезд прежнего каталога приложения
//! (`%LOCALAPPDATA%\VectRE`, до APPDIR — всегда) в разрешённый
//! ([`super::resolved`]), когда тот — папка исполняемого файла.
//!
//! Переезжает всё содержимое (`locations.txt`, `crumbs\`,
//! `mcp\credentials.json`, `scratch\` с хранилищами образцов, если каталог
//! артефактов был по умолчанию), кроме `gui-host.json` — адреса GUI,
//! живущего только пока GUI запущен (новый GUI пишет свой на новом месте).
//! Данные не теряются: файл, который уже есть на новом месте, остаётся тем,
//! что новее; другой — рядом как `<имя>.bak` (`.bak2`, …); одинаковые по
//! содержимому — один. Каталог артефактов в `locations.txt`, лежавший под
//! старым каталогом, перенаправляется под новый. Опустевший старый каталог
//! удаляется.
//!
//! Явный [`super::APP_DIR_ENV`] не переезжает никогда: тест со своим
//! каталогом не должен утащить данные пользователя; папка тестовых бинарей
//! cargo (`…\deps`) — тоже.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::{Origin, legacy_dir, resolved};

/// Что сделал переезд.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Migration {
    /// Откуда.
    pub from: PathBuf,
    /// Куда.
    pub to: PathBuf,
    /// Перенесено файлов.
    pub moved: usize,
    /// Конфликты: (оставленный новее — на своём имени, другой — `.bak`).
    pub kept_both: Vec<(PathBuf, PathBuf)>,
    /// Каталог артефактов перенаправлен: (было, стало).
    pub artifacts_rebased: Option<(PathBuf, PathBuf)>,
    /// Что перенести не удалось (данные остались на старом месте).
    pub errors: Vec<String>,
}

impl Migration {
    /// Переезд что-то сделал или пытался.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.moved == 0 && self.kept_both.is_empty() && self.errors.is_empty()
    }

    /// Строки для журнала / stderr хоста (английские, как прочие строки
    /// сторожа).
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "app dir moved: {} file(s) from {} to {} (the app dir is now next to the executable)",
            self.moved,
            self.from.display(),
            self.to.display()
        )];
        for (kept, bak) in &self.kept_both {
            out.push(format!(
                "app dir move: both copies kept — the newer at {}, the other at {}",
                kept.display(),
                bak.display()
            ));
        }
        if let Some((old, new)) = &self.artifacts_rebased {
            out.push(format!(
                "app dir move: artifacts dir {} → {} (locations.txt)",
                old.display(),
                new.display()
            ));
        }
        for e in &self.errors {
            out.push(format!("app dir move: {e} (left in place)"));
        }
        out
    }
}

static LAST: OnceLock<Option<Migration>> = OnceLock::new();

/// Переезд этого процесса ([`migrate_legacy`]), если он что-то сделал.
#[must_use]
pub fn last_migration() -> Option<&'static Migration> {
    LAST.get().and_then(Option::as_ref)
}

/// Переезд `%LOCALAPPDATA%\VectRE` в каталог приложения — только если тот —
/// папка exe и старый каталог есть. Повторный вызов в процессе — ответ
/// первого. `None` — делать нечего.
pub fn migrate_legacy() -> Option<&'static Migration> {
    LAST.get_or_init(|| {
        let app = resolved()?;
        if app.origin != Origin::ExeDir || is_test_harness_dir(&app.path) {
            return None;
        }
        let legacy = legacy_dir()?;
        if !legacy.is_dir() || super::norm(&legacy) == super::norm(&app.path) {
            return None;
        }
        let m = migrate(&legacy, &app.path);
        for line in m.lines().iter().filter(|_| !m.is_empty()) {
            tracing::info!("{line}");
        }
        (!m.is_empty()).then_some(m)
    })
    .as_ref()
}

/// Папка тестовых бинарей cargo (`target\<профиль>\deps`): модульный тест
/// без `VECTRE_APP_DIR` не должен утащить данные пользователя к себе.
fn is_test_harness_dir(dir: &Path) -> bool {
    dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("deps"))
}

/// Перенести содержимое каталога `from` в `to` (правила — в шапке модуля).
/// Два хоста, стартующие разом, переезжают по очереди (замок в `to`).
#[must_use]
pub fn migrate(from: &Path, to: &Path) -> Migration {
    let mut m =
        Migration { from: from.to_path_buf(), to: to.to_path_buf(), ..Migration::default() };
    if let Err(e) = std::fs::create_dir_all(to) {
        m.errors.push(format!("cannot create {}: {e}", to.display()));
        return m;
    }
    let lock_path = to.join(".migrate.lock");
    let lock =
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path);
    let lock = match lock {
        Ok(f) => f.lock().map(|()| f),
        Err(e) => Err(e),
    };
    if let Err(e) = &lock {
        m.errors.push(format!("cannot lock {}: {e}", lock_path.display()));
        return m;
    }
    if from.is_dir() {
        move_tree(from, from, to, &mut m);
        let file = to.join(crate::locations::LOCATIONS_FILE);
        match crate::locations::rebase_artifacts_dir(&file, from, to) {
            Ok(rebased @ Some(_)) => m.artifacts_rebased = rebased,
            Ok(None) => {}
            Err(e) => m.errors.push(format!("{}: {e}", file.display())),
        }
        let _ = std::fs::remove_dir(from);
    }
    drop(lock);
    let _ = std::fs::remove_file(&lock_path);
    m
}

fn move_tree(root: &Path, dir: &Path, to: &Path, m: &mut Migration) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            m.errors.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let src = entry.path();
        let Ok(rel) = src.strip_prefix(root) else { continue };
        let dest = to.join(rel);
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            move_tree(root, &src, to, m);
            let _ = std::fs::remove_dir(&src);
        } else if rel == Path::new("gui-host.json") || rel == Path::new(".migrate.lock") {
            let _ = std::fs::remove_file(&src);
        } else {
            move_file_once(&src, &dest, m);
        }
    }
}

fn move_file_once(src: &Path, dest: &Path, m: &mut Migration) {
    if let Some(parent) = dest.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        m.errors.push(format!("cannot create {}: {e}", parent.display()));
        return;
    }
    if !dest.exists() {
        match move_file(src, dest) {
            Ok(()) => m.moved += 1,
            Err(e) => m.errors.push(format!("{} → {}: {e}", src.display(), dest.display())),
        }
        return;
    }
    if same_bytes(src, dest) {
        if std::fs::remove_file(src).is_ok() {
            m.moved += 1;
        }
        return;
    }
    let bak = free_bak(dest);
    let src_newer = modified(src) > modified(dest);
    let done = if src_newer {
        std::fs::rename(dest, &bak).and_then(|()| move_file(src, dest))
    } else {
        move_file(src, &bak)
    };
    match done {
        Ok(()) => {
            m.moved += 1;
            m.kept_both.push((dest.to_path_buf(), bak));
        }
        Err(e) => m.errors.push(format!("{} → {}: {e}", src.display(), dest.display())),
    }
}

/// Переименование; другой том — копия и удаление источника (источник не
/// удалён — копия всё равно есть, данные целы).
fn move_file(src: &Path, dest: &Path) -> std::io::Result<()> {
    if std::fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    std::fs::copy(src, dest)?;
    std::fs::remove_file(src)
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    let len = |p: &Path| std::fs::metadata(p).map(|m| m.len()).ok();
    if len(a).is_none() || len(a) != len(b) {
        return false;
    }
    match (std::fs::read(a), std::fs::read(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn modified(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// `<dest>.bak`, `<dest>.bak2`, … — первое свободное имя.
fn free_bak(dest: &Path) -> PathBuf {
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    (1..)
        .map(|n| {
            let suffix = if n == 1 { ".bak".to_owned() } else { format!(".bak{n}") };
            dest.with_file_name(format!("{name}{suffix}"))
        })
        .find(|p| !p.exists())
        .expect("an unbounded range finds a free name")
}

#[cfg(test)]
mod tests;
