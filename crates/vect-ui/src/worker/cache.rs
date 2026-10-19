//! CAS-1: кэш производного анализа у GUI — где он ([`configure`] из
//! Настроек), включение у слота при открытии ([`enable`]), запись и
//! самопроверка в простое ([`idle`]) и статус вкладки для строки состояния
//! ([`note`]).
//!
//! Корень — `<каталог артефактов>\cache` (тот же у `vectre-mcp`); выключен в
//! Настройках или каталога нет — база как до CAS-1.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

use vect_db::{CacheState, CacheStatus, Database, ImageInput};

use super::Opened;

/// Где кэш и какой предел.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Config {
    /// Корень; `None` — кэш выключен.
    pub(crate) root: Option<PathBuf>,
    /// Предел размера, байт; `None` — min(10 ГБ, 5 % тома).
    pub(crate) cap: Option<u64>,
}

static CONFIG: RwLock<Config> = RwLock::new(Config { root: None, cap: None });
/// Статус кэша по пути слота (последний известный).
static NOTES: Mutex<Vec<(String, CacheStatus)>> = Mutex::new(Vec::new());

/// Настройки кэша процесса (App — при старте и после Настроек). Новые
/// слоты берут их при открытии; открытые — как открылись.
pub(crate) fn configure(c: Config) {
    *CONFIG.write().unwrap_or_else(PoisonError::into_inner) = c;
}

fn config() -> Config {
    CONFIG.read().unwrap_or_else(PoisonError::into_inner).clone()
}

fn record(path: &str, status: CacheStatus) {
    let mut notes = NOTES.lock().unwrap_or_else(PoisonError::into_inner);
    notes.retain(|(p, _)| p != path);
    notes.push((path.to_owned(), status));
}

/// Последний статус кэша образа `path` (строка состояния, ворота).
pub(crate) fn note(path: &str) -> Option<CacheStatus> {
    NOTES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, s)| s.clone())
}

/// Включить кэш у только что открытой базы (до клонов). `identity` —
/// тождество образца вкладки; нет — посчитать здесь
/// (`vect_project::hash_file`, как ключ хранилища образца).
pub(super) fn enable(db: &mut Database, img: ImageInput, path: &Path, identity: Option<[u8; 32]>) {
    let Config { root: Some(root), cap } = config() else { return };
    let shown = path.display().to_string();
    let identity = match identity {
        Some(id) => id,
        None => match vect_project::hash_file(path) {
            Ok(id) => id,
            Err(e) => {
                tracing::info!(target: "vect_cas", path = %shown, %e, "analysis cache off: no sample identity");
                return;
            }
        },
    };
    let cache = match vect_db::open_cache(&root, cap) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(target: "vect_cas", root = %root.display(), %e, "analysis cache unavailable");
            return;
        }
    };
    let state = vect_db::enable_cache(db, img, cache, identity);
    if state != CacheState::On {
        tracing::info!(target: "vect_cas", path = %shown, ?state, "analysis cache not serving");
    }
    record(&shown, vect_db::cache_status(db));
}

/// Простой слота (прогрев кончился, discovery кончилась): записать отданное
/// в запись, прогнать отложенные самопроверки, обновить статус.
pub(super) fn idle(slot: &Opened) {
    vect_db::flush_cache(&slot.db);
    let r = vect_db::run_deferred_checks(&slot.db, slot.img);
    if r.mismatches > 0 {
        tracing::warn!(target: "vect_cas", path = %slot.path, "analysis cache self-check mismatch");
    }
    record(&slot.path, vect_db::cache_status(&slot.db));
}
