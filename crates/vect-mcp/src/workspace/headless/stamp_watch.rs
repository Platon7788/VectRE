//! MCP-1 (остаток 7d): штамп `.vectre` не читается на каждый вызов.
//!
//! До MCP-1 каждое чтение имён (`functions`, `decompile`, …) звало
//! [`vect_project::FileMeta::of`] — открытие файла ради его id, ~0,3 мс на
//! вызов. Теперь каталог проекта под уведомлениями ФС (`notify`:
//! ReadDirectoryChangesW / inotify / FSEvents): пока о файле проекта не
//! пришло ни одного события и с последней сверки прошло меньше
//! [`FALLBACK`], кэш верен без похода к диску. Событие (запись UI, замена
//! файла переименованием) — «грязно», следующий вызов сверяет штамп, как
//! раньше. [`FALLBACK`] — страховка от потерянного события (переполнение
//! буфера ReadDirectoryChangesW, сетевой том): не дольше него кэш не живёт
//! без сверки. Наблюдатель не поднялся — сверка на каждый вызов, как раньше.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use notify::{RecommendedWatcher, RecursiveMode, Watcher};

/// Дольше этого кэш не верит молчанию наблюдателя.
pub(super) const FALLBACK: Duration = Duration::from_secs(2);

/// Наблюдатель одного `.vectre` (см. модуль).
pub(super) struct StampWatch {
    _watcher: RecommendedWatcher,
    dirty: Arc<AtomicBool>,
    checked: Mutex<Option<Instant>>,
}

fn same_name(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

impl StampWatch {
    /// Наблюдать каталог `path`; `None` — наблюдатель не поднялся.
    pub(super) fn start(path: &Path) -> Option<Arc<Self>> {
        let name = path.file_name()?.to_os_string();
        let dir: PathBuf = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let dirty = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&dirty);
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let hit = match res {
                // Без путей — «пересканируй» (переполнение): грязно.
                Ok(ev) => {
                    ev.paths.is_empty()
                        || ev
                            .paths
                            .iter()
                            .any(|p| p.file_name().is_some_and(|n| same_name(n, &name)))
                }
                Err(_) => true,
            };
            if hit {
                flag.store(true, Ordering::Release);
            }
        })
        .map_err(|e| tracing::debug!(%e, "project watcher"))
        .ok()?;
        watcher
            .watch(&dir, RecursiveMode::NonRecursive)
            .map_err(|e| tracing::debug!(%e, dir = %dir.display(), "project watcher"))
            .ok()?;
        Some(Arc::new(Self { _watcher: watcher, dirty, checked: Mutex::new(None) }))
    }

    /// О файле событий не было и сверка свежая — штамп читать не нужно.
    pub(super) fn quiet(&self) -> bool {
        !self.dirty.load(Ordering::Acquire)
            && self
                .checked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some_and(|t| t.elapsed() < FALLBACK)
    }

    /// Сейчас будет сверка штампа: события после этой точки снова
    /// «грязнят» (сброс — **до** чтения, не после).
    pub(super) fn arm(&self) {
        self.dirty.store(false, Ordering::Release);
        *self.checked.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    }

    /// Сверка не удалась — следующий вызов сверяет снова.
    pub(super) fn soil(&self) {
        self.dirty.store(true, Ordering::Release);
    }
}
