//! Кэш производного анализа по содержимому (CAS-1, дизайн 2026-10-05 §9).
//!
//! **Кэш никогда не источник истины**: ответ с кэшем равен ответу без него
//! байт в байт, любое сомнение — промах. Здесь только хранение: байты
//! значений по `(эпоха, продукт, версия, ключ)`. Что такое эпоха и что лежит
//! в значении, решает `vect-db`.
//!
//! Раскладка: `<корень>/v1/<id[0..2]>/<id>/<эпоха[0..16]>/` — сегменты
//! продуктов (`<тег>-<pid>-<время>-<n>.vseg`, модуль [`segment`]),
//! `quarantine/`, `trash/`, метки `open-<pid>`, `gdsf`; `<корень>/repro/` —
//! связки воспроизведения самопроверки. Корень — `<каталог артефактов>\cache`
//! (`vect_perf::locations::cache_dir`), общий у GUI и `vectre-mcp`.

#![forbid(unsafe_code)]

mod epoch;
pub mod segment;
pub mod space;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use epoch::{COMPACT_OVER, EpochStore};
pub use segment::{Header, SegmentError, SegmentFile, SegmentWriter, Tag, tag, tag_name};
pub use space::Evicted;

/// Наносекунды с начала эпохи Unix (имена файлов, без часов в значениях).
#[must_use]
pub fn now_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

/// Ответ поиска значения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Hit(Vec<u8>),
    Miss,
    /// Значение было, но сумма не сошлась: сегмент в карантине, промах.
    Corrupt,
}

/// Счётчики процесса по корню.
#[derive(Debug, Default)]
pub struct Counters {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub puts: AtomicU64,
    pub corrupt: AtomicU64,
    /// Сбросов, отвергнутых нехваткой места.
    pub refused: AtomicU64,
    pub bytes_written: AtomicU64,
}

/// Снимок счётчиков.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub hits: u64,
    pub misses: u64,
    pub puts: u64,
    pub corrupt: u64,
    pub refused: u64,
    pub bytes_written: u64,
}

impl Counters {
    #[must_use]
    pub fn snapshot(&self) -> Stats {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Stats {
            hits: l(&self.hits),
            misses: l(&self.misses),
            puts: l(&self.puts),
            corrupt: l(&self.corrupt),
            refused: l(&self.refused),
            bytes_written: l(&self.bytes_written),
        }
    }
}

/// Пределы кэша.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Предел размера кэша, байт; `None` — min(10 ГБ, 5 % тома).
    pub cap: Option<u64>,
    /// Записей продукта, у которого предел (декомпиляции — 4096 последних).
    pub keep: &'static [(Tag, usize)],
}

/// Кэш под одним корнем — один на процесс и корень ([`Cache::open`]).
pub struct Cache {
    root: PathBuf,
    v1: PathBuf,
    cap: u64,
    keep: HashMap<Tag, usize>,
    counters: Arc<Counters>,
    epochs: Mutex<HashMap<[u8; 32], Weak<EpochStore>>>,
    last_evict: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("root", &self.root)
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

/// Не вытеснять чаще.
const EVICT_EVERY: Duration = Duration::from_secs(60);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Cache {
    /// Открыть (создать) кэш под `root`.
    ///
    /// # Errors
    /// Каталог не создаётся.
    pub fn open(root: &Path, limits: Limits) -> io::Result<Arc<Self>> {
        let v1 = root.join("v1");
        std::fs::create_dir_all(&v1)?;
        let total = vect_perf::disk_space(root).map(|d| d.total);
        let cap = limits.cap.unwrap_or_else(|| space::default_cap(total));
        Ok(Arc::new(Self {
            root: root.to_path_buf(),
            v1,
            cap,
            keep: limits.keep.iter().copied().collect(),
            counters: Arc::default(),
            epochs: Mutex::default(),
            last_evict: Mutex::new(None),
        }))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Предел размера, байт.
    #[must_use]
    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Счётчики процесса.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.counters.snapshot()
    }

    /// Хватает ли места на томе для записи.
    #[must_use]
    pub fn has_room(&self) -> bool {
        space::room(&self.root)
    }

    /// Каталог эпохи `epoch` образца `identity` (один на процесс: повторный
    /// вызов отдаёт тот же, пока он жив).
    ///
    /// # Errors
    /// Каталог не создаётся.
    pub fn epoch(
        self: &Arc<Self>,
        identity: &[u8; 32],
        epoch: &[u8; 32],
    ) -> io::Result<Arc<EpochStore>> {
        let mut map = self.epochs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(live) = map.get(epoch).and_then(Weak::upgrade) {
            return Ok(live);
        }
        let id = hex(identity);
        let dir = self.v1.join(&id[..2]).join(&id).join(hex(&epoch[..16]));
        let root = self.root.clone();
        let store = Arc::new(EpochStore::open(
            dir.clone(),
            *epoch,
            Arc::clone(&self.counters),
            Arc::new(move || space::room(&root)),
            self.keep.clone(),
        )?);
        space::write_inflation(&dir.join("gdsf"), space::inflation(&self.v1));
        space::sweep_epoch(&dir);
        map.insert(*epoch, Arc::downgrade(&store));
        Ok(store)
    }

    /// Вытеснить, если кэш больше предела (не чаще раза в минуту).
    pub fn evict_if_due(&self) -> Option<Evicted> {
        {
            let mut last = self.last_evict.lock().unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|t| t.elapsed() < EVICT_EVERY) {
                return None;
            }
            *last = Some(Instant::now());
        }
        Some(space::evict(&self.v1, self.cap))
    }

    /// Вытеснить сейчас (тесты, команда пользователя).
    pub fn evict_now(&self) -> Evicted {
        space::evict(&self.v1, self.cap)
    }

    /// Байт под корнем (статус).
    #[must_use]
    pub fn bytes(&self) -> u64 {
        space::epochs(&self.v1).iter().map(|e| e.bytes).sum()
    }

    /// Связка воспроизведения расхождения самопроверки:
    /// `<корень>/repro/<время>-<продукт>-<ключ>/` с `info.txt` и обоими
    /// значениями. Ответ — каталог связки.
    pub fn write_repro(
        &self,
        product: &str,
        key: u64,
        info: &str,
        cached: &[u8],
        fresh: &[u8],
    ) -> Option<PathBuf> {
        let secs = now_nanos() / 1_000_000_000;
        let dir = self.root.join("repro").join(format!("{secs}-{product}-{key:x}"));
        std::fs::create_dir_all(&dir).ok()?;
        std::fs::write(dir.join("info.txt"), info).ok()?;
        std::fs::write(dir.join("cached.bin"), cached).ok()?;
        std::fs::write(dir.join("fresh.bin"), fresh).ok()?;
        Some(dir)
    }
}

#[cfg(test)]
mod tests;
