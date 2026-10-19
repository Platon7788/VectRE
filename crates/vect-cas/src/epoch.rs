//! Каталог одной эпохи образа: сегменты продуктов, буфер записи, уплотнение.
//!
//! Процесс видит сегменты, лежавшие в каталоге при открытии, и свои; чужие
//! новые — на промахе, если каталог изменился (не чаще [`RELOAD_EVERY`]).
//! Пишет каждый процесс свои файлы; ни один файл после `rename` не
//! меняется. Уплотнение — под `compact.lock`: новый сегмент, старые — в
//! `trash/` (открытые дескрипторы читателей читают дальше).

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::segment::{self, Header, OpenFailure, Segment, Stored, Tag};
use crate::{Counters, Lookup, now_nanos};

/// Сегментов одного продукта больше — уплотнение в один.
pub const COMPACT_OVER: usize = 16;
/// Буфер записи больше — сброс в сегмент сразу.
const FLUSH_AT: usize = 8 << 20;
/// Буфер старше — сброс на следующей записи (процесс, убитый без
/// закрытия, теряет не больше этого).
const FLUSH_AFTER: Duration = Duration::from_secs(15);
/// Чужие сегменты — не чаще.
const RELOAD_EVERY: Duration = Duration::from_secs(2);
/// Замок уплотнения старше — брошен упавшим процессом.
const LOCK_STALE: Duration = Duration::from_secs(600);
/// Метку «открыто» обновлять не чаще.
const HEARTBEAT: Duration = Duration::from_secs(60);

type Product = (Tag, u32);

#[derive(Default)]
struct Pending {
    values: HashMap<Product, Vec<(u64, Stored)>>,
    cost_ms: HashMap<Product, u64>,
    bytes: usize,
    /// Первая запись, ещё не сброшенная в сегмент.
    since: Option<Instant>,
}

/// Каталог эпохи (см. модуль). Делится между клонами базы одного образа.
pub struct EpochStore {
    dir: PathBuf,
    epoch: [u8; 32],
    segments: RwLock<HashMap<Product, Vec<Arc<Segment>>>>,
    loaded: Mutex<HashSet<PathBuf>>,
    pending: Mutex<Pending>,
    /// Ключи, отданные в запись этим процессом (без повторных записей).
    written: Mutex<HashSet<(Product, u64)>>,
    flush_lock: Mutex<()>,
    last_reload: Mutex<(Instant, Option<SystemTime>)>,
    heartbeat: Mutex<Instant>,
    disabled: AtomicBool,
    seq: AtomicU64,
    counters: Arc<Counters>,
    space: Arc<dyn Fn() -> bool + Send + Sync>,
    keep: HashMap<Tag, usize>,
}

impl std::fmt::Debug for EpochStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochStore").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl EpochStore {
    pub(crate) fn open(
        dir: PathBuf,
        epoch: [u8; 32],
        counters: Arc<Counters>,
        space: Arc<dyn Fn() -> bool + Send + Sync>,
        keep: HashMap<Tag, usize>,
    ) -> io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let store = Self {
            dir,
            epoch,
            segments: RwLock::default(),
            loaded: Mutex::default(),
            pending: Mutex::default(),
            written: Mutex::default(),
            flush_lock: Mutex::new(()),
            last_reload: Mutex::new((Instant::now(), None)),
            heartbeat: Mutex::new(Instant::now()),
            disabled: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            counters,
            space,
            keep,
        };
        let _ = std::fs::write(store.open_mark(), b"");
        store.reload();
        Ok(store)
    }

    /// Каталог эпохи.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn open_mark(&self) -> PathBuf {
        self.dir.join(format!("open-{}", std::process::id()))
    }

    /// Подхватить сегменты каталога, которых ещё нет в памяти.
    fn reload(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        let mut fresh = Vec::new();
        {
            let loaded = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "vseg") && !loaded.contains(&p) {
                    fresh.push(p);
                }
            }
        }
        fresh.sort();
        for p in fresh {
            self.load(&p);
        }
        let mtime = std::fs::metadata(&self.dir).and_then(|m| m.modified()).ok();
        *self.last_reload.lock().unwrap_or_else(PoisonError::into_inner) = (Instant::now(), mtime);
    }

    fn load(&self, path: &Path) {
        self.loaded.lock().unwrap_or_else(PoisonError::into_inner).insert(path.to_path_buf());
        match Segment::open(path) {
            Ok(s) if s.header.epoch == self.epoch => {
                let key = (s.header.tag, s.header.version);
                self.segments
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(key)
                    .or_default()
                    .push(Arc::new(s));
            }
            Ok(_) => self.quarantine(path, "a segment of another epoch"),
            Err(OpenFailure::Corrupt(why)) => self.quarantine(path, why),
            // Файл ушёл (чужое уплотнение) или занят — не порча.
            Err(OpenFailure::Io(e)) => {
                tracing::debug!(path = %path.display(), %e, "segment not read")
            }
        }
    }

    fn quarantine(&self, path: &Path, why: &str) {
        self.counters.corrupt.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(target: "vect_cas", path = %path.display(), why, "cache segment quarantined");
        let q = self.dir.join("quarantine");
        let _ = std::fs::create_dir_all(&q);
        if let Some(name) = path.file_name() {
            let _ = std::fs::rename(path, q.join(name));
        }
    }

    /// Выключить эпоху до конца сеанса: самопроверка разошлась — все её
    /// сегменты в карантин.
    pub fn quarantine_all(&self, why: &str) {
        self.disabled.store(true, Ordering::Relaxed);
        let segs =
            std::mem::take(&mut *self.segments.write().unwrap_or_else(PoisonError::into_inner));
        drop(segs);
        let paths: Vec<PathBuf> =
            self.loaded.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect();
        for p in paths {
            if p.exists() {
                self.quarantine(&p, why);
            }
        }
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).values.clear();
    }

    /// Эпоха выключена ([`Self::quarantine_all`]).
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    fn lookup(&self, product: Product, key: u64) -> Lookup {
        let segs = self.segments.read().unwrap_or_else(PoisonError::into_inner);
        let Some(list) = segs.get(&product) else { return Lookup::Miss };
        // Новые сегменты — в конце; значения в любом из них равны.
        for s in list.iter().rev() {
            let Some(e) = s.find(key) else { continue };
            match s.value(e) {
                Ok(v) => return Lookup::Hit(v),
                Err(None) => return Lookup::Corrupt,
                Err(Some(err)) => {
                    tracing::debug!(%err, "cache value not read");
                    return Lookup::Miss;
                }
            }
        }
        Lookup::Miss
    }

    /// Значение продукта `tag` версии `version` по ключу `key`.
    pub fn get(&self, tag: Tag, version: u32, key: u64) -> Lookup {
        if self.is_disabled() {
            return Lookup::Miss;
        }
        let product = (tag, version);
        let mut found = self.lookup(product, key);
        if matches!(found, Lookup::Miss) && self.reload_due() {
            self.reload();
            found = self.lookup(product, key);
        }
        match &found {
            Lookup::Hit(_) => self.counters.hits.fetch_add(1, Ordering::Relaxed),
            Lookup::Miss => self.counters.misses.fetch_add(1, Ordering::Relaxed),
            Lookup::Corrupt => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                self.drop_segment_with(product, key);
                0
            }
        };
        found
    }

    /// Сегмент со значением, не прошедшим сумму, — в карантин целиком.
    fn drop_segment_with(&self, product: Product, key: u64) {
        let bad: Vec<Arc<Segment>> = {
            let mut segs = self.segments.write().unwrap_or_else(PoisonError::into_inner);
            let Some(list) = segs.get_mut(&product) else { return };
            let (bad, good): (Vec<_>, Vec<_>) = list
                .drain(..)
                .partition(|s| s.find(key).is_some_and(|e| matches!(s.value(e), Err(None))));
            *list = good;
            bad
        };
        for s in bad {
            self.quarantine(&s.path, "a value sum");
        }
    }

    fn reload_due(&self) -> bool {
        let mut last = self.last_reload.lock().unwrap_or_else(PoisonError::into_inner);
        if last.0.elapsed() < RELOAD_EVERY {
            return false;
        }
        let mtime = std::fs::metadata(&self.dir).and_then(|m| m.modified()).ok();
        if mtime == last.1 {
            last.0 = Instant::now();
            return false;
        }
        true
    }

    /// Есть ли значение (в сегментах или отдано в запись этим процессом).
    #[must_use]
    pub fn contains(&self, tag: Tag, version: u32, key: u64) -> bool {
        let product = (tag, version);
        if self.written.lock().unwrap_or_else(PoisonError::into_inner).contains(&(product, key)) {
            return true;
        }
        self.segments
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&product)
            .is_some_and(|l| l.iter().any(|s| s.find(key).is_some()))
    }

    /// Отдать значение в запись (буфер; сегмент — на [`Self::flush`] или
    /// когда буфер вырос). `cost` — сколько стоил пересчёт (вытеснение).
    pub fn put(&self, tag: Tag, version: u32, key: u64, value: &[u8], cost: Duration) {
        if self.is_disabled() {
            return;
        }
        let product = (tag, version);
        if !self.written.lock().unwrap_or_else(PoisonError::into_inner).insert((product, key)) {
            return;
        }
        let Some(stored) = Stored::of(value) else { return };
        let flush = {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            p.bytes += stored.len();
            p.values.entry(product).or_default().push((key, stored));
            *p.cost_ms.entry(product).or_default() += cost.as_millis() as u64;
            let since = *p.since.get_or_insert_with(Instant::now);
            p.bytes >= FLUSH_AT || since.elapsed() >= FLUSH_AFTER
        };
        self.counters.puts.fetch_add(1, Ordering::Relaxed);
        if flush && let Err(e) = self.flush() {
            tracing::warn!(target: "vect_cas", %e, "cache flush failed");
        }
    }

    /// Попадание в продукт с пределом записей (декомпиляции, LRU): значение
    /// переписывается в новый сегмент — уплотнение оставит его среди
    /// последних. Раз за сеанс на ключ.
    pub fn touch(&self, tag: Tag, version: u32, key: u64) {
        let product = (tag, version);
        if self.is_disabled()
            || !self.keep.contains_key(&tag)
            || !self.written.lock().unwrap_or_else(PoisonError::into_inner).insert((product, key))
        {
            return;
        }
        let stored = {
            let segs = self.segments.read().unwrap_or_else(PoisonError::into_inner);
            segs.get(&product).and_then(|l| {
                l.iter().rev().find_map(|s| s.find(key).and_then(|e| s.stored(e).ok()))
            })
        };
        if let Some(stored) = stored {
            let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            p.bytes += stored.len();
            p.values.entry(product).or_default().push((key, stored));
        }
    }

    /// Записать буфер сегментами (по одному на продукт). Мало места —
    /// буфер отбрасывается (кэш — не источник истины).
    pub fn flush(&self) -> io::Result<usize> {
        let _one = self.flush_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let taken =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner));
        if taken.values.is_empty() {
            return Ok(0);
        }
        if !(self.space)() {
            self.counters.refused.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }
        let mut written = 0;
        let mut products: Vec<Product> = taken.values.keys().copied().collect();
        products.sort();
        let mut values = taken.values;
        for product in products {
            let mut list = values.remove(&product).unwrap_or_default();
            let head = Header {
                tag: product.0,
                version: product.1,
                count: 0,
                epoch: self.epoch,
                cost_ms: taken.cost_ms.get(&product).copied().unwrap_or(0),
            };
            let path = self.segment_path(product.0);
            let bytes = segment::write(&path, head, &mut list)?;
            self.counters.bytes_written.fetch_add(bytes, Ordering::Relaxed);
            self.load(&path);
            written += 1;
            self.maybe_compact(product);
        }
        self.beat();
        Ok(written)
    }

    fn segment_path(&self, tag: Tag) -> PathBuf {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.dir.join(format!(
            "{}-{}-{:x}-{seq}.vseg",
            segment::tag_name(&tag),
            std::process::id(),
            now_nanos()
        ))
    }

    fn beat(&self) {
        let mut last = self.heartbeat.lock().unwrap_or_else(PoisonError::into_inner);
        if last.elapsed() >= HEARTBEAT {
            let _ = std::fs::write(self.open_mark(), b"");
            *last = Instant::now();
        }
    }

    /// Больше [`COMPACT_OVER`] сегментов продукта — в один (под замком
    /// каталога; занят — в следующий раз).
    fn maybe_compact(&self, product: Product) {
        let count = self
            .segments
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&product)
            .map_or(0, Vec::len);
        if count <= COMPACT_OVER {
            return;
        }
        let lock = self.dir.join("compact.lock");
        if lock
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > LOCK_STALE)
        {
            let _ = std::fs::remove_file(&lock);
        }
        if std::fs::OpenOptions::new().write(true).create_new(true).open(&lock).is_err() {
            return;
        }
        if let Err(e) = self.compact(product) {
            tracing::warn!(target: "vect_cas", %e, "cache compaction failed");
        }
        let _ = std::fs::remove_file(&lock);
    }

    fn compact(&self, product: Product) -> io::Result<()> {
        self.reload();
        let old: Vec<Arc<Segment>> = self
            .segments
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&product)
            .cloned()
            .unwrap_or_default();
        let keep = self.keep.get(&product.0).copied();
        let mut seen = HashSet::new();
        let mut merged: Vec<(u64, Stored)> = Vec::new();
        let mut cost = 0u64;
        // Новые сегменты первыми: у продукта с пределом (декомпиляции)
        // остаются последние записанные.
        for s in old.iter().rev() {
            cost = cost.saturating_add(s.header.cost_ms);
            for key in s.keys().collect::<Vec<_>>() {
                if keep.is_some_and(|n| merged.len() >= n) {
                    break;
                }
                if !seen.insert(key) {
                    continue;
                }
                if let Some(e) = s.find(key)
                    && let Ok(stored) = s.stored(e)
                {
                    merged.push((key, stored));
                }
            }
        }
        let path = self.segment_path(product.0);
        let head = Header {
            tag: product.0,
            version: product.1,
            count: 0,
            epoch: self.epoch,
            cost_ms: cost,
        };
        segment::write(&path, head, &mut merged)?;
        let new = Arc::new(Segment::open(&path).map_err(|e| match e {
            OpenFailure::Io(e) => e,
            OpenFailure::Corrupt(why) => io::Error::other(why),
        })?);
        let trash = self.dir.join("trash");
        std::fs::create_dir_all(&trash)?;
        for s in &old {
            if let Some(name) = s.path.file_name() {
                let _ = std::fs::rename(&s.path, trash.join(name));
            }
        }
        self.segments.write().unwrap_or_else(PoisonError::into_inner).insert(product, vec![new]);
        self.loaded.lock().unwrap_or_else(PoisonError::into_inner).insert(path);
        crate::space::sweep_epoch(&self.dir);
        Ok(())
    }

    /// Сегментов продукта в памяти (тесты, статус).
    #[must_use]
    pub fn segment_count(&self, tag: Tag, version: u32) -> usize {
        self.segments
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(tag, version))
            .map_or(0, Vec::len)
    }
}

impl Drop for EpochStore {
    fn drop(&mut self) {
        if let Err(e) = self.flush() {
            tracing::warn!(target: "vect_cas", %e, "cache flush on close failed");
        }
        let _ = std::fs::remove_file(self.open_mark());
    }
}
