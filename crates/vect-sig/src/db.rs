//! Чтение базы: сегменты манифеста открыты, в памяти — заголовки и индексы
//! блоков; запись и блок индекса — позиционным чтением по запросу. Много
//! читателей в разных процессах без замков; битый сегмент — предупреждение,
//! остальные отвечают.

use std::path::{Path, PathBuf};

use vect_cas::SegmentFile;
use vect_perf::recorded_path::is_own_file;

use crate::build::{TAG, name_hash};
use crate::codec::Reader;
use crate::manifest::{Manifest, ManifestSegment};
use crate::record::{Body, Family, Record};
use crate::table::{
    self, PackInfo, RECORD_FORMAT, RECORDS_PER_BLOCK, SegmentMeta, T_FID_FULL, T_FID_SPECIFIC,
    T_META, T_NAME, T_RECORDS, T_REL_INFERIOR, T_REL_SUPERIOR,
};

/// Ошибка базы.
#[derive(Debug, thiserror::Error)]
pub enum SigDbError {
    #[error("sigdb {0}: {1}")]
    Io(PathBuf, std::io::Error),
    /// Сегмент не сходится с собой или с манифестом.
    #[error("sigdb segment {0}: {1}")]
    Corrupt(String, String),
}

/// Почему сегмент манифеста не открыт.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentWarning {
    pub file: String,
    pub why: String,
}

/// Открытый сегмент.
#[derive(Debug)]
pub struct Segment {
    file: SegmentFile,
    pub entry: ManifestSegment,
    pub meta: SegmentMeta,
    pub packs: Vec<PackInfo>,
}

/// Запись в базе: сегмент и номер записи в нём.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hit {
    pub segment: u32,
    pub ordinal: u32,
}

/// Что искать.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query<'a> {
    /// Mangled имя (или алиас) ровно.
    Name(&'a str),
    /// Ghidra FID full hash.
    FidFull(u64),
    /// Ghidra FID specific hash.
    FidSpecific(u64),
}

/// Вид связи FID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    Superior,
    Inferior,
}

/// Найденная запись.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub hit: Hit,
    pub record: Record,
}

/// База сигнатур.
#[derive(Debug)]
pub struct SigDb {
    dir: PathBuf,
    generation: u64,
    segments: Vec<Segment>,
    warnings: Vec<SegmentWarning>,
    failures: std::sync::Mutex<Vec<SegmentWarning>>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Segment {
    fn open(dir: &Path, entry: &ManifestSegment) -> Result<Self, String> {
        let path = dir.join(&entry.file);
        if !is_own_file(&path) {
            return Err("not a file of this folder".into());
        }
        let len = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?.len();
        if len != entry.bytes {
            return Err(format!("{len} bytes, {} in manifest", entry.bytes));
        }
        let file = SegmentFile::open(&path).map_err(|e| e.to_string())?;
        let h = file.header();
        if h.tag != TAG {
            return Err("not a VSIG segment".into());
        }
        if h.version != RECORD_FORMAT {
            return Err(format!("record format {}, this build reads {RECORD_FORMAT}", h.version));
        }
        if hex(&h.epoch) != entry.epoch {
            return Err("epoch differs from the manifest".into());
        }
        let meta_bytes =
            file.get(table::key(T_META, 0)).map_err(|e| e.to_string())?.ok_or("no segment meta")?;
        let meta = SegmentMeta::decode(&meta_bytes).map_err(|e| e.to_string())?;
        let packs = (0..u64::from(meta.packs))
            .map(|i| {
                let b = file
                    .get(table::key(T_META, 1 + i))
                    .map_err(|e| e.to_string())?
                    .ok_or("missing pack entry")?;
                PackInfo::decode(&b).map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        if meta.records != entry.records || meta.family.name() != entry.family {
            return Err("meta differs from the manifest".into());
        }
        Ok(Self { file, entry: entry.clone(), meta, packs })
    }

    fn corrupt(&self, why: impl std::fmt::Display) -> SigDbError {
        SigDbError::Corrupt(self.entry.file.clone(), why.to_string())
    }

    fn raw_block(&self, block: u32) -> Result<Vec<u8>, SigDbError> {
        self.file
            .get(table::key(T_RECORDS, u64::from(block)))
            .map_err(|e| self.corrupt(e))?
            .ok_or_else(|| self.corrupt("missing record block"))
    }

    fn decode(&self, bytes: &[u8]) -> Result<Record, SigDbError> {
        let mut r = Reader::new(bytes);
        let rec = Record::read(&mut r).map_err(|e| self.corrupt(e))?;
        if !r.is_empty() {
            return Err(self.corrupt("record longer than its slot"));
        }
        if rec.pack >= self.meta.packs {
            return Err(self.corrupt("record of an unknown pack"));
        }
        Ok(rec)
    }

    /// Запись номер `ordinal`.
    ///
    /// # Errors
    /// Ввод-вывод, порча блока.
    pub fn record(&self, ordinal: u32) -> Result<Record, SigDbError> {
        Ok(self.records_of(&[ordinal])?.pop().expect("one ordinal, one record").1)
    }

    /// Все записи блока `block` (обход сегмента: проверка, уплотнение).
    ///
    /// # Errors
    /// Ввод-вывод, порча блока.
    pub fn block(&self, block: u32) -> Result<Vec<Record>, SigDbError> {
        let raw = self.raw_block(block)?;
        let b = table::Block::parse(&raw).map_err(|e| self.corrupt(e))?;
        (0..b.len()).map(|i| self.decode(b.get(i).expect("an index below len"))).collect()
    }

    /// Записи номеров `ordinals` (по возрастанию): каждый блок читается один
    /// раз, разбираются только нужные записи.
    ///
    /// # Errors
    /// Ввод-вывод, порча блока, номер за концом.
    pub fn records_of(&self, ordinals: &[u32]) -> Result<Vec<(u32, Record)>, SigDbError> {
        let mut out = Vec::with_capacity(ordinals.len());
        let mut i = 0;
        while i < ordinals.len() {
            if ordinals[i] >= self.meta.records {
                return Err(self.corrupt(format!("ordinal {} past the records", ordinals[i])));
            }
            let block = ordinals[i] / RECORDS_PER_BLOCK;
            let raw = self.raw_block(block)?;
            let b = table::Block::parse(&raw).map_err(|e| self.corrupt(e))?;
            while i < ordinals.len() && ordinals[i] / RECORDS_PER_BLOCK == block {
                let o = ordinals[i];
                let bytes = b
                    .get((o % RECORDS_PER_BLOCK) as usize)
                    .ok_or_else(|| self.corrupt(format!("ordinal {o} past its block")))?;
                out.push((o, self.decode(bytes)?));
                i += 1;
            }
        }
        Ok(out)
    }

    /// Блоков записей.
    #[must_use]
    pub fn blocks(&self) -> u32 {
        self.meta.records.div_ceil(RECORDS_PER_BLOCK)
    }

    fn ordinals(&self, t: u8, h: u64) -> Result<Vec<u32>, SigDbError> {
        let lo = table::key(t, 0);
        match self.file.floor(lo, table::fence(t, h)).map_err(|e| self.corrupt(e))? {
            None => Ok(Vec::new()),
            Some((_, block)) => table::pairs_of(&block, h).map_err(|e| self.corrupt(e)),
        }
    }

    /// Есть ли ключ связи `key` вида `kind`.
    ///
    /// # Errors
    /// Ввод-вывод, порча блока.
    pub fn has_relation(&self, kind: Relation, key: u64) -> Result<bool, SigDbError> {
        let t = match kind {
            Relation::Superior => T_REL_SUPERIOR,
            Relation::Inferior => T_REL_INFERIOR,
        };
        match self
            .file
            .floor(table::key(t, 0), table::fence(t, key))
            .map_err(|e| self.corrupt(e))?
        {
            None => Ok(false),
            Some((_, block)) => table::set_has(&block, key).map_err(|e| self.corrupt(e)),
        }
    }

    /// Все пары индекса `t` по порядку блоков (проверка базы).
    pub(crate) fn table_pairs(&self, t: u8) -> Result<Vec<(u64, u32)>, SigDbError> {
        let keys: Vec<u64> =
            self.file.keys_in(table::key(t, 0)..=table::key(t, u64::MAX)).collect();
        let mut out = Vec::new();
        for k in keys {
            let b = self.file.get(k).map_err(|e| self.corrupt(e))?.unwrap_or_default();
            let pairs = table::all_pairs(&b).map_err(|e| self.corrupt(e))?;
            if pairs.first().is_none_or(|p| table::fence(t, p.0) != k) {
                return Err(self.corrupt("index block under another fence"));
            }
            out.extend(pairs);
        }
        Ok(out)
    }

    /// Все ключи связей вида `kind` (уплотнение).
    pub(crate) fn relation_keys(&self, kind: Relation) -> Result<Vec<u64>, SigDbError> {
        let t = match kind {
            Relation::Superior => T_REL_SUPERIOR,
            Relation::Inferior => T_REL_INFERIOR,
        };
        let mut out = Vec::new();
        let keys: Vec<u64> =
            self.file.keys_in(table::key(t, 0)..=table::key(t, u64::MAX)).collect();
        for k in keys {
            let b = self.file.get(k).map_err(|e| self.corrupt(e))?.unwrap_or_default();
            out.extend(table::set_keys(&b).map_err(|e| self.corrupt(e))?);
        }
        Ok(out)
    }
}

impl SigDb {
    /// Открыть базу в `dir` (нет манифеста — пустая база).
    ///
    /// # Errors
    /// Манифест не читается.
    pub fn open(dir: &Path) -> Result<Self, SigDbError> {
        let manifest = Manifest::read(dir).map_err(|e| SigDbError::Io(dir.to_path_buf(), e))?;
        Self::load(dir, manifest)
    }

    /// Открыть сегменты `m`. Писатель мог опубликовать новое поколение и
    /// удалить старые файлы между чтением манифеста и открытием сегментов:
    /// тогда предупреждение — не порча, читаем новое поколение.
    fn load(dir: &Path, mut m: Manifest) -> Result<Self, SigDbError> {
        for _ in 0..16 {
            let db = Self::from_manifest(dir, &m);
            if db.warnings.is_empty() {
                return Ok(db);
            }
            let now = Manifest::read(dir).map_err(|e| SigDbError::Io(dir.to_path_buf(), e))?;
            if now.generation == m.generation {
                return Ok(db);
            }
            m = now;
        }
        Ok(Self::from_manifest(dir, &m))
    }

    fn from_manifest(dir: &Path, m: &Manifest) -> Self {
        let mut segments = Vec::new();
        let mut warnings = Vec::new();
        for entry in &m.segments {
            match Segment::open(dir, entry) {
                Ok(s) => segments.push(s),
                Err(why) => {
                    tracing::warn!(file = %entry.file, %why, "sigdb segment skipped");
                    warnings.push(SegmentWarning { file: entry.file.clone(), why });
                }
            }
        }
        Self {
            dir: dir.to_path_buf(),
            generation: m.generation,
            segments,
            warnings,
            failures: std::sync::Mutex::default(),
        }
    }

    /// Перечитать, если поколение сменилось; ответ — перечитано ли.
    ///
    /// # Errors
    /// Манифест не читается (база остаётся прежней).
    pub fn refresh(&mut self) -> Result<bool, SigDbError> {
        let m = Manifest::read(&self.dir).map_err(|e| SigDbError::Io(self.dir.clone(), e))?;
        if m.generation == self.generation {
            return Ok(false);
        }
        *self = Self::load(&self.dir.clone(), m)?;
        Ok(true)
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    #[must_use]
    pub fn warnings(&self) -> &[SegmentWarning] {
        &self.warnings
    }

    /// Записей во всех открытых сегментах.
    #[must_use]
    pub fn records(&self) -> u64 {
        self.segments.iter().map(|s| u64::from(s.meta.records)).sum()
    }

    /// Запись `hit`.
    ///
    /// # Errors
    /// Нет сегмента, ввод-вывод, порча.
    pub fn record(&self, hit: Hit) -> Result<Record, SigDbError> {
        self.segment(hit)?.record(hit.ordinal)
    }

    /// Пакет записи `rec` сегмента `hit`.
    #[must_use]
    pub fn pack(&self, hit: Hit, rec: &Record) -> Option<&PackInfo> {
        self.segments.get(hit.segment as usize)?.packs.get(rec.pack as usize)
    }

    fn segment(&self, hit: Hit) -> Result<&Segment, SigDbError> {
        self.segments.get(hit.segment as usize).ok_or_else(|| {
            SigDbError::Corrupt(String::new(), format!("no segment {}", hit.segment))
        })
    }

    /// Сбои чтения сегментов после открытия (порча значения, ввод-вывод):
    /// такой сегмент в ответе пропущен, ответ остальных — полный.
    #[must_use]
    pub fn read_failures(&self) -> Vec<SegmentWarning> {
        self.failures.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn failed(&self, s: &Segment, e: &SigDbError) {
        tracing::warn!(file = %s.entry.file, error = %e, "sigdb segment read failed, skipped");
        let mut f = self.failures.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if f.len() < 64 {
            f.push(SegmentWarning { file: s.entry.file.clone(), why: e.to_string() });
        }
    }

    /// Записи по запросу `q` в сегментах архитектуры `arch` (`None` — во
    /// всех), по сегментам и номерам. Сегмент, который не прочитался,
    /// пропущен целиком ([`SigDb::read_failures`]) — неполный ответ от него
    /// не отдаётся.
    #[must_use]
    pub fn find(&self, arch: Option<&str>, q: Query<'_>) -> Vec<Found> {
        let mut out = Vec::new();
        for (i, s) in self.segments.iter().enumerate() {
            if arch.is_some_and(|a| a != s.meta.arch) {
                continue;
            }
            if !matches!(q, Query::Name(_)) && s.meta.family != Family::GhidraFid {
                continue;
            }
            match s.find(q) {
                Ok(found) => out.extend(found.into_iter().map(|(ordinal, record)| Found {
                    hit: Hit { segment: i as u32, ordinal },
                    record,
                })),
                Err(e) => self.failed(s, &e),
            }
        }
        out
    }

    /// Записи по индексу запроса `q` без чтения самих записей: сколько
    /// кандидатов и где (сопоставлению — до разбора; общий хэш FID может
    /// быть у тысяч записей).
    #[must_use]
    pub fn hits(&self, arch: Option<&str>, q: Query<'_>) -> Vec<Hit> {
        let mut out = Vec::new();
        for (i, s) in self.segments.iter().enumerate() {
            if arch.is_some_and(|a| a != s.meta.arch) {
                continue;
            }
            match s.hits(q) {
                Ok(o) => {
                    out.extend(o.into_iter().map(|ordinal| Hit { segment: i as u32, ordinal }))
                }
                Err(e) => self.failed(s, &e),
            }
        }
        out
    }

    /// Записи `hits` (по сегментам и номерам; непрочитанный сегмент —
    /// пропущен, как у [`SigDb::find`]).
    #[must_use]
    pub fn records_at(&self, hits: &[Hit]) -> Vec<Found> {
        let mut sorted = hits.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut out = Vec::with_capacity(sorted.len());
        for group in sorted.chunk_by(|a, b| a.segment == b.segment) {
            let Some(s) = self.segments.get(group[0].segment as usize) else { continue };
            let ords: Vec<u32> = group.iter().map(|h| h.ordinal).collect();
            match s.records_of(&ords) {
                Ok(recs) => out.extend(recs.into_iter().map(|(ordinal, record)| Found {
                    hit: Hit { segment: group[0].segment, ordinal },
                    record,
                })),
                Err(e) => self.failed(s, &e),
            }
        }
        out
    }

    /// Есть ли ключ связи FID в сегментах `arch` (непрочитанный сегмент —
    /// пропущен, как у [`SigDb::find`]).
    #[must_use]
    pub fn has_relation(&self, arch: Option<&str>, kind: Relation, key: u64) -> bool {
        self.segments
            .iter()
            .filter(|s| s.meta.family == Family::GhidraFid && arch.is_none_or(|a| a == s.meta.arch))
            .any(|s| {
                s.has_relation(kind, key).unwrap_or_else(|e| {
                    self.failed(s, &e);
                    false
                })
            })
    }
}

impl Segment {
    /// Номера записей по индексу запроса `q` — без чтения записей (по имени
    /// возможна коллизия xxh3-64; [`Segment::find`] её отсеивает).
    ///
    /// # Errors
    /// Ввод-вывод, порча блока индекса.
    pub fn hits(&self, q: Query<'_>) -> Result<Vec<u32>, SigDbError> {
        let (t, h) = match q {
            Query::Name(n) => (T_NAME, name_hash(n)),
            Query::FidFull(h) => (T_FID_FULL, h),
            Query::FidSpecific(h) => (T_FID_SPECIFIC, h),
        };
        if t != T_NAME && self.meta.family != Family::GhidraFid {
            return Ok(Vec::new());
        }
        self.ordinals(t, h)
    }

    /// Записи сегмента по запросу `q`: номер и запись.
    ///
    /// # Errors
    /// Ввод-вывод, порча (в том числе индекс указывает на чужую запись).
    pub fn find(&self, q: Query<'_>) -> Result<Vec<(u32, Record)>, SigDbError> {
        let mut out = Vec::new();
        for (ordinal, record) in self.records_of(&self.hits(q)?)? {
            let ok = match (q, &record.body) {
                (Query::Name(n), _) => record.names().any(|x| x == n),
                (Query::FidFull(h), Body::GhidraFid { full_hash, .. }) => *full_hash == h,
                (Query::FidSpecific(h), Body::GhidraFid { specific_hash, .. }) => {
                    *specific_hash == h
                }
                _ => false,
            };
            match (ok, q) {
                (true, _) => out.push((ordinal, record)),
                // Хэш имени совпал, имя — нет: коллизия xxh3, не порча.
                (false, Query::Name(_)) => {}
                (false, _) => return Err(self.corrupt("index points at another record")),
            }
        }
        Ok(out)
    }
}
