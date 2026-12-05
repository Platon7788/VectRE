//! Писатель базы: импорт пакетов корпуса, уплотнение, проверка. Все — под
//! замком писателя ([`WriterLock`]); база видит результат одним `rename`
//! манифеста (новое поколение).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vect_perf::recorded_path::{is_own_dir, is_own_file};

use crate::build::{Builder, Built, name_hash};
use crate::db::{Relation, SigDb, SigDbError};
use crate::manifest::{Manifest, ManifestPack, ManifestSegment, WriterLock};
use crate::pack::{Pack, PackError, PackRelations};
use crate::record::{Body, Family, Record};
use crate::table::{RECORD_FORMAT, T_FID_FULL, T_FID_SPECIFIC, T_NAME};

/// Ошибка писателя.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("sigdb {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error(transparent)]
    Db(#[from] SigDbError),
}

/// Что импортировать.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Все цели; без флага — только `binfmt` = `pe` и `arch` ∈ {x86, x64}.
    pub all_targets: bool,
    /// Только эти семейства (пусто — все).
    pub families: Vec<Family>,
    /// Собрать базу заново: прежние сегменты уходят из манифеста.
    pub rebuild: bool,
    /// Пакетов, читаемых параллельно.
    pub threads: usize,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self { all_targets: false, families: Vec::new(), rebuild: false, threads: 4 }
    }
}

/// Итог импорта.
#[derive(Debug, Clone, Default)]
pub struct ImportReport {
    pub seen: usize,
    pub off_target: usize,
    pub already: usize,
    pub imported: usize,
    pub records: u64,
    /// Отвергнутые пакеты: каталог и причина.
    pub refused: Vec<(PathBuf, String)>,
    pub segments: Vec<ManifestSegment>,
    pub generation: u64,
    pub elapsed: Duration,
}

/// Подходит ли цель пакета базе по умолчанию (PE x86/x64).
#[must_use]
pub fn default_target(binfmt: &str, arch: &str) -> bool {
    binfmt == "pe" && matches!(arch, "x86" | "x64")
}

/// Каталоги пакетов под `root`: сам пакет, `packs/` корпуса или каталог
/// семейств; по семейству, затем по `pack_id`.
#[must_use]
pub fn pack_dirs(root: &Path) -> Vec<PathBuf> {
    if is_own_file(&root.join("manifest.json")) {
        return vec![root.to_path_buf()];
    }
    let base =
        if is_own_dir(&root.join("packs")) { root.join("packs") } else { root.to_path_buf() };
    let sorted = |d: &Path| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| is_own_dir(p))
            .collect();
        v.sort();
        v
    };
    sorted(&base)
        .iter()
        .flat_map(|fam| sorted(fam))
        .filter(|p| is_own_file(&p.join("manifest.json")))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn entry(file: String, b: &Built) -> ManifestSegment {
    ManifestSegment {
        file,
        family: b.meta.family.name().to_owned(),
        arch: b.meta.arch.clone(),
        endian: b.meta.endian.clone(),
        bits: b.meta.bits,
        records: b.meta.records,
        bytes: b.bytes,
        epoch: hex(&b.epoch),
        format_ver: RECORD_FORMAT,
        norm_ver: b.meta.norm_ver,
        priority: b.packs.iter().map(|p| p.priority).max().unwrap_or(0),
        redistributable: b.packs.iter().all(|p| p.redistributable),
        packs: b
            .packs
            .iter()
            .map(|p| ManifestPack { id: p.id.clone(), sha256: p.sha256.clone() })
            .collect(),
    }
}

/// Сегменты, которых нет в манифесте, — недопубликованное прошлым
/// писателем (под замком — ничьё).
fn sweep_orphans(dir: &Path, m: &Manifest) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if p.extension().is_some_and(|x| x == "vsig") && !m.lists(&name) {
            let _ = std::fs::remove_file(p);
        }
    }
}

type GroupKey = (String, String, String, u32);

fn group_of(f: Family, arch: &str, endian: &str, bits: u32) -> GroupKey {
    (arch.to_owned(), f.name().to_owned(), endian.to_owned(), bits)
}

/// Прочитать пакеты `chunk` параллельно (порядок ответа — порядок пакетов).
fn read_chunk(chunk: &[Pack]) -> Vec<Result<(Vec<Record>, PackRelations), PackError>> {
    std::thread::scope(|s| {
        let handles: Vec<_> =
            chunk.iter().map(|p| s.spawn(move || Ok((p.records(0)?, p.relations()?)))).collect();
        handles.into_iter().map(|h| h.join().expect("a pack reader thread")).collect()
    })
}

/// Импортировать пакеты из `corpus` в базу `db`.
///
/// # Errors
/// Замок, ввод-вывод базы. Дефект пакета — не ошибка: пакет в
/// [`ImportReport::refused`].
pub fn import(db: &Path, corpus: &Path, opts: &ImportOptions) -> Result<ImportReport, ImportError> {
    let t0 = Instant::now();
    let io = |e| ImportError::Io(db.to_path_buf(), e);
    let lock = WriterLock::acquire(db).map_err(io)?;
    let prev = Manifest::read(db).map_err(io)?;
    sweep_orphans(db, &prev);
    let base = if opts.rebuild { Manifest::default() } else { prev.clone() };
    let have: HashMap<&str, &str> = base
        .segments
        .iter()
        .flat_map(|s| s.packs.iter().map(|p| (p.id.as_str(), p.sha256.as_str())))
        .collect();
    let mut report = ImportReport::default();
    let mut groups: BTreeMap<GroupKey, Vec<Pack>> = BTreeMap::new();
    for dir in pack_dirs(corpus) {
        report.seen += 1;
        let pack = match Pack::open(&dir) {
            Ok(p) => p,
            Err(e) => {
                report.refused.push((dir, e.to_string()));
                continue;
            }
        };
        let i = &pack.info;
        if !opts.all_targets && !default_target(&i.binfmt, &i.arch)
            || !opts.families.is_empty() && !opts.families.contains(&i.family)
        {
            report.off_target += 1;
            continue;
        }
        match have.get(i.id.as_str()) {
            Some(sha) if sha.eq_ignore_ascii_case(&i.sha256) => {
                report.already += 1;
                continue;
            }
            Some(_) => {
                report.refused.push((dir, "changed since its import (import --rebuild)".into()));
                continue;
            }
            None => {}
        }
        groups.entry(group_of(i.family, &i.arch, &i.endian, i.bits)).or_default().push(pack);
    }
    let generation = prev.next_generation().map_err(io)?;
    let mut next = base;
    for (n, ((arch, family, endian, bits), packs)) in groups.into_iter().enumerate() {
        let stem = format!("{arch}-{family}-g{generation}-{n}");
        let (file, path) = prev.new_segment(db, &stem).map_err(io)?;
        let fam = Family::parse(&family).expect("a family from a pack");
        let mut b = Builder::new(&path, fam, &arch, &endian, bits).map_err(io)?;
        for chunk in packs.chunks(opts.threads.max(1)) {
            for (pack, got) in chunk.iter().zip(read_chunk(chunk)) {
                match got {
                    Err(e) => report.refused.push((pack.dir.clone(), e.to_string())),
                    Ok((mut recs, rel)) => {
                        let ord = b.add_pack(pack.info.clone());
                        for r in &mut recs {
                            r.pack = ord;
                            b.push(r).map_err(io)?;
                        }
                        b.add_relations(&rel);
                        report.imported += 1;
                        report.records += recs.len() as u64;
                    }
                }
            }
        }
        if let Some(built) = b.finish().map_err(io)? {
            let e = entry(file, &built);
            report.segments.push(e.clone());
            next.segments.push(e);
        }
    }
    if !report.segments.is_empty() || opts.rebuild {
        let published = lock.publish(&prev, next).map_err(io)?;
        report.generation = published.generation;
    } else {
        report.generation = prev.generation;
    }
    report.elapsed = t0.elapsed();
    Ok(report)
}

/// Итог уплотнения.
#[derive(Debug, Clone, Default)]
pub struct CompactReport {
    /// Сколько сегментов слито в сколько.
    pub merged: usize,
    pub into: usize,
    pub generation: u64,
}

/// Слить сегменты одной цели и семейства в один (записи и связи — как
/// были, по порядку сегментов манифеста).
///
/// # Errors
/// Замок, ввод-вывод, порча сегмента.
pub fn compact(db: &Path) -> Result<CompactReport, ImportError> {
    let io = |e| ImportError::Io(db.to_path_buf(), e);
    let lock = WriterLock::acquire(db).map_err(io)?;
    let prev = Manifest::read(db).map_err(io)?;
    sweep_orphans(db, &prev);
    let sdb = SigDb::open(db)?;
    if let Some(w) = sdb.warnings().first() {
        return Err(SigDbError::Corrupt(w.file.clone(), w.why.clone()).into());
    }
    let mut groups: BTreeMap<GroupKey, Vec<usize>> = BTreeMap::new();
    for (i, s) in sdb.segments().iter().enumerate() {
        let m = &s.meta;
        groups.entry(group_of(m.family, &m.arch, &m.endian, m.bits)).or_default().push(i);
    }
    let generation = prev.next_generation().map_err(io)?;
    let mut report = CompactReport::default();
    let mut next = Manifest { segments: Vec::new(), ..prev.clone() };
    for (n, ((arch, family, endian, bits), members)) in groups.into_iter().enumerate() {
        if members.len() < 2 {
            next.segments.push(sdb.segments()[members[0]].entry.clone());
            continue;
        }
        let stem = format!("{arch}-{family}-g{generation}-c{n}");
        let (file, path) = prev.new_segment(db, &stem).map_err(io)?;
        let fam = Family::parse(&family).expect("a family of a segment");
        let mut b = Builder::new(&path, fam, &arch, &endian, bits).map_err(io)?;
        for &i in &members {
            let s = &sdb.segments()[i];
            let mut base = None;
            for p in &s.packs {
                let ord = b.add_pack(p.clone());
                base.get_or_insert(ord);
            }
            let base = base.unwrap_or(0);
            for block in 0..s.blocks() {
                for mut r in s.block(block)? {
                    r.pack += base;
                    b.push(&r).map_err(io)?;
                }
            }
            b.add_relations(&PackRelations {
                superior: s.relation_keys(Relation::Superior)?,
                inferior: s.relation_keys(Relation::Inferior)?,
            });
        }
        report.merged += members.len();
        report.into += 1;
        if let Some(built) = b.finish().map_err(io)? {
            next.segments.push(entry(file, &built));
        }
    }
    drop(sdb);
    report.generation = if report.into == 0 {
        prev.generation
    } else {
        lock.publish(&prev, next).map_err(io)?.generation
    };
    Ok(report)
}

/// Итог проверки базы.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub segments: usize,
    pub records: u64,
    pub warnings: Vec<String>,
    /// Записи, которых индекс имени (или FID full/specific) не находит.
    pub unindexed: u64,
    pub elapsed: Duration,
}

/// Прочитать каждую запись каждого сегмента и найти её по каждому индексу.
///
/// # Errors
/// Манифест не читается; порча сегмента.
pub fn verify(db: &Path) -> Result<VerifyReport, ImportError> {
    let t0 = Instant::now();
    let sdb = SigDb::open(db)?;
    let mut report = VerifyReport {
        segments: sdb.segments().len(),
        warnings: sdb.warnings().iter().map(|w| format!("{}: {}", w.file, w.why)).collect(),
        ..VerifyReport::default()
    };
    for s in sdb.segments() {
        // Ожидаемые пары каждого индекса — из самих записей; индекс должен
        // быть ровно ими (ни пропусков, ни чужих пар).
        let (mut names, mut full, mut specific) = (Vec::new(), Vec::new(), Vec::new());
        let mut ordinal = 0u32;
        for block in 0..s.blocks() {
            for r in s.block(block)? {
                if r.pack >= s.meta.packs {
                    report.warnings.push(format!("{}: record {ordinal} of no pack", s.entry.file));
                }
                names.extend(r.names().map(|n| (name_hash(n), ordinal)));
                if let Body::GhidraFid { full_hash, specific_hash, .. } = &r.body {
                    full.push((*full_hash, ordinal));
                    specific.push((*specific_hash, ordinal));
                }
                ordinal += 1;
            }
        }
        if ordinal != s.meta.records {
            report
                .warnings
                .push(format!("{}: {ordinal} records, {} in meta", s.entry.file, s.meta.records));
        }
        for (t, mut want) in [(T_NAME, names), (T_FID_FULL, full), (T_FID_SPECIFIC, specific)] {
            want.sort_unstable();
            want.dedup();
            let got = s.table_pairs(t)?;
            if got != want {
                let missing = want.iter().filter(|p| got.binary_search(p).is_err()).count();
                report.unindexed += missing.max(1) as u64;
            }
        }
        report.records += u64::from(ordinal);
    }
    report.elapsed = t0.elapsed();
    Ok(report)
}
