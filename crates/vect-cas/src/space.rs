//! Место: предел кэша, запас тома, вытеснение эпох (GDSF) и уборка.
//!
//! Вытесняется эпоха целиком: внутри неё значения связаны (сигнатура без
//! CFG своего образа бесполезна). Приоритет GDSF — `H = L + цена / размер`:
//! `цена` — сумма времени пересчёта, записанного в заголовки сегментов, на
//! мегабайт; `L` — инфляция (H последней вытесненной), записанная эпохе при
//! её открытии, — давнее открытие даёт меньший `L`, и эпоха уходит раньше.
//! Открытые эпохи (метка `open-<pid>` моложе [`OPEN_FRESH`]) не трогаются.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::segment;

/// Запас тома: свободно меньше — запись отказывает.
pub const MIN_FREE: u64 = 2 << 30;
/// Предел кэша по умолчанию: min(10 ГБ, 5 % тома).
pub const DEFAULT_CAP: u64 = 10 << 30;
/// Метка «открыто» моложе — эпоха в работе.
pub const OPEN_FRESH: Duration = Duration::from_secs(600);
const TMP_STALE: Duration = Duration::from_secs(3600);
const TRASH_STALE: Duration = Duration::from_secs(600);
const QUARANTINE_STALE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Предел кэша для тома размером `total`.
#[must_use]
pub fn default_cap(total: Option<u64>) -> u64 {
    total.map_or(DEFAULT_CAP, |t| DEFAULT_CAP.min(t / 20))
}

/// Хватает ли места на томе `root` (свободно ≥ [`MIN_FREE`]). Не узнать —
/// хватает (ОС ответит ошибкой записи).
#[must_use]
pub fn room(root: &Path) -> bool {
    vect_perf::disk_space(root).is_none_or(|d| d.free >= MIN_FREE)
}

fn age(p: &Path) -> Option<Duration> {
    p.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
}

/// Уборка каталога эпохи: брошенные `.tmp`, старый `trash/`, давний карантин.
pub(crate) fn sweep_epoch(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "tmp") && age(&p).is_some_and(|a| a > TMP_STALE) {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    for (sub, stale) in [("trash", TRASH_STALE), ("quarantine", QUARANTINE_STALE)] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if age(&p).is_some_and(|a| a > stale) {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Эпоха глазами вытеснения.
#[derive(Debug, Clone)]
pub(crate) struct EpochUse {
    pub(crate) dir: PathBuf,
    pub(crate) bytes: u64,
    pub(crate) cost_ms: u64,
    pub(crate) open: bool,
    pub(crate) inflation: f64,
}

impl EpochUse {
    pub(crate) fn priority(&self) -> f64 {
        let mib = (self.bytes as f64 / f64::from(1u32 << 20)).max(1.0 / 1024.0);
        self.inflation + self.cost_ms as f64 / mib
    }
}

fn dir_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries
        .flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_bytes(&e.path()),
            _ => e.metadata().map_or(0, |m| m.len()),
        })
        .sum()
}

fn read_inflation(p: &Path) -> f64 {
    std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0.0)
}

pub(crate) fn write_inflation(p: &Path, l: f64) {
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, format!("{l}")).is_ok() {
        let _ = std::fs::rename(&tmp, p);
    }
}

/// Все эпохи под `v1` (`<sha[0..2]>/<sha>/<эпоха>`).
pub(crate) fn epochs(v1: &Path) -> Vec<EpochUse> {
    let mut out = Vec::new();
    let dirs = |p: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(p)
            .map(|r| {
                r.flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| e.path())
                    .collect()
            })
            .unwrap_or_default()
    };
    for shard in dirs(v1) {
        for image in dirs(&shard) {
            for epoch in dirs(&image) {
                let mut cost = 0u64;
                let mut open = false;
                if let Ok(entries) = std::fs::read_dir(&epoch) {
                    for e in entries.flatten() {
                        let p = e.path();
                        let name = e.file_name();
                        let name = name.to_string_lossy();
                        if p.extension().is_some_and(|x| x == "vseg")
                            && let Ok((h, _)) = segment::read_header(&p)
                        {
                            cost = cost.saturating_add(h.cost_ms);
                        } else if name.starts_with("open-")
                            && age(&p).is_some_and(|a| a < OPEN_FRESH)
                        {
                            open = true;
                        }
                    }
                }
                out.push(EpochUse {
                    bytes: dir_bytes(&epoch),
                    cost_ms: cost,
                    open,
                    inflation: read_inflation(&epoch.join("gdsf")),
                    dir: epoch,
                });
            }
        }
    }
    out
}

/// Итог вытеснения.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Evicted {
    /// Байт кэша до.
    pub before: u64,
    /// Эпох удалено.
    pub epochs: usize,
    /// Байт освобождено.
    pub freed: u64,
}

/// Вытеснить эпохи, пока кэш больше `cap` (до 90 % предела).
pub(crate) fn evict(v1: &Path, cap: u64) -> Evicted {
    let mut all = epochs(v1);
    let before: u64 = all.iter().map(|e| e.bytes).sum();
    let mut report = Evicted { before, ..Evicted::default() };
    if before <= cap {
        return report;
    }
    let target = cap / 10 * 9;
    let global = v1.join("gdsf");
    let mut l = read_inflation(&global);
    all.retain(|e| !e.open);
    all.sort_by(|a, b| a.priority().total_cmp(&b.priority()));
    let mut total = before;
    for e in all {
        if total <= target {
            break;
        }
        l = l.max(e.priority());
        let gone = v1.join(format!("gone-{:x}", crate::now_nanos()));
        if std::fs::rename(&e.dir, &gone).is_ok() {
            let _ = std::fs::remove_dir_all(&gone);
            total = total.saturating_sub(e.bytes);
            report.epochs += 1;
            report.freed += e.bytes;
            tracing::info!(target: "vect_cas", dir = %e.dir.display(), bytes = e.bytes, "cache epoch evicted");
        }
    }
    write_inflation(&global, l);
    report
}

/// Текущая инфляция GDSF (её получает эпоха при открытии).
pub(crate) fn inflation(v1: &Path) -> f64 {
    read_inflation(&v1.join("gdsf"))
}
