//! LOG-1: отчёт о времени анализа в CLI.
//!
//! Команда меряет открытие образа, поиск функций и переписи всегда (цена —
//! несколько системных вызовов на фазу) и публикует отчёты
//! ([`vect_perf::publish`]; в журнал — `RUST_LOG=vect_perf=info`). С `--perf`
//! после вывода команды в **stderr** идут обе печати каждого отчёта —
//! строка человеку (EN) и машинная `perf v=1 …`: stdout команды остаётся
//! тем же, что без флага (его сверяют ворота и зеркало MCP). CPU — процесса
//! (`cpu_scope=process`): команда и есть процесс.

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{Context, Result};
use vect_db::{Database, ImageInput};
use vect_perf::{
    CpuSource, Detail, DiscoveryStats, Lang, OpenStats, Outcome, PerfReport, Phase, PhaseMeter,
    WalkStats,
};

/// SHA-256 образа команды (первые 16 цифр) — считается только с `--perf`,
/// до команды и вне её фаз.
static SHA: OnceLock<Option<String>> = OnceLock::new();

fn sha() -> Option<String> {
    SHA.get().cloned().flatten()
}

/// `--perf`: хешировать образ и собирать отчёты команды.
pub struct Collector {
    reports: Arc<Mutex<Vec<PerfReport>>>,
    listener: vect_perf::ListenerId,
}

impl Collector {
    pub fn start(image: Option<&str>) -> Self {
        let digest = image.and_then(|p| vect_project::hash_file(Path::new(p)).ok());
        let _ = SHA.set(digest.as_ref().and_then(vect_perf::sha_prefix));
        let reports: Arc<Mutex<Vec<PerfReport>>> = Arc::default();
        let listener = vect_perf::add_listener({
            let reports = Arc::clone(&reports);
            move |r: &PerfReport| {
                reports.lock().unwrap_or_else(PoisonError::into_inner).push(r.clone());
            }
        });
        Self { reports, listener }
    }

    /// Строки отчётов: человеку и машинная, по отчёту.
    pub fn lines(&self) -> Vec<String> {
        let reports = self.reports.lock().unwrap_or_else(PoisonError::into_inner);
        reports.iter().flat_map(|r| [r.human_line(Lang::En), r.machine_line()]).collect()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        vect_perf::remove_listener(self.listener);
    }
}

/// Открыть образ базой и опубликовать отчёт об открытии (и об отказе).
pub fn open(path: &str) -> Result<(Database, ImageInput)> {
    let meter = PhaseMeter::start(CpuSource::Process);
    let file_size = std::fs::metadata(path).ok().map(|m| m.len());
    let pdb = vect_db::sidecar_pdb(Path::new(path));
    let opened = vect_db::open_path_with_pdb(Path::new(path), pdb.as_deref());
    let (outcome, parsed) = match &opened {
        Ok((db, img)) => (Outcome::Completed, Some(vect_db::open_stats(img.parsed(db)))),
        Err(_) => (Outcome::Failed, None),
    };
    vect_perf::publish(PerfReport::measured(
        Phase::Open,
        vect_perf::image_name(Path::new(path)),
        sha(),
        outcome,
        &meter.finish(),
        Detail::Open(OpenStats { file_size, parsed }),
    ));
    let (db, img) = opened.with_context(|| format!("parsing {path}"))?;
    db.set_telemetry(false);
    Ok((db, img))
}

/// Найденные функции с отчётом о поиске: у свежей базы команды первый вызов
/// и есть discovery.
pub fn functions<'db>(db: &'db Database, img: ImageInput, path: &str) -> &'db Vec<u64> {
    let meter = PhaseMeter::start(CpuSource::Process);
    let found = vect_db::queries::functions(db, img);
    let m = meter.finish();
    let sources = Some(vect_db::discovery_sources(db, img));
    vect_perf::publish(PerfReport::measured(
        Phase::Discovery,
        vect_perf::image_name(Path::new(path)),
        sha(),
        Outcome::Completed,
        &m,
        Detail::Discovery(DiscoveryStats { functions: found.len(), cached: false, sources }),
    ));
    found
}

/// Перепись по всем функциям с отчётом: `run` возвращает итог и сколько
/// функций обработано.
pub fn walk<T>(phase: Phase, path: &str, total: usize, run: impl FnOnce() -> (T, usize)) -> T {
    let meter = PhaseMeter::start(CpuSource::Process);
    let (out, done) = run();
    vect_perf::publish(PerfReport::measured(
        phase,
        vect_perf::image_name(Path::new(path)),
        sha(),
        Outcome::Completed,
        &meter.finish(),
        Detail::Walk(WalkStats {
            paused: std::time::Duration::ZERO,
            done,
            failed: 0,
            cancelled: total.saturating_sub(done),
            total,
        }),
    ));
    out
}
