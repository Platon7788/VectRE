//! LOG-1: отчёт о времени анализа образа — один тип на UI, CLI и MCP.
//!
//! Фаза (открытие, поиск функций, автоанализ, переписи, итог вкладки)
//! меряется [`PhaseMeter`] — стена с вычетом пауз, CPU потоков, пик частных
//! байт — и по окончании (завершена, ошибка, остановлена) становится
//! [`PerfReport`]. У отчёта две печати: [`PerfReport::human_line`] на языке
//! программы и [`PerfReport::machine_line`] — `perf v=5 key=value …` с
//! постоянными ключами и сборкой, чтобы сравнивать прогоны разных версий.
//! Для файла человеку строка раскрыта в блок ([`PerfReport::block`]).
//! Ключи и примеры — `docs/perf-log.md`.
//!
//! [`publish`] отдаёт отчёт в журнал (`tracing`, цель `vect_perf`, уровень
//! `info` — машинная строка), слушателям ([`add_listener`]: UI пишет строку
//! человеку в консоль, блок — в `logs/perf.log`, машинную — в
//! `logs/perf-machine.log`; CLI с `--perf` печатает обе строки в stderr) и в кольцо последних ([`recent`]: инструмент MCP `perf`).

pub mod app_dir;
mod block;
mod build;
pub mod chosen_paths;
mod file;
pub mod governor;
mod human;
pub mod live_heap;
pub mod locations;
mod meter;
pub mod recorded_path;
mod report;
pub mod stamp;
mod sys;
#[cfg(test)]
mod test_process;

// Фича библиотеки не выбирает аллокатор хоста; libtest — отдельный хост,
// поэтому его Vec должны использовать тот же Counting, что и heap_bytes.
#[cfg(all(test, feature = "mimalloc-trial"))]
#[global_allocator]
static TEST_ALLOCATOR: trial_alloc::TrialAlloc = trial_alloc::TRIAL_ALLOC;
#[cfg(feature = "mimalloc-trial")]
pub mod trial_alloc;

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

pub use block::{LocalTime, start_block};
pub use build::{BuildInfo, build_info, set_build};
pub use file::RotatingFile;
pub use human::{Lang, bytes, decimal, duration, group};
pub use meter::{
    CpuSource, Measured, PEAK_SAMPLE, PeakWatch, PhaseClock, PhaseMeter, ThreadGroup, per_second,
};
pub use report::{
    Cpu, CpuScope, DISCOVERY_KEYS, Detail, DiscoveryStats, HEAD_KEYS, ImageKind, LINE_PREFIX,
    OPEN_KEYS, OpenStats, Outcome, ParsedStats, PerfReport, Phase, SCHEMA_VERSION, SESSION_KEYS,
    SessionStats, SourceCounts, SourceKey, TAIL_KEYS, WALK_KEYS, WalkStats, keys_of, quote,
};

/// Цель `tracing` машинной строки.
pub const TRACING_TARGET: &str = "vect_perf";

/// Место на томе: свободное для текущего пользователя и размер тома.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub free: u64,
    pub total: u64,
}

/// Место на томе пути `path` (CAS-1: предел и запас кэша анализа). Без
/// фичи `measure` и вне Windows — `None`.
#[must_use]
pub fn disk_space(path: &Path) -> Option<DiskSpace> {
    sys::disk_space(path).map(|(free, total)| DiskSpace { free, total })
}

/// Первая строка `main` каждой программы: библиотеку по имени Windows ищет
/// только в папке программы и в своей. Иначе она берёт `dxcompiler.dll` и из
/// текущей папки — той, что прислали вместе с образцом, — и из `PATH`.
///
/// # Panics
/// Windows отказала — программа не должна работать дальше.
pub fn own_libraries_only() {
    sys::own_libraries_only();
}

/// То же для библиотек, которые Windows загружает до `main` (`VCRUNTIME140.dll`):
/// зовёт build-скрипт программы.
pub fn link_own_libraries_only() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x1000");
    }
}

/// Сколько последних отчётов держит [`recent`].
pub const RECENT_CAPACITY: usize = 64;

impl PerfReport {
    /// Отчёт из замера фазы.
    #[must_use]
    pub fn measured(
        phase: Phase,
        image: impl Into<String>,
        sha: Option<String>,
        outcome: Outcome,
        m: &Measured,
        detail: Detail,
    ) -> Self {
        Self {
            phase,
            image: image.into(),
            sha,
            outcome,
            wall: m.wall,
            cpu: m.cpu,
            peak_private: m.peak_private,
            detail,
        }
    }
}

/// Имя образа для отчёта: имя файла без каталога (путь целиком, если имени нет).
#[must_use]
pub fn image_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
}

/// Первые 16 шестнадцатеричных цифр SHA-256; нули (хеш не посчитан) — `None`.
#[must_use]
pub fn sha_prefix(sha256: &[u8; 32]) -> Option<String> {
    if sha256.iter().all(|&b| b == 0) {
        return None;
    }
    Some(sha256[..8].iter().map(|b| format!("{b:02x}")).collect())
}

type Listener = Arc<dyn Fn(&PerfReport) + Send + Sync>;

static LISTENERS: RwLock<Vec<(u64, Listener)>> = RwLock::new(Vec::new());
static NEXT_LISTENER: AtomicU64 = AtomicU64::new(1);
static RECENT: Mutex<VecDeque<PerfReport>> = Mutex::new(VecDeque::new());

/// Слушатель отчётов (снимается [`remove_listener`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerId(u64);

/// Звать `f` на каждый опубликованный отчёт — на потоке публикации.
pub fn add_listener(f: impl Fn(&PerfReport) + Send + Sync + 'static) -> ListenerId {
    let id = NEXT_LISTENER.fetch_add(1, Ordering::Relaxed);
    LISTENERS.write().unwrap_or_else(PoisonError::into_inner).push((id, Arc::new(f)));
    ListenerId(id)
}

pub fn remove_listener(id: ListenerId) {
    LISTENERS.write().unwrap_or_else(PoisonError::into_inner).retain(|(i, _)| *i != id.0);
}

/// Опубликовать отчёт: журнал, слушатели, кольцо последних.
pub fn publish(report: PerfReport) {
    tracing::info!(target: "vect_perf", "{}", report.machine_line());
    // Снимок списка — слушатель может сам снять себя или добавить другого.
    let listeners: Vec<Listener> = LISTENERS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(_, l)| Arc::clone(l))
        .collect();
    for l in listeners {
        l(&report);
    }
    let mut recent = RECENT.lock().unwrap_or_else(PoisonError::into_inner);
    if recent.len() >= RECENT_CAPACITY {
        recent.pop_front();
    }
    recent.push_back(report);
}

/// Последние `n` отчётов процесса, старые первыми.
#[must_use]
pub fn recent(n: usize) -> Vec<PerfReport> {
    let recent = RECENT.lock().unwrap_or_else(PoisonError::into_inner);
    let skip = recent.len().saturating_sub(n);
    recent.iter().skip(skip).cloned().collect()
}

#[cfg(test)]
mod tests;
