//! MEM-1b: команда `vectre` под сторожем памяти процесса
//! (`vect_perf::governor`) и Job Object Windows: потолок — `--memory-ceiling`
//! (ГиБ) или по умолчанию для машины. Сторож на срыве поднимает флаг
//! отмены потока команды, запрос раскручивается, команда кончается ошибкой
//! `memory_ceiling: …` с числами (а не падением процесса). Прошлый запуск,
//! кончившийся посреди команды, — строка в stderr при старте.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, anyhow};

/// Guard a standalone emulation run without looking up or writing app data.
pub(crate) fn install_ephemeral(
    ceiling_gib: Option<u64>,
) -> &'static vect_perf::governor::Governor {
    use vect_perf::governor::{ceiling_for, install};
    install(ceiling_for(ceiling_gib), None).0
}

/// Поставить сторож (одна строка в stderr — только о том, что требует
/// внимания: прошлый запуск, нет Job Object).
pub(crate) fn install(ceiling_gib: Option<u64>) -> &'static vect_perf::governor::Governor {
    let (gov, lines) = vect_perf::governor::install_for_host(ceiling_gib);
    for (i, line) in lines.iter().enumerate() {
        if i > 0 || line.contains("governor only") {
            eprintln!("vectre: {line}");
        } else {
            tracing::debug!("{line}");
        }
    }
    gov
}

/// Исполнить команду `f` под сторожем: корень — командная строка.
pub(crate) fn run_governed(f: impl FnOnce() -> Result<()>) -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = format!("vectre {}", args.join(" "));
    run_governed_named(&root, f)
}

pub(crate) fn run_governed_named<T>(root: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let flag = Arc::new(AtomicBool::new(false));
    let raise = Arc::clone(&flag);
    let stop = Box::new(move || raise.store(true, Ordering::Relaxed));
    let ticket = vect_perf::governor::enter(root, true, stop).map_err(|r| anyhow!("{r}"))?;
    let out = vect_db::catch_cancelled(|| vect_db::queries::with_discovery_cancel(flag, f));
    if let Some(refusal) = ticket.tripped() {
        return Err(anyhow!("{refusal}"));
    }
    out.unwrap_or_else(|| Err(anyhow!("the command was cancelled")))
}
