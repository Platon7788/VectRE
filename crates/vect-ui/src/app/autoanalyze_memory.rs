//! Отчёт о памяти и темпе автоанализа в настоящем `App` без окна (opt-in):
//!
//! ```text
//! $env:VECTRE_AA_SAMPLE='<образ>'
//! cargo test -p vect-ui --release --lib autoanalyze_memory -- --ignored --nocapture
//! ```
//!
//! Печатает частные байты процесса, пик и темп каждые `VECTRE_AA_EVERY`
//! (1000) функций; `VECTRE_AA_N` — остановиться раньше. Регрессионные
//! ворота памяти — `vect-db/tests/memory_gate.rs` (без UI, в `cargo xtask
//! gates`); здесь — сквозной путь UI (задания автоанализа, их ответы и кэш
//! снимков в `ViewState`), которым мерили L2.exe в
//! `docs/architecture/2026-09-25-memory-model.md`.
#![allow(clippy::print_stderr)]

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use super::{App, Phase};

fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let Ok(mut s) = System::new() else { return 0.0 };
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0.0, |p| p.virtual_memory() as f64 / 1_048_576.0)
}

#[test]
#[ignore = "opt-in: VECTRE_AA_SAMPLE=<image>"]
fn autoanalyze_memory_report() {
    let Some(path) = std::env::var_os("VECTRE_AA_SAMPLE").map(PathBuf::from) else {
        return;
    };
    let every: usize =
        std::env::var("VECTRE_AA_EVERY").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
    let stop_at: usize =
        std::env::var("VECTRE_AA_N").ok().and_then(|s| s.parse().ok()).unwrap_or(usize::MAX);
    // Цена профайлера на этом пути: `VECTRE_PROF=1` — запись зон (окно
    // «открыто», история в потоке приёма), плюс `VECTRE_PROF_ALLOC=…` —
    // учёт памяти (`docs/profiling.md`). Без переменных профайлер не
    // установлен: зоны стоят одной загрузки флага.
    let opts = crate::profiling::Options::from_env();
    let profiling = (opts.record_at_start || opts.alloc.is_some())
        .then(|| crate::profiling::Profiling::install(opts));
    let m0 = private_mb();
    let t0 = Instant::now();
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.queue_open(path);
    while app.sample_offer.is_none() {
        app.poll_worker();
        app.request_missing();
        thread::sleep(Duration::from_millis(5));
    }
    let id = app.view.current_tab().expect("tab");
    app.dismiss_sample_offer(true);
    while !(app.view.functions_final(id) && app.autoanalyze.contains_key(&id)) {
        app.poll_worker();
        app.request_missing();
        thread::sleep(Duration::from_millis(5));
    }
    let total = app.autoanalyze[&id].total;
    let m1 = private_mb();
    eprintln!("opened: {total} functions, {:.0} MB, {:.1}s", m1 - m0, t0.elapsed().as_secs_f64());
    let t1 = Instant::now();
    let mut next = every;
    let mut peak = m1;
    let mut last = Instant::now();
    loop {
        app.poll_worker();
        app.request_missing();
        let done = app.autoanalyze[&id].done;
        let now = private_mb();
        peak = peak.max(now);
        if done >= next || !app.aa_active(id) || done >= stop_at {
            eprintln!(
                "{done:>7} / {total}  {:>8.0} MB  peak {:>8.0}  {:.1}s (+{:.1}s)",
                now - m0,
                peak - m0,
                t1.elapsed().as_secs_f64(),
                last.elapsed().as_secs_f64()
            );
            last = Instant::now();
            next = done + every;
        }
        if !app.aa_active(id) || done >= stop_at {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let analyzed = app.analyzed_count(id);
    eprintln!("analyzed (Ready): {analyzed} / {total}");
    eprintln!(
        "done: {:.1}s, {:.2} ms/fn, final {:.0} MB, peak {:.0} MB",
        t1.elapsed().as_secs_f64(),
        t1.elapsed().as_secs_f64() * 1000.0 / total.max(1) as f64,
        private_mb() - m0,
        peak - m0
    );
    if let Some(p) = &profiling {
        eprintln!("profiler: {}", p.record_counts());
    }
}
