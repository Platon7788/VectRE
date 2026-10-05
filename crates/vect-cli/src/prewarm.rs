//! `vectre warm` (MEM-1a): автоанализ и прогрев сигнатур образа так, как его
//! делает GUI, — discovery, CFG всех функций, компоненты графа вызовов,
//! сигнатуры снизу вверх (`vect_db::warm_step`), — и что это стоило: время
//! фаз, пик частных байт процесса, сработавшие бюджеты межпроцедурного
//! анализа. Вывод — stdout, по строке на фазу и итог; прогресс прогрева — в
//! stderr.

use std::time::Instant;

use anyhow::{Context, Result};
use vect_db::queries::{Function, functions};
use vect_db::{call_sccs, function_summary, local_facts, signature, warm_step};
use vect_perf::{CpuSource, PhaseMeter};

/// Функций за шаг прогрева между строками прогресса.
const STEP: usize = 4096;

pub fn run(path: &str) -> Result<()> {
    let meter = PhaseMeter::start(CpuSource::Process);
    let t = Instant::now();
    let (db, img) = vect_db::open_path(std::path::Path::new(path))
        .with_context(|| format!("opening {path}"))?;
    let found = functions(&db, img).clone();
    println!("discovery: {} functions, {:.1} s", found.len(), t.elapsed().as_secs_f64());
    let lap = Instant::now();
    let mut blocks = 0u64;
    for &f in &found {
        blocks += u64::from(function_summary(&db, img, Function::new(&db, f)).blocks);
    }
    println!("cfg: {blocks} blocks, {:.1} s", lap.elapsed().as_secs_f64());
    let lap = Instant::now();
    let sccs = call_sccs(&db, img);
    println!(
        "call graph: {} components, largest {}, deepest {}, {:.1} s",
        sccs.len(),
        sccs.largest(),
        sccs.max_depth(),
        lap.elapsed().as_secs_f64()
    );
    // Первый экран листинга: заголовки — локальные итоги, без прогрева.
    let lap = Instant::now();
    for &f in found.iter().take(32) {
        let _ = local_facts(&db, img, Function::new(&db, f));
    }
    println!("listing headers (32, local): {:.2} s", lap.elapsed().as_secs_f64());
    let lap = Instant::now();
    let mut from = Some(0);
    let mut printed = 0;
    while let Some(next) = from {
        let step = warm_step(&db, img, next, STEP);
        if step.done >= printed + STEP || step.next.is_none() {
            printed = step.done;
            eprintln!(
                "signatures: {} / {}  {:.1} s",
                step.done,
                step.total,
                lap.elapsed().as_secs_f64()
            );
        }
        from = step.next;
    }
    let warm_secs = lap.elapsed().as_secs_f64();
    let (mut budgeted, mut notes) = (0usize, 0usize);
    for &f in &found {
        let sig = signature(&db, img, Function::new(&db, f));
        let n = sig.diagnostics.iter().filter(|d| d.message.starts_with("сигнатура: ")).count();
        budgeted += usize::from(n > 0);
        notes += n;
    }
    println!(
        "signatures: {} warmed, {:.1} s; call budgets fired on {budgeted} functions ({notes} notes)",
        found.len(),
        warm_secs
    );
    let m = meter.finish();
    println!(
        "total: {:.1} s, peak private {} MiB",
        t.elapsed().as_secs_f64(),
        m.peak_private.map_or(0, |b| b >> 20)
    );
    Ok(())
}
