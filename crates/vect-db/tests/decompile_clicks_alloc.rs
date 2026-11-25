//! Клики декомпиляции под учётом памяти (PR-1, вход для BD-11b/d) — замер,
//! не ворота:
//!
//! ```text
//! cargo xtask measure decompile_clicks_alloc
//! # то же руками:
//! cargo test -p vect-db --release --test decompile_clicks_alloc -- --ignored --nocapture
//! ```
//!
//! Тот же сценарий, что `memory_gate::decompile_clicks_keep_a_working_set`:
//! combase.dll (или `VECTRE_MEMORY_SAMPLE`), `VECTRE_MEMORY_CLICKS` (200)
//! кликов по первым функциям — `high` + печать C — с рабочим набором
//! [`INTERACTIVE_WORKING_SET`] и вытеснением L2 после каждого, как воркер
//! UI; затем те же клики ещё раз; затем `drop` базы.
//!
//! В этом тест-бинарнике — и только в нём — глобальный аллокатор
//! `prof-alloc`: каждое выделение и освобождение со стеком
//! (`VECTRE_ALLOC_DEPTH`, 14 кадров) идёт в `.prof`
//! (`VECTRE_ALLOC_PROF=<путь>` — файл остаётся: смотреть панелью F11 →
//! «Сравнение» → загрузить, или `prof` из `../useful-lib/prof-cli`; без
//! переменной — `target/measure/decompile_clicks.prof`, ~390 МБ на 200
//! кликов, удаляется после отчёта). Запись начинается после discovery: в учёт
//! попадает то, что выделили клики; `VECTRE_ALLOC_SAMPLE=<байт>` —
//! семплинг вместо каждого выделения. Каждый клик — кадр (churn по кадрам),
//! зоны — запросы `vect-db` (`db::signature`, `db::vir_ssa`, …).
//!
//! Отчёт после записи: сводка (выделения, освобождения, пик живых байт) и
//! частные байты процесса в тех же точках; удержанное (живое) после
//! первого прохода, после второго и после `drop` базы — по зонам и по
//! месту выделения (первый кадр VectRE в стеке, по PDB); churn — по тем же
//! местам. Разница «частные байты − живые байты учёта» — страницы кучи,
//! которые держат не данные, а фрагментация (BD-11d).
#![allow(clippy::print_stderr)]

use std::alloc::System;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use prof_core::analysis::{LeakGroup, MemoryQuery, callstack_text_with, fmt_bytes, memory_report};
use prof_core::{Capture, Location, LocationSlot, Profiler, TimeRange};
use prof_symbols::{CaptureSymbols, StackEntry, SymbolConfig, Symbolizer, resolve_callstack};
use vect_db::queries::{Function, functions};
use vect_db::{INTERACTIVE_WORKING_SET, open_path};

#[global_allocator]
static ALLOC: prof_alloc::ProfAlloc<System> = prof_alloc::ProfAlloc::new(
    System,
    prof_alloc::Config { callstack_depth: DEFAULT_DEPTH, sample_bytes: 0 },
);

/// Кадров стека выделения: из `alloc`, `hashbrown`, `salsa` до функции
/// VectRE, которая выделяла (встроенные кадры PDB раскрывает сам). Больше —
/// не лучше: арена стеков `prof-stack` фиксирована (2^21 адресов), и 200
/// кликов по combase её исчерпывали — при 32 кадрах 7,9 млн выделений без
/// стека, при 20 — 2,7 млн; при 14 — 123 тыс. стеков, 1,7 млн адресов,
/// без потерь (`AllocStats::stacks_dropped`, отчёт предупреждает).
const DEFAULT_DEPTH: u32 = 14;

/// Строк в таблицах отчёта.
const TOP: usize = 15;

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

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(default)
}

fn sample() -> Option<PathBuf> {
    let path = std::env::var_os("VECTRE_MEMORY_SAMPLE")
        .map_or_else(|| PathBuf::from(r"C:\Windows\System32\combase.dll"), PathBuf::from);
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{} not present", path.display()));
        None
    }
}

/// Куда писать `.prof` и оставить ли его после отчёта.
fn out_path() -> (PathBuf, bool) {
    match std::env::var_os("VECTRE_ALLOC_PROF") {
        Some(p) => (PathBuf::from(p), true),
        None => (
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/measure/decompile_clicks.prof"),
            false,
        ),
    }
}

/// Точки сценария: частные байты процесса в них, МБ.
struct Marks {
    base: f64,
    after_first: f64,
    after_second: f64,
    after_drop: f64,
    clicks: usize,
    /// Функции, до которых дошли клики (мемо `vir_low`, живые и
    /// вытесненные) — как в `memory_gate`.
    touched: usize,
    touched_ms: f64,
}

/// Сценарий `memory_gate::click_pass` (с вытеснением) под записью: кадр
/// на клик, отметка кадра после второго прохода и после `drop` базы.
fn run(path: &Path, profiler: &Profiler) -> Marks {
    static CLICK: LocationSlot = LocationSlot::new();
    static PHASE: LocationSlot = LocationSlot::new();
    let click_frame = CLICK.get_or_intern(|| {
        Location::new("click", file!(), line!(), "decompile_clicks_alloc")
            .with_role(prof_core::Role::Frame)
    });
    let phase_frame = PHASE.get_or_intern(|| {
        Location::new("phase", file!(), line!(), "decompile_clicks_alloc")
            .with_role(prof_core::Role::Frame)
    });
    let (mut db, img) = open_path(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    db.set_telemetry(false);
    db.set_decomp_working_set(INTERACTIVE_WORKING_SET);
    let found = functions(&db, img).clone();
    let n = env_usize("VECTRE_MEMORY_CLICKS", 200).min(found.len());
    let base = private_mb();
    profiler.set_enabled(true);
    let t = Instant::now();
    let mut after_first = base;
    for pass in 0..2 {
        profiler.frame(phase_frame);
        for &a in &found[..n] {
            profiler.frame(click_frame);
            let f = Function::new(&db, a);
            let _ = vect_db::high(&db, img, f);
            let _ = vect_db::decompile_with_names(&db, img, f, None);
            assert!(db.try_evict_l2(), "no other handles — eviction must not be refused");
        }
        if pass == 0 {
            after_first = private_mb();
        }
    }
    profiler.frame(phase_frame);
    let touched_ms = t.elapsed().as_secs_f64() * 1000.0;
    let after_second = private_mb();
    let touched = {
        let info = (&mut db as &mut dyn salsa::Database).memory_usage();
        info.queries
            .iter()
            .find(|(name, _)| name.to_string() == "vir_low")
            .map_or(0, |(_, i)| i.count())
    };
    drop(db);
    profiler.frame(phase_frame);
    let after_drop = private_mb();
    profiler.set_enabled(false);
    Marks { base, after_first, after_second, after_drop, clicks: n, touched, touched_ms }
}

/// Место выделения — первый кадр VectRE в стеке (с учётом встроенных):
/// `функция (файл:строка)`. Без такого кадра — первый символ стека.
fn site(frames: &[StackEntry]) -> String {
    let mut first = None;
    for e in frames {
        let Some(Ok(f)) = &e.symbol else { continue };
        let chain = f
            .inlined
            .iter()
            .map(|i| (&i.function, &i.file, i.line))
            .chain(std::iter::once((&f.function, &f.file, f.line)));
        for (func, file, line) in chain {
            let label = || {
                let file =
                    file.as_deref().map_or("?", |p| p.rsplit(['/', '\\']).next().unwrap_or(p));
                format!("{func} ({file}:{})", line.unwrap_or(0))
            };
            if func.trim_start_matches('<').starts_with("vect_") {
                return label();
            }
            if first.is_none() && !prof_symbols::is_internal_function(func) {
                first = Some(label());
            }
        }
    }
    first.unwrap_or_else(|| "(no symbols)".into())
}

/// Итоги по месту: байты и штуки.
#[derive(Default, Clone, Copy)]
struct Agg {
    bytes: u64,
    count: u64,
}

fn print_top(title: &str, rows: &mut [(String, Agg)]) {
    rows.sort_by_key(|(_, a)| std::cmp::Reverse(a.bytes));
    eprintln!("  {title}:");
    for (name, a) in rows.iter().take(TOP) {
        eprintln!("    {:>10} in {:>8} blocks  {name}", fmt_bytes(a.bytes as f64), a.count);
    }
}

/// Живое на конец окна `[0, end)` (выделено с начала записи и не
/// освобождено): по зонам и по месту выделения. Возвращает группы по стеку.
fn retained(
    c: &Capture,
    end: u64,
    label: &str,
    sites: &mut HashMap<u32, Arc<str>>,
    site_of: &mut dyn FnMut(u32) -> Arc<str>,
) -> Vec<LeakGroup> {
    let mut q = MemoryQuery::new(TimeRange::new(0, end));
    q.leak_frames = 0;
    let r = memory_report(c, &q);
    eprintln!(
        "\n{label}: live {} in {} blocks",
        fmt_bytes(r.leak_bytes_total as f64),
        r.leak_count_total
    );
    let mut by_zone: Vec<(String, Agg)> = r
        .callsites
        .iter()
        .filter(|row| row.live_bytes > 0)
        .map(|row| {
            let name =
                c.location(row.callsite).map_or("(outside zones)".into(), |l| l.name.to_string());
            (name, Agg { bytes: row.live_bytes, count: row.live })
        })
        .collect();
    print_top("by zone", &mut by_zone);
    let mut by_site: HashMap<Arc<str>, Agg> = HashMap::new();
    for g in &r.leaks {
        let s = sites.entry(g.stack).or_insert_with(|| site_of(g.stack)).clone();
        let a = by_site.entry(s).or_default();
        a.bytes += g.bytes;
        a.count += g.count;
    }
    let mut rows: Vec<(String, Agg)> =
        by_site.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    print_top("by allocation site (first VectRE frame)", &mut rows);
    r.leaks
}

fn analyze(c: &Capture, marks: &Marks) {
    let sym = Symbolizer::new(SymbolConfig::default());
    let mut sites: HashMap<u32, Arc<str>> = HashMap::new();
    let mut site_of = |stack: u32| -> Arc<str> { site(&resolve_callstack(c, &sym, stack)).into() };

    let frames = c
        .frame_sets()
        .iter()
        .find(|f| c.location(f.location()).is_some_and(|l| l.name == "phase"))
        .expect("phase frames");
    let m = frames.marks();
    assert!(m.len() >= 4, "phase marks: {}", m.len());
    let (p1_end, p2_end, dropped) = (*m.get(1).unwrap(), *m.get(2).unwrap(), *m.get(3).unwrap());

    let all = memory_report(c, &MemoryQuery::new(TimeRange::all()));
    let s = &all.summary;
    eprintln!(
        "\nrecord: {} allocations ({}), {} frees ({}), {} reallocs; peak live {}; \
         {}; dropped events {}; live at the end {} (report) / {} in {} blocks (live set)",
        s.allocs,
        fmt_bytes(s.alloc_bytes as f64),
        s.frees,
        fmt_bytes(s.free_bytes as f64),
        s.reallocs,
        s.peak.map_or_else(|| "-".into(), |p| fmt_bytes(p.0 as f64)),
        if s.recording_complete() { "complete" } else { "INCOMPLETE — leaks are inaccurate" },
        s.dropped_events,
        fmt_bytes(s.live_end as f64),
        fmt_bytes(c.mem().live_bytes() as f64),
        c.mem().live_count(),
    );
    eprintln!(
        "churn per click: mean {:.0} allocations / {}, max {} allocations / {}",
        all.churn.mean_allocs,
        fmt_bytes(all.churn.mean_bytes),
        all.churn.max_allocs,
        fmt_bytes(all.churn.max_bytes as f64),
    );
    eprintln!(
        "private bytes: +{:.0} MB after {} clicks ({} functions touched), +{:.0} MB after \
         repeating them, +{:.0} MB after drop ({:.1} ms/click)",
        marks.after_first - marks.base,
        marks.clicks,
        marks.touched,
        marks.after_second - marks.base,
        marks.after_drop - marks.base,
        marks.touched_ms / (2 * marks.clicks).max(1) as f64,
    );

    let _ = retained(c, p1_end, "retained after the first pass", &mut sites, &mut site_of);
    let _ = retained(c, p2_end, "retained after the second pass", &mut sites, &mut site_of);
    let mut left =
        retained(c, dropped, "retained after the database is dropped", &mut sites, &mut site_of);
    // Что пережило базу — утечка или статика (ленивые таблицы): стеки целиком.
    left.sort_by_key(|g| std::cmp::Reverse(g.bytes));
    let names = CaptureSymbols::new(c, &sym);
    for g in left.iter().take(5) {
        eprintln!(
            "    {} in {} blocks: {}",
            fmt_bytes(g.bytes as f64),
            g.count,
            callstack_text_with(c, g.stack, 12, &names)
        );
    }

    // Churn: выделено за сеанс по месту (байты, штуки).
    let mut churn: HashMap<Arc<str>, Agg> = HashMap::new();
    for row in &all.stacks {
        let s = sites.entry(row.stack).or_insert_with(|| site_of(row.stack)).clone();
        let a = churn.entry(s).or_default();
        a.bytes += row.alloc_bytes;
        a.count += row.allocs;
    }
    let mut rows: Vec<(String, Agg)> = churn.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    eprintln!();
    print_top("churn — allocated over the session by site", &mut rows);
}

#[test]
#[ignore = "measurement: cargo xtask measure decompile_clicks_alloc"]
fn decompile_clicks_alloc_report() {
    let Some(path) = sample() else { return };
    let (out, keep) = out_path();
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).expect("output directory");
    }
    let depth = u32::try_from(env_usize("VECTRE_ALLOC_DEPTH", DEFAULT_DEPTH as usize))
        .unwrap_or(DEFAULT_DEPTH)
        .min(62);
    ALLOC.set_callstack_depth(depth);
    // `VECTRE_ALLOC_SAMPLE=<байт>` — семплинг по байтам вместо каждого
    // выделения (числа — оценки; сверка оценки с точным учётом).
    let sample_bytes = env_usize("VECTRE_ALLOC_SAMPLE", 0) as u64;
    if sample_bytes > 0 {
        ALLOC.set_sample_bytes(sample_bytes);
    }
    let profiler = Profiler::builder()
        .app_name("vect-db decompile_clicks_alloc")
        .app_info(path.display().to_string())
        .background_collector()
        // Кольцо одного потока кликов и бюджет с запасом: потери событий
        // портят живое множество (`recording_complete`).
        .ring_bytes(4 << 20)
        .mem_ring_bytes(32 << 20)
        .memory_budget(256 << 20)
        .enabled(false)
        .build();
    let profiler = prof_core::install(profiler).expect("the only profiler of this test binary");
    let sink = profiler.record_to_file(&out).expect("create the .prof file");

    let marks = run(&path, &profiler);
    profiler.drain_now();
    profiler.remove_sink(sink);
    profiler.shutdown();
    prof_alloc::set_enabled(false);

    let bytes = std::fs::read(&out).expect("read the .prof back");
    let rec = profiler.recorder_stats();
    let alloc = prof_alloc::stats();
    eprintln!(
        "{}: {} clicks ×2 on {}, stacks {depth} frames, sampling {sample_bytes} B — {}; {} stacks \
         ({} frames), {} collector wake-ups",
        out.display(),
        marks.clicks,
        path.display(),
        fmt_bytes(bytes.len() as f64),
        alloc.stacks,
        alloc.stack_frames,
        rec.collector_wakeups,
    );
    if rec.dropped_events > 0 || alloc.stacks_dropped > 0 {
        eprintln!(
            "WARNING: the record is not whole — {} events lost (rings full), {} allocations \
             without a stack (stack arena full: lower VECTRE_ALLOC_DEPTH)",
            rec.dropped_events, alloc.stacks_dropped
        );
    }
    let t = Instant::now();
    let capture = prof_core::export::load_capture(&bytes).expect("load the .prof");
    drop(bytes);
    eprintln!("loaded in {:.1} s: {} zones", t.elapsed().as_secs_f64(), capture.zone_count());
    if !keep {
        // Сотни мегабайт на диске — только по просьбе (`VECTRE_ALLOC_PROF`).
        let _ = std::fs::remove_file(&out);
    }
    analyze(&capture, &marks);
}
