//! Замер MEM-2 (дизайн 2026-10-05 §3.2, сценарий INV-2) на отдельном
//! сервере `vectre-mcp`: образ — ключ `VECTRE_LOAD_IMAGE`
//! (`vect_image::test_input::local_input`), у владельца — AdenLand `Engine.dll`.
//!
//! - `decompiles` — 200 `decompile` разных функций: живая куча и частные
//!   байты до, в пике и после (приёмка п. 5: ≤ 300 МБ; INV-2 — 2,85 ГБ
//!   навсегда);
//! - `census` — `ssa_census` всего образа: пик и время (приёмка п. 4: пик
//!   ≤ 1 ГБ; INV-2 — 190 с, 3,6 ГБ);
//! - `names` — проект с именами функций: цена имён на вызов `decompile`
//!   (приёмка п. 6: ≤ 0,2 мс; INV-2 — +6 мс) — старая свёртка всех имён
//!   против имён по адресу, и задержка `decompile`/`xrefs` с проектом и без.
//!
//! Каждый путь — в своём процессе (этот же тест с `VECTRE_LOAD_MODE`).
//! Порогов нет — таблица; гоняет `cargo xtask measure headless_load`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod common;

/// MCP-1 (остаток 7e): пробный `mimalloc` (фича `mimalloc-trial`);
/// без неё — `System`, как у `vectre-mcp`.
#[cfg(feature = "mimalloc-trial")]
#[global_allocator]
static ALLOC: vect_perf::trial_alloc::TrialAlloc = vect_perf::trial_alloc::TRIAL_ALLOC;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{call, open, text};
use serde_json::json;

const MODE: &str = "VECTRE_LOAD_MODE";
const TEST: &str = "headless_load";

fn image() -> Option<PathBuf> {
    vect_image::test_input::local_input_or_missing("VECTRE_LOAD_IMAGE", "image to load")
        .map(PathBuf::from)
}

fn mb(b: u64) -> f64 {
    b as f64 / 1_048_576.0
}

fn private_bytes() -> u64 {
    vect_perf::governor::private_now().unwrap_or(0)
}

fn live_bytes() -> u64 {
    vect_perf::live_heap::heap_bytes().map_or(0, |(a, _)| a)
}

/// Пики живой кучи и частных байт, отсчёт раз в 20 мс.
struct Peaks {
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    private: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Peaks {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (l, p) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let thread = {
            let (stop, l, p) = (Arc::clone(&stop), Arc::clone(&l), Arc::clone(&p));
            std::thread::spawn(move || {
                let (mut n, mut spent, mut worst) = (0u32, Duration::ZERO, Duration::ZERO);
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    l.fetch_max(live_bytes() as usize, Ordering::Relaxed);
                    p.fetch_max(private_bytes() as usize, Ordering::Relaxed);
                    let took = t.elapsed();
                    (n, spent, worst) = (n + 1, spent + took, worst.max(took));
                    std::thread::sleep(Duration::from_millis(20));
                }
                // Цена самого замера (`HeapSummary` берёт замок кучи).
                eprintln!(
                    "sampler: {n} samples, {:.0} us mean, {:.1} ms worst",
                    spent.as_secs_f64() * 1e6 / f64::from(n.max(1)),
                    worst.as_secs_f64() * 1e3
                );
            })
        };
        Self { stop, live: l, private: p, thread: Some(thread) }
    }

    fn finish(mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        (self.live.load(Ordering::Relaxed) as u64, self.private.load(Ordering::Relaxed) as u64)
    }
}

/// Фрагментация кучи (дизайн §3.2 м2): закоммичено кучей против
/// выделенного в ней сейчас.
fn heap_line() -> String {
    let (alloc, committed) = vect_perf::live_heap::heap_bytes().unwrap_or((0, 0));
    format!(
        "heap {:.0} MB allocated in {:.0} MB committed ({:.0} % free inside the heap)",
        mb(alloc),
        mb(committed),
        100.0 * committed.saturating_sub(alloc) as f64 / committed.max(1) as f64
    )
}

fn pct(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i].as_secs_f64() * 1000.0
}

/// `p50 / p95 / max` мс.
fn latencies(mut v: Vec<Duration>) -> String {
    v.sort();
    format!("{:.1} / {:.1} / {:.1} ms", pct(&v, 0.5), pct(&v, 0.95), pct(&v, 1.0))
}

#[test]
#[ignore = "measurement: cargo xtask measure headless_load"]
fn headless_load() {
    if let Ok(mode) = std::env::var(MODE) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .thread_stack_size(vect_db::ANALYSIS_STACK)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(child(&mode));
        return;
    }
    let Some(image) = image() else {
        return;
    };
    if !image.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", image.display()));
        return;
    }
    println!("MEM-2 headless vectre-mcp, {}", image.display());
    let only = std::env::var("VECTRE_LOAD_ONLY").ok();
    for mode in ["decompiles", "census", "names"] {
        if only.as_deref().is_some_and(|o| o != mode) {
            continue;
        }
        let exe = std::env::current_exe().expect("the test binary");
        let out = Command::new(exe)
            .args([TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env(MODE, mode)
            .output()
            .expect("the child test runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{mode}: {stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        // Строка теста libtest (`test … ... `) может стоять перед первой.
        for l in stdout.lines().filter_map(|l| l.split_once("MEASURE ").map(|(_, m)| m)) {
            println!("{l}");
        }
    }
}

async fn child(mode: &str) {
    let path = image().expect("the parent resolved the image");
    let shown = path.to_string_lossy().into_owned();
    match mode {
        "decompiles" => decompiles(&shown).await,
        "census" => census(&shown).await,
        "names" => names(&path).await,
        other => panic!("unknown mode {other}"),
    }
}

/// Адреса функций образа: каждая `len / n`-я.
async fn spread(live: &common::Live, image: &str, n: usize) -> Vec<u64> {
    let mut all = Vec::new();
    let mut cursor = serde_json::Value::Null;
    loop {
        let args = json!({ "image": image, "limit": 10_000, "cursor": cursor });
        let page = call(live, "functions", args).await.structured_content.expect("functions");
        all.extend(
            page["items"].as_array().expect("items").iter().filter_map(|f| f["addr"].as_u64()),
        );
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    let step = (all.len() / n).max(1);
    all.into_iter().step_by(step).take(n).collect()
}

async fn decompiles(path: &str) {
    let live = common::start().await;
    let image = open(&live, path).await;
    let addrs = spread(&live, &image, 200).await;
    let (l0, p0) = (live_bytes(), private_bytes());
    let peaks = Peaks::start();
    let mut lat = Vec::new();
    for &a in &addrs {
        let t = Instant::now();
        let r = call(&live, "decompile", json!({ "image": image, "addr": a })).await;
        lat.push(t.elapsed());
        if r.is_error == Some(true) {
            eprintln!("{a:#x}: {}", text(&r));
        }
    }
    let _ = vect_db::reclaim::flush(Duration::from_secs(60));
    let (lp, pp) = peaks.finish();
    let (l1, p1) = (live_bytes(), private_bytes());
    println!(
        "MEASURE decompiles: {} calls, latency {}; live heap {:.0} -> peak {:.0} -> {:.0} MB \
         (kept +{:.0}); private {:.0} -> peak {:.0} -> {:.0} MB (kept +{:.0})",
        addrs.len(),
        latencies(lat),
        mb(l0),
        mb(lp),
        mb(l1),
        mb(l1.saturating_sub(l0)),
        mb(p0),
        mb(pp),
        mb(p1),
        mb(p1.saturating_sub(p0)),
    );
    println!("MEASURE decompiles: {}", heap_line());
}

async fn census(path: &str) {
    let live = common::start().await;
    let image = open(&live, path).await;
    // Discovery — до замера, как у INV-2 (перепись по готовому списку).
    let _ = call(&live, "functions", json!({ "image": image, "limit": 1 })).await;
    let (l0, p0) = (live_bytes(), private_bytes());
    let peaks = Peaks::start();
    let t = Instant::now();
    let r = call(&live, "ssa_census", json!({ "image": image })).await;
    let secs = t.elapsed().as_secs_f64();
    let (lp, pp) = peaks.finish();
    assert_ne!(r.is_error, Some(true), "{}", text(&r));
    let functions = r.structured_content.as_ref().and_then(|v| v["functions"].as_u64());
    println!(
        "MEASURE ssa_census: {functions:?} functions, {secs:.1} s; live heap {:.0} -> peak {:.0} \
         MB (+{:.0}); private {:.0} -> peak {:.0} MB (+{:.0})",
        mb(l0),
        mb(lp),
        mb(lp.saturating_sub(l0)),
        mb(p0),
        mb(pp),
        mb(pp.saturating_sub(p0)),
    );
}

/// Проект на копии образа с `n` именами функций.
fn project_with_names(image: &Path, dir: &Path, n: usize) -> (PathBuf, usize) {
    let project = dir.join("load.vectre");
    let _ = std::fs::remove_file(&project);
    let p = vect_project::Project::create(&project).expect("project");
    let id = p.add_image(image, None).expect("add image");
    let (db, img) = vect_db::open_path(image).expect("open");
    let found = vect_db::queries::functions(&db, img).clone();
    let base = img.parsed(&db).base();
    let step = (found.len() / n).max(1);
    let mut named = 0;
    for &f in found.iter().step_by(step).take(n) {
        p.rename_function(id, vect_project::annotation_key(f, base), &format!("named_{f:x}"))
            .expect("rename");
        named += 1;
    }
    (project, named)
}

async fn names(path: &Path) {
    let dir =
        std::env::var_os("TMP").map_or_else(std::env::temp_dir, PathBuf::from).join("mem2-load");
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let t = Instant::now();
    let (project, named) = project_with_names(path, &dir, 20_000);
    eprintln!("project with {named} names in {:.1} s", t.elapsed().as_secs_f64());

    // Цена имён на вызов прямо: старая свёртка всех имён против имён по адресу.
    let (db, img) = vect_db::open_path(path).expect("open");
    let found = vect_db::queries::functions(&db, img).clone();
    let base = img.parsed(&db).base();
    let overlay: BTreeMap<u64, String> = vect_project::Project::open_read(&project)
        .expect("read")
        .names()
        .expect("names")
        .into_iter()
        .map(|((_, rva), n)| (rva, n))
        .collect();
    let _ = vect_db::fold_names(&db, img, &found, &overlay);
    let rounds = 50;
    let t = Instant::now();
    for _ in 0..rounds {
        let _ = vect_db::fold_names(&db, img, &found, &overlay);
    }
    let fold_ms = t.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
    let sample: Vec<u64> = found.iter().step_by((found.len() / 64).max(1)).copied().collect();
    let t = Instant::now();
    for _ in 0..rounds {
        let names = vect_db::FoldedNames::new(&db, img, &found, &overlay);
        for &a in &sample {
            let _ = names.name(a);
        }
    }
    let lookup_ms = t.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
    let _ = base;
    drop(db);

    // Задержка вызовов с проектом и без: те же функции, мемо уже тёплое.
    let shown = path.to_string_lossy().into_owned();
    let mut rows = Vec::new();
    for with_project in [false, true] {
        let live = common::start().await;
        if with_project {
            let r = call(&live, "project_open", json!({ "path": project })).await;
            assert_ne!(r.is_error, Some(true), "{}", text(&r));
        }
        let image = open(&live, &shown).await;
        let addrs = spread(&live, &image, 64).await;
        for &a in &addrs {
            let _ = call(&live, "decompile", json!({ "image": image, "addr": a })).await;
        }
        let (mut dec, mut xr) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            for &a in &addrs {
                let t = Instant::now();
                let _ = call(&live, "decompile", json!({ "image": image, "addr": a })).await;
                dec.push(t.elapsed());
                let t = Instant::now();
                let _ = call(&live, "xrefs", json!({ "image": image, "addr": a })).await;
                xr.push(t.elapsed());
            }
        }
        rows.push(format!(
            "{}: decompile (warm) {}, xrefs {}",
            if with_project { "with the project" } else { "no project" },
            latencies(dec),
            latencies(xr)
        ));
    }
    println!(
        "MEASURE names: project with {named} names over {} functions; folding every name {fold_ms:.2} \
         ms per call (before MEM-2), names by address for {} callees {lookup_ms:.3} ms per call",
        found.len(),
        sample.len()
    );
    for r in rows {
        println!("MEASURE names: {r}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
