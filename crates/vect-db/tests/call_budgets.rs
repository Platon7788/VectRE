//! MEM-1a: распределение того, что ограничивают бюджеты межпроцедурного
//! анализа (`vect_db::call_budget`), — размеры компонент сильной связности
//! графа вызовов, число вызывающих, высота конденсации, исходящая степень,
//! замыкание вызываемых — на корпусе, выборке System32 и (по желанию)
//! дополнительных образах. Отсюда пороги `SCC_MAX`, `CALLERS_MAX`,
//! `DEPTH_BAND`, `CLOSURE_MAX` = `max(64, 4 × максимум)` (дизайн §2.7 b).
//!
//! Не ворота — журнал: `cargo xtask measure call_budgets`.
//! - `VECTRE_BUDGET_STEP` (10): каждая N-я DLL System32 по имени, только
//!   нативные x64 ≤ 32 МиБ;
//! - `VECTRE_BUDGET_EXTRA`: пути через `;` — образы вне наборов (Engine.dll,
//!   L2Reborn `L2.exe`); в максимумы наборов не входят.
//!
//! Таблица — stderr и `target/call_budgets/report.txt`.

mod common;
#[allow(dead_code)]
#[path = "fid/pairs.rs"]
mod pairs;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::queries::functions;
use vect_db::{call_graph, call_sccs};
use vect_perf::{CpuSource, PhaseMeter};

/// Замер одного образа.
#[derive(Default, Clone)]
struct Row {
    label: String,
    functions: usize,
    edges: usize,
    comps: usize,
    in_cycles: usize,
    largest_scc: u32,
    max_callers: usize,
    p99_callers: usize,
    max_callees: usize,
    /// Компонент на самом длинном пути вниз (вес 1).
    path: u32,
    /// Глубина без бюджета: вес компоненты — её размер (сколько кадров
    /// рекурсии `signature` даёт путь, неподвижная точка — по всем членам).
    heavy: u32,
    /// Наибольшее замыкание вызываемых по выборке (каждая 16-я функция),
    /// с потолком [`CLOSURE_CAP`].
    max_closure: usize,
    secs: f64,
    peak_mib: u64,
}

const CLOSURE_CAP: usize = 1 << 16;

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn measure(path: &Path, label: &str, pdb: Option<&Path>) -> Option<Row> {
    let run = std::panic::catch_unwind(|| measure_image(path, label, pdb));
    run.unwrap_or_else(|_| {
        eprintln!("  {label}: PANICKED");
        None
    })
}

fn measure_image(path: &Path, label: &str, pdb: Option<&Path>) -> Option<Row> {
    let meter = PhaseMeter::start(CpuSource::Thread);
    let t = Instant::now();
    let file = std::fs::read(path).ok()?;
    let pdb = pdb.and_then(|p| std::fs::read(p).ok());
    let (db, img) = match vect_db::open_with_pdb(&file, pdb.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("  {label}: not opened: {e}");
            return None;
        }
    };
    let found = functions(&db, img);
    let graph = call_graph(&db, img);
    let sccs = call_sccs(&db, img);
    let mut callers: Vec<usize> =
        found.iter().map(|e| graph.callers.get(e).map_or(0, Vec::len)).collect();
    callers.sort_unstable();
    let p99 = callers.get(callers.len().saturating_sub(1) * 99 / 100).copied().unwrap_or(0);
    let mut in_cycles = 0;
    for e in found {
        if sccs.scc_of(*e).is_some_and(|s| s.size > 1) {
            in_cycles += 1;
        }
    }
    // Замыкание вызываемых: обход в ширину с потолком.
    let mut max_closure = 0;
    for &root in found.iter().step_by(16) {
        let mut seen = rustc_hash::FxHashSet::default();
        let mut queue = VecDeque::from([root]);
        seen.insert(root);
        while let Some(f) = queue.pop_front() {
            if seen.len() >= CLOSURE_CAP {
                break;
            }
            for &c in graph.callees.get(&f).map_or(&[][..], Vec::as_slice) {
                if seen.insert(c) {
                    queue.push_back(c);
                }
            }
        }
        max_closure = max_closure.max(seen.len() - 1);
    }
    let depths = unbudgeted_depths(found, graph);
    let row = Row {
        label: label.to_owned(),
        functions: found.len(),
        edges: graph.callees.values().map(Vec::len).sum(),
        comps: sccs.len(),
        in_cycles,
        largest_scc: sccs.largest(),
        max_callers: callers.last().copied().unwrap_or(0),
        p99_callers: p99,
        max_callees: graph.callees.values().map(Vec::len).max().unwrap_or(0),
        path: depths.0,
        heavy: depths.1,
        max_closure,
        secs: t.elapsed().as_secs_f64(),
        peak_mib: meter.finish().peak_private.map_or(0, |b| b >> 20),
    };
    eprintln!("{}", line(&row));
    Some(row)
}

fn line(r: &Row) -> String {
    format!(
        "  {:<44} fns {:>7} edges {:>8} comps {:>7} cyclic {:>6} | scc {:>6} callers max {:>6} p99 {:>5} | callees {:>6} | path {:>4} heavy {:>6} | closure {:>6} | {:>6.1} s {:>6} MiB",
        r.label,
        r.functions,
        r.edges,
        r.comps,
        r.in_cycles,
        r.largest_scc,
        r.max_callers,
        r.p99_callers,
        r.max_callees,
        r.path,
        r.heavy,
        r.max_closure,
        r.secs,
        r.peak_mib
    )
}

/// Максимумы набора и образ, где каждый достигнут.
fn summary(tag: &str, rows: &[Row], out: &mut String) {
    let _ = writeln!(out, "\n== {tag}: {} images", rows.len());
    let top = |name: &str, key: &dyn Fn(&Row) -> u64, out: &mut String| {
        let mut v: Vec<&Row> = rows.iter().collect();
        v.sort_by_key(|r| std::cmp::Reverse(key(r)));
        let list: Vec<String> =
            v.iter().take(5).map(|r| format!("{} {}", key(r), r.label)).collect();
        let _ = writeln!(out, "  max {name:<14} {}", list.join(", "));
    };
    top("scc", &|r| u64::from(r.largest_scc), out);
    top("callers", &|r| r.max_callers as u64, out);
    top("callers p99", &|r| r.p99_callers as u64, out);
    top("callees", &|r| r.max_callees as u64, out);
    top("path", &|r| u64::from(r.path), out);
    top("heavy depth", &|r| u64::from(r.heavy), out);
    top("closure", &|r| r.max_closure as u64, out);
    // Распределение размеров наибольшей компоненты по образам.
    let bands = [(0u32, 1u32), (2, 4), (5, 16), (17, 64), (65, 256), (257, u32::MAX)];
    let hist: Vec<String> = bands
        .iter()
        .map(|&(lo, hi)| {
            let n = rows.iter().filter(|r| (lo..=hi).contains(&r.largest_scc)).count();
            format!("{lo}-{}: {n}", if hi == u32::MAX { "…".into() } else { hi.to_string() })
        })
        .collect();
    let _ = writeln!(out, "  largest scc per image: {}", hist.join(", "));
}

#[test]
#[ignore = "замер MEM-1a: распределение SCC, вызывающих, высоты и замыкания"]
fn call_budget_distribution_is_journaled() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    let started = Instant::now();
    let mut out = String::new();
    let mut corpus = Vec::new();
    for (exe, pdb) in common::corpus::corpus_pairs() {
        let label = exe.file_name().unwrap().to_string_lossy().into_owned();
        corpus.extend(measure(&exe, &label, Some(&pdb)));
    }
    let step = env_num("VECTRE_BUDGET_STEP", 10) as usize;
    let mut dlls: Vec<PathBuf> = std::fs::read_dir(r"C:\Windows\System32")
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")))
                .collect()
        })
        .unwrap_or_default();
    dlls.sort_by_key(|p| p.file_name().map(|n| n.to_ascii_lowercase()));
    let picked: Vec<PathBuf> = dlls
        .into_iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= 32 << 20))
        .filter(|p| pairs::native_x64(p))
        .step_by(step.max(1))
        .collect();
    let mut system32 = Vec::new();
    for p in &picked {
        let label = p.file_name().unwrap().to_string_lossy().into_owned();
        system32.extend(measure(p, &label, None));
    }
    let mut extra = Vec::new();
    if let Ok(list) = std::env::var("VECTRE_BUDGET_EXTRA") {
        for p in list.split(';').filter(|s| !s.is_empty()) {
            extra.extend(measure(Path::new(p), p, None));
        }
    }
    let _ = writeln!(out, "corpus:");
    for r in &corpus {
        let _ = writeln!(out, "{}", line(r));
    }
    let _ = writeln!(out, "system32 (every {step}th native x64 DLL <= 32 MiB):");
    for r in &system32 {
        let _ = writeln!(out, "{}", line(r));
    }
    let _ = writeln!(out, "extra:");
    for r in &extra {
        let _ = writeln!(out, "{}", line(r));
    }
    summary("corpus", &corpus, &mut out);
    summary("system32 sample", &system32, &mut out);
    let all: Vec<Row> = corpus.iter().chain(&system32).cloned().collect();
    summary("corpus + system32", &all, &mut out);
    let _ = writeln!(out, "\ntotal wall {:.1} min", started.elapsed().as_secs_f64() / 60.0);
    eprintln!("{out}");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/call_budgets");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("report.txt"), &out);
}

/// Самый длинный путь конденсации (вес компоненты 1) и самый тяжёлый (вес —
/// размер компоненты) — без бюджетов `call_sccs`.
fn unbudgeted_depths(found: &[u64], graph: &vect_db::CallGraph) -> (u32, u32) {
    use vect_analysis::scc::{condensation_depths, sccs_callees_first};
    let succ: Vec<Vec<usize>> = found
        .iter()
        .map(|e| {
            graph.callees.get(e).map_or_else(Vec::new, |cs| {
                cs.iter().filter_map(|c| found.binary_search(c).ok()).collect()
            })
        })
        .collect();
    let next = |v: usize| succ[v].iter().copied();
    let comps = sccs_callees_first(found.len(), next);
    let mut comp_of = vec![0u32; found.len()];
    for (c, m) in comps.iter().enumerate() {
        for &v in m {
            comp_of[v] = c as u32;
        }
    }
    let path = condensation_depths(&comps, &comp_of, |_| 1, next);
    let heavy = condensation_depths(&comps, &comp_of, |c| comps[c].len() as u32, next);
    (path.into_iter().max().unwrap_or(0), heavy.into_iter().max().unwrap_or(0))
}
