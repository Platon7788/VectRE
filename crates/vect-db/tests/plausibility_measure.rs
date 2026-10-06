//! MEM-1b: калибровка правдоподобия областей кода (`vect_db::region_plausibility`,
//! дизайн 2026-10-05 §2.7e) — признаки каждой исполняемой области на
//! корпусе (с PDB: компиляторный код по построению), выборке System32 и
//! размеченных положительных (L2Reborn `L2.exe` — `.smrt0/.smrt2`,
//! AdenLand `l2.exe` — VMP `.aaz*`). Отрицательный класс — корпус и
//! System32: **ни одного** исключения (ложное исключение — меньше знаний);
//! положительные — что исключено и с какими числами (полнота на нескольких
//! образах неопределённа — это пишется честно). Для образа из
//! `VECTRE_PLAUS_EFFECT` — цена прогрева сигнатур с исключением и без него
//! (`include` всем областям) и сколько сработало бюджетов и исключений.
//!
//! Не ворота — журнал: `cargo xtask measure plausibility` (release).
//! - `VECTRE_PLAUS_STEP` (10): каждая N-я DLL System32 по имени, только
//!   нативные x64 ≤ 32 МиБ (~300);
//! - `VECTRE_PLAUS_EXTRA`: пути через `;` — положительные и прочие образы;
//! - `VECTRE_PLAUS_EFFECT`: путь образа для замера прогрева (минуты).
//!
//! Таблица — stderr и `target/plausibility/report.txt`; ложные исключения
//! на корпусе и System32 — провал замера.

mod common;
#[allow(dead_code)]
#[path = "fid/pairs.rs"]
mod pairs;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use vect_db::queries::{Function, functions};
use vect_db::{RegionPolicy, region_plausibility, signature, warm_signatures};
use vect_decomp::DiagnosticKind;
use vect_perf::{CpuSource, PhaseMeter};

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// Области образа строками; `(всего областей, исключено)`.
fn regions(
    path: &Path,
    label: &str,
    pdb: Option<&Path>,
    out: &mut String,
) -> Option<(usize, usize)> {
    let run = std::panic::catch_unwind(|| {
        let file = std::fs::read(path).ok()?;
        let pdb = pdb.and_then(|p| std::fs::read(p).ok());
        let (db, img) = vect_db::open_with_pdb(&file, pdb.as_deref()).ok()?;
        let t = Instant::now();
        let n = functions(&db, img).len();
        let all = region_plausibility(&db, img).clone();
        let mut text = String::new();
        for r in all.iter() {
            let mark = if r.excluded { "EXCLUDED" } else { "ok" };
            let _ = writeln!(text, "  {label} {} {mark}: {}", r.name, r.evidence);
        }
        let excluded = all.iter().filter(|r| r.excluded).count();
        let _ = writeln!(text, "  {label}: {n} functions, {:.1} s", t.elapsed().as_secs_f64());
        Some((text, all.len(), excluded))
    });
    match run {
        Ok(Some((text, total, excluded))) => {
            out.push_str(&text);
            Some((total, excluded))
        }
        Ok(None) => None,
        Err(_) => {
            let _ = writeln!(out, "  {label}: PANICKED");
            None
        }
    }
}

/// Прогрев сигнатур образа: время, пик, функций с бюджетом и с исключением.
fn warm(path: &Path, policy: Option<RegionPolicy>) -> String {
    let meter = PhaseMeter::start(CpuSource::Thread);
    let file = std::fs::read(path).expect("the image");
    let (mut db, img) = vect_db::open(&file).expect("opens");
    let found = functions(&db, img).clone();
    // CFG всех функций, граф вызовов и области — до замера, в обоих случаях:
    // замер — прогрев сигнатур, а не автоанализ.
    let regions = region_plausibility(&db, img).clone();
    if let Some(p) = policy {
        let all: Arc<[(u64, RegionPolicy)]> = regions.iter().map(|r| (r.start, p)).collect();
        vect_db::set_region_policy(&mut db, img, all);
    }
    let _ = vect_db::call_sccs(&db, img);
    let _ = region_plausibility(&db, img);
    let t = Instant::now();
    warm_signatures(&db, img, |_, _| true);
    let secs = t.elapsed().as_secs_f64();
    let (mut budget, mut excluded) = (0usize, 0usize);
    for &f in &found {
        let sig = signature(&db, img, Function::new(&db, f));
        budget +=
            usize::from(sig.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted));
        excluded +=
            usize::from(sig.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExcludedRegion));
    }
    format!(
        "{} functions, warm-up {secs:.1} s, peak {} MiB, budget fired on {budget}, excluded-region notes on {excluded}",
        found.len(),
        meter.finish().peak_private.map_or(0, |b| b >> 20)
    )
}

#[test]
#[ignore = "measurement: cargo xtask measure plausibility"]
fn region_plausibility_on_the_corpus_system32_and_protected_images() {
    let started = Instant::now();
    let mut out = String::new();
    let mut false_exclusions: Vec<String> = Vec::new();
    let mut tally =
        |label: &str, r: Option<(usize, usize)>, negative: bool, sums: &mut (usize, usize)| {
            if let Some((total, excluded)) = r {
                sums.0 += total;
                sums.1 += excluded;
                if negative && excluded > 0 {
                    false_exclusions.push(label.to_owned());
                }
            }
        };
    let mut corpus = (0, 0);
    let _ = writeln!(out, "corpus:");
    for (exe, pdb) in common::corpus::corpus_pairs() {
        let label = exe.file_name().unwrap().to_string_lossy().into_owned();
        let r = regions(&exe, &label, Some(&pdb), &mut out);
        tally(&label, r, true, &mut corpus);
    }
    let step = env_num("VECTRE_PLAUS_STEP", 10) as usize;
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
    let mut system32 = (0, 0);
    let _ =
        writeln!(out, "system32 (every {step}th native x64 DLL <= 32 MiB, {} DLLs):", picked.len());
    for p in &picked {
        let label = p.file_name().unwrap().to_string_lossy().into_owned();
        let r = regions(p, &label, None, &mut out);
        tally(&label, r, true, &mut system32);
    }
    let mut extra = (0, 0);
    let _ = writeln!(out, "extra (positives and others):");
    if let Ok(list) = std::env::var("VECTRE_PLAUS_EXTRA") {
        for p in list.split(';').filter(|s| !s.is_empty()) {
            let r = regions(Path::new(p), p, None, &mut out);
            tally(p, r, false, &mut extra);
        }
    }
    let _ = writeln!(
        out,
        "\ncorpus: {} regions, {} excluded; system32: {} regions, {} excluded; extra: {} regions, {} excluded",
        corpus.0, corpus.1, system32.0, system32.1, extra.0, extra.1
    );
    if let Ok(p) = std::env::var("VECTRE_PLAUS_EFFECT") {
        let path = Path::new(&p);
        let _ = writeln!(out, "effect on {p}:");
        let _ = writeln!(out, "  auto (excluded as decided): {}", warm(path, None));
        let _ = writeln!(
            out,
            "  include (no exclusion):     {}",
            warm(path, Some(RegionPolicy::Include))
        );
    }
    let _ = writeln!(out, "\ntotal wall {:.1} min", started.elapsed().as_secs_f64() / 60.0);
    eprintln!("{out}");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/plausibility");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("report.txt"), &out);
    assert!(false_exclusions.is_empty(), "false exclusions: {false_exclusions:?}");
}
