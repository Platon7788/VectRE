//! MEM-1b: размер функций, по которым строится SSA, — операций Low на
//! функцию (подъём CFG, тот же, что у `vir_low` и транзитного конвейера) — на
//! корпусе, System32 и (по желанию) дополнительных образах: какие функции
//! порог `vect_db::SSA_OPS_MAX` отказывает. Сам порог выведен из памяти ядер
//! (дизайн §2.6: «каждое ядро ≤ 512 МБ на вызов»; край — `hostile_gate`),
//! а замер показывает, кого он задевает: на 2026-10-06 — две
//! сгенерированные функции System32 из всех 3230 DLL.
//!
//! Не ворота — журнал: `cargo xtask measure ssa_budget` (release).
//! - `VECTRE_BUDGET_STEP` (10): каждая N-я DLL System32 по имени, только
//!   нативные x64 ≤ 32 МиБ;
//! - `VECTRE_BUDGET_EXTRA`: пути через `;` — образы вне наборов.
//!
//! Таблица — stderr и `target/ssa_budget/report.txt`.

mod common;
#[allow(dead_code)]
#[path = "fid/pairs.rs"]
mod pairs;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_analysis::lift_function;
use vect_db::PageSource;
use vect_db::queries::{Function, cfg, disassembler, functions};
use vect_lift::x86::X86Lifter;

/// Наибольшая функция образа: `(операций Low, адрес)` и число функций.
fn largest(path: &Path, pdb: Option<&Path>) -> Option<((usize, u64), usize)> {
    let run = std::panic::catch_unwind(|| {
        let file = std::fs::read(path).ok()?;
        let pdb = pdb.and_then(|p| std::fs::read(p).ok());
        let (db, img) = vect_db::open_with_pdb(&file, pdb.as_deref()).ok()?;
        let bits = img.parsed(&db).bits();
        let dis = disassembler(bits);
        let lifter = X86Lifter::new(bits);
        let found = functions(&db, img).clone();
        let mut best = (0usize, 0u64);
        for &f in &found {
            let g = cfg(&db, img, Function::new(&db, f));
            let low = lift_function(&PageSource::new(&db, img), &dis, g, &lifter);
            best = best.max((low.ir.ops().count(), f));
        }
        Some((best, found.len()))
    });
    run.ok().flatten()
}

#[test]
#[ignore = "measurement: cargo xtask measure ssa_budget"]
fn low_ops_per_function_on_the_corpus_and_system32() {
    let started = Instant::now();
    let mut out = String::new();
    let mut max_normal = (0usize, String::new());
    let mut above: Vec<String> = Vec::new();
    let mut row =
        |label: &str, r: Option<((usize, u64), usize)>, normal: bool, out: &mut String| {
            if let Some(((ops, at), n)) = r {
                let _ = writeln!(
                    out,
                    "  {label:<40} {n:>7} functions, largest {ops:>8} Low ops at {at:#x}"
                );
                if normal && ops > max_normal.0 {
                    max_normal = (ops, format!("{label} {at:#x}"));
                }
                if ops > vect_db::SSA_OPS_MAX {
                    above.push(format!("{label} {at:#x} ({ops})"));
                }
            } else {
                let _ = writeln!(out, "  {label:<40} not opened");
            }
        };
    let _ = writeln!(out, "corpus:");
    for (exe, pdb) in common::corpus::corpus_pairs() {
        let label = exe.file_name().unwrap().to_string_lossy().into_owned();
        row(&label, largest(&exe, Some(&pdb)), true, &mut out);
    }
    let step = std::env::var("VECTRE_BUDGET_STEP").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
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
        .step_by(step)
        .collect();
    let _ =
        writeln!(out, "system32 (every {step}th native x64 DLL <= 32 MiB, {} DLLs):", picked.len());
    for p in &picked {
        let label = p.file_name().unwrap().to_string_lossy().into_owned();
        row(&label, largest(p, None), true, &mut out);
    }
    let _ = writeln!(out, "extra:");
    if let Ok(list) = std::env::var("VECTRE_BUDGET_EXTRA") {
        for p in list.split(';').filter(|s| !s.is_empty()) {
            row(p, largest(Path::new(p), None), false, &mut out);
        }
    }
    let _ = writeln!(
        out,
        "\nlargest normal function: {} Low ops ({}); SSA_OPS_MAX = {}; above it: {}",
        max_normal.0,
        max_normal.1,
        vect_db::SSA_OPS_MAX,
        above.join(", ")
    );
    let _ = writeln!(out, "total wall {:.1} min", started.elapsed().as_secs_f64() / 60.0);
    eprintln!("{out}");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/ssa_budget");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("report.txt"), &out);
}
