//! Замер CS-3 (`#[ignore]`, release): что вызов портит в декомпиляции.
//! Каждая функция корпуса (и выборка образов `VECTRE_CLOBBER_IMAGES`, по
//! умолчанию `Engine.dll` AdenLand и `L2.exe` L2Reborn) — путь MCP
//! `decompile` (`warm_closure`, затем `decompile`); счёт `done`, диагностик
//! выхода из SSA по классам, чтений неопределённого и времени. Числа до/после
//! CS-3 — этим же замером на master и на ветке. `VECTRE_CLOBBER_LIST=<файл>`
//! — построчно по функциям (образ, адрес, `done`, классы диагностик) для
//! сравнения двух прогонов; `VECTRE_CLOBBER_IMAGES=` (пусто) — только корпус.
//!
//! ```text
//! cargo xtask measure call_clobber_measure
//! ```

mod common;
use common::corpus::*;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::queries::{Function, cfg, functions};
use vect_db::{decompile, warm_closure};
use vect_decomp::DiagnosticKind;

const IMAGES: &str = r"D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25\Engine.dll;D:\Dll_DUMP\L2Reborn\L2.exe_dump_04-10-2026_12_13_08\L2.exe";

/// Функций на образ вне корпуса: каждая `k`-я, чтобы их было не больше.
const SAMPLE: usize = 1500;

#[derive(Default)]
struct Tally {
    functions: usize,
    done: usize,
    /// Функции, у которых есть диагностика «регистр, испорченный вызовом».
    clobbered_fns: usize,
    undefined_reads: usize,
    out_of_ssa: BTreeMap<String, usize>,
    secs: f64,
}

/// Класс диагностики выхода из SSA: текст до перечня имён.
fn class(message: &str) -> String {
    let body = message.strip_prefix("выход из SSA: ").unwrap_or(message);
    let cut = body.rfind("): ").map_or_else(|| body.rfind(": ").unwrap_or(body.len()), |i| i + 1);
    body[..cut].to_owned()
}

fn run(path: &Path, sample: bool, list: &mut Option<String>) -> Tally {
    let (db, img) = vect_db::open_path_with_sidecar(path, &vect_image::Cancel::none())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let all: Vec<u64> = functions(&db, img).clone();
    let step = if sample { all.len().div_ceil(SAMPLE).max(1) } else { 1 };
    let mut t = Tally::default();
    let start = Instant::now();
    for &addr in all.iter().step_by(step) {
        let f = Function::new(&db, addr);
        if cfg(&db, img, f).is_empty() {
            continue;
        }
        t.functions += 1;
        let _ = warm_closure(&db, img, addr);
        let p = decompile(&db, img, f);
        t.done += usize::from(p.done);
        let mut clobbered = false;
        for d in &p.diagnostics {
            match d.kind {
                DiagnosticKind::OutOfSsa => {
                    clobbered |= d.message.contains("испорченный вызовом");
                    *t.out_of_ssa.entry(class(&d.message)).or_default() += 1;
                }
                DiagnosticKind::UndefinedRead => t.undefined_reads += 1,
                _ => {}
            }
        }
        t.clobbered_fns += usize::from(clobbered);
        if let Some(out) = list {
            let mut classes: Vec<String> = p
                .diagnostics
                .iter()
                .filter(|d| {
                    matches!(d.kind, DiagnosticKind::OutOfSsa | DiagnosticKind::UndefinedRead)
                })
                .map(|d| format!("{:?}:{}", d.kind, class(&d.message)))
                .collect();
            classes.sort();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            out.push_str(&format!(
                "{name}	{addr:#x}	{}	{}
",
                p.done,
                classes.join(" | ")
            ));
        }
    }
    t.secs = start.elapsed().as_secs_f64();
    t
}

fn print(name: &str, t: &Tally) {
    eprintln!(
        "{name}: функций {}, done {}, с «испорчен вызовом» {}, UndefinedRead {}, {:.1} с",
        t.functions, t.done, t.clobbered_fns, t.undefined_reads, t.secs
    );
    for (c, n) in &t.out_of_ssa {
        eprintln!("    {n:>6}  {c}");
    }
}

#[test]
#[ignore = "замер: корпус и образы вне корпуса, release"]
fn call_clobbers_in_decompiled_c() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    let list_path = std::env::var_os("VECTRE_CLOBBER_LIST").map(PathBuf::from);
    let mut list = list_path.as_ref().map(|_| String::new());
    let mut total = Tally::default();
    for (exe, _) in corpus_pairs() {
        let t = run(&exe, false, &mut list);
        total.functions += t.functions;
        total.done += t.done;
        total.clobbered_fns += t.clobbered_fns;
        total.undefined_reads += t.undefined_reads;
        total.secs += t.secs;
        for (c, n) in t.out_of_ssa {
            *total.out_of_ssa.entry(c).or_default() += n;
        }
    }
    print("корпус", &total);
    let images = std::env::var("VECTRE_CLOBBER_IMAGES").unwrap_or_else(|_| IMAGES.to_owned());
    for path in images.split(';').filter(|s| !s.is_empty()).map(PathBuf::from) {
        if !path.exists() {
            eprintln!("нет образа {}", path.display());
            continue;
        }
        let t = run(&path, true, &mut list);
        print(&path.file_name().unwrap().to_string_lossy(), &t);
    }
    if let (Some(p), Some(text)) = (list_path, list) {
        std::fs::write(&p, text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }
}
