//! `cargo xtask check` и `cargo xtask gates` — локальная замена CI (ENG-1).
//!
//! CI в облаке у проекта нет: всё собирается локально, рядом с соседями
//! `../remu64` и `../egui-custom-mods`. Эти две команды — то, что иначе
//! делал бы конвейер: быстрый набор перед коммитом и тяжёлые ворота перед
//! слиянием. Каждая печатает таблицу «шаг — итог — время» и выходит не нулём,
//! если хоть один обязательный шаг упал. Имена шагов после команды
//! (`cargo xtask gates corpus_gate mirror_test`) запускают только их.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::bail;

use crate::corpus::repo_root;

/// Один шаг: имя для таблицы и фильтра, аргументы `cargo`.
struct Step {
    name: &'static str,
    args: &'static [&'static str],
    /// Провал не роняет итог — только `WARN` в таблице (cargo-deny: находки
    /// RustSec приходят без наших изменений).
    advisory: bool,
    /// Внешняя подкоманда cargo, без которой шаг пропускается с пометкой.
    needs: Option<&'static str>,
}

const fn step(name: &'static str, args: &'static [&'static str]) -> Step {
    Step { name, args, advisory: false, needs: None }
}

/// Быстрый набор: формат, clippy, тесты без ворот, cargo-deny. 10–15 минут
/// с догоняющей сборкой (прогон 2026-09-23 — 12,5 мин без `fmt`).
const CHECK: &[Step] = &[
    // Без `--all`: `--all` форматирует и path-зависимости (`../remu64`,
    // `../egui-custom-mods`), они не rustfmt-чистые под своим конфигом.
    // `cargo fmt --check` в корне виртуального воркспейса смотрит только
    // его члены.
    step("fmt", &["fmt", "--check"]),
    step("clippy", &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
    step(
        "tests",
        &[
            "test",
            "--workspace",
            "--exclude",
            "vect-db",
            "--exclude",
            "vect-lift",
            "--exclude",
            "vect-mcp",
            "--exclude",
            "vect-cli",
        ],
    ),
    step(
        "tests-db",
        &[
            "test",
            "-p",
            "vect-db",
            "--lib",
            "--test",
            "calls_test",
            "--test",
            "census_patch_test",
            "--test",
            "decomp_query_test",
            "--test",
            "discovery_cancel_test",
            "--test",
            "find_test",
            "--test",
            "hardening_test",
            "--test",
            "image_query_test",
            "--test",
            "listing_test",
            "--test",
            "open_path_test",
            "--test",
            "oracle_test",
            "--test",
            "pages_test",
            "--test",
            "patch_test",
            "--test",
            "queries_test",
            "--test",
            "search_name_test",
            "--test",
            "snapshot_test",
            "--test",
            "structure_ctor_test",
            "--test",
            "user_seeds_test",
            "--test",
            "working_set_test",
        ],
    ),
    step(
        "tests-lift",
        &[
            "test",
            "-p",
            "vect-lift",
            "--lib",
            "--test",
            "coverage",
            "--test",
            "intrinsic_test",
            "--test",
            "regfile_test",
        ],
    ),
    step(
        "tests-mcp",
        &[
            "test",
            "-p",
            "vect-mcp",
            "--lib",
            "--bins",
            "--test",
            "contract_test",
            "--test",
            "tools_test",
            "--test",
            "security_test",
            "--test",
            "docs_test",
            "--test",
            "stdio_test",
            "--test",
            "project_test",
            "--test",
            "workspace_test",
            "--test",
            "tasks_test",
            "--test",
            "concurrency_test",
        ],
    ),
    step(
        "tests-cli",
        &[
            "test",
            "-p",
            "vect-cli",
            "--bins",
            "--test",
            "census_test",
            "--test",
            "decomp_cli_test",
            "--test",
            "not_a_pe_test",
            "--test",
            "project_cli_test",
            "--test",
            "real_image_test",
            "--test",
            "search_cli_test",
            "--test",
            "ssa_real_image_test",
            "--test",
            "xrefs_cli_test",
        ],
    ),
    Step {
        name: "deny",
        args: &["deny", "check", "--hide-inclusion-graph"],
        advisory: true,
        needs: Some("deny"),
    },
];

/// Тяжёлые ворота, в release — как их гоняют журналы стадий.
const GATES: &[Step] = &[
    step("corpus_gate", &["test", "-p", "vect-db", "--release", "--test", "corpus_gate"]),
    step("oracle_mode64", &["test", "-p", "vect-lift", "--release", "--test", "oracle_mode64"]),
    step("oracle_mode32", &["test", "-p", "vect-lift", "--release", "--test", "oracle_mode32"]),
    step("structure_gate", &["test", "-p", "vect-db", "--release", "--test", "structure_gate"]),
    step("high_gate", &["test", "-p", "vect-db", "--release", "--test", "high_gate"]),
    // O4-lite (DQ-1): модель напечатанного C после выхода из SSA против SSA.
    step("out_of_ssa_gate", &["test", "-p", "vect-db", "--release", "--test", "out_of_ssa_gate"]),
    step("frame_gate", &["test", "-p", "vect-db", "--release", "--test", "frame_gate"]),
    step("signature_gate", &["test", "-p", "vect-db", "--release", "--test", "signature_gate"]),
    // Без MSVC ворота печатают «MSVC не найден» и выходят зелёными.
    step("oracle3_gate", &["test", "-p", "vect-db", "--release", "--test", "oracle3_gate"]),
    step("incremental_gate", &["test", "-p", "vect-db", "--release", "--test", "incremental_gate"]),
    // Модель памяти (docs/architecture/2026-09-25-memory-model.md): наклон
    // L1 на блок CFG и плато L2 на образах System32 трёх масштабов.
    step("memory_gate", &["test", "-p", "vect-db", "--release", "--test", "memory_gate"]),
    step("mirror_test", &["test", "-p", "vect-mcp", "--release", "--test", "mirror_test"]),
    step("ssa_census_test", &["test", "-p", "vect-cli", "--release", "--test", "ssa_census_test"]),
];

pub fn check(args: &[String]) -> anyhow::Result<()> {
    run("check", CHECK, args)
}

pub fn gates(args: &[String]) -> anyhow::Result<()> {
    remu64_status(&repo_root());
    run("gates", GATES, args)
}

/// Оракулы сверяются с живым `../remu64`: отставшая или грязная копия даёт
/// расхождения, которые не про VectRE. Только предупреждение — ни `pull`, ни
/// `fetch` (соседа отсюда не трогаем); «behind» — относительно последнего
/// `fetch`, который делал сам разработчик.
fn remu64_status(root: &Path) {
    let dir = root.join("..").join("remu64");
    let out = Command::new("git").arg("-C").arg(&dir).args(["status", "-sb"]).output();
    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        Ok(o) => {
            eprintln!(
                "warning: git status in {} failed: {}",
                dir.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return;
        }
        Err(e) => {
            eprintln!("warning: git status in {}: {e}", dir.display());
            return;
        }
    };
    let mut lines = text.lines();
    let head = lines.next().unwrap_or_default();
    let dirty: Vec<&str> = lines.collect();
    println!("remu64: {head}");
    if head.contains("behind") {
        eprintln!(
            "warning: ../remu64 is behind its upstream — pull it yourself before trusting oracle gates"
        );
    }
    if !head.starts_with("## main") {
        eprintln!("warning: ../remu64 is not on main");
    }
    if !dirty.is_empty() {
        eprintln!("warning: ../remu64 has {} uncommitted change(s):", dirty.len());
        for line in dirty.iter().take(10) {
            eprintln!("  {line}");
        }
    }
}

enum Outcome {
    Pass,
    Fail,
    Warn,
    Skipped(&'static str),
}

fn run(what: &str, steps: &[Step], filter: &[String]) -> anyhow::Result<()> {
    for f in filter {
        if !steps.iter().any(|s| s.name == f) {
            let names: Vec<&str> = steps.iter().map(|s| s.name).collect();
            bail!("unknown {what} step {f:?}; steps: {}", names.join(", "));
        }
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let root = repo_root();
    let mut rows: Vec<(&str, Outcome, Duration)> = Vec::new();
    for s in steps.iter().filter(|s| filter.is_empty() || filter.iter().any(|f| f == s.name)) {
        if let Some(sub) = s.needs
            && !has_subcommand(&cargo, sub)
        {
            println!("\n=== {}: skipped, cargo-{sub} is not installed", s.name);
            rows.push((s.name, Outcome::Skipped("not installed"), Duration::ZERO));
            continue;
        }
        println!("\n=== {}: cargo {}", s.name, s.args.join(" "));
        let started = Instant::now();
        let ok = Command::new(&cargo)
            .current_dir(&root)
            .args(s.args)
            .status()
            .map(|st| st.success())
            .unwrap_or_else(|e| {
                eprintln!("cannot run cargo: {e}");
                false
            });
        let outcome = match (ok, s.advisory) {
            (true, _) => Outcome::Pass,
            (false, true) => Outcome::Warn,
            (false, false) => Outcome::Fail,
        };
        rows.push((s.name, outcome, started.elapsed()));
    }

    println!("\n{what}:");
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(4);
    let mut failed = 0;
    for (name, outcome, took) in &rows {
        let status = match outcome {
            Outcome::Pass => "PASS".to_owned(),
            Outcome::Fail => {
                failed += 1;
                "FAIL".to_owned()
            }
            Outcome::Warn => "WARN (advisory)".to_owned(),
            Outcome::Skipped(why) => format!("SKIP ({why})"),
        };
        println!("  {name:<width$}  {status:<16} {:>7.1}s", took.as_secs_f64());
    }
    if failed > 0 {
        bail!("{failed} {what} step(s) failed");
    }
    Ok(())
}

fn has_subcommand(cargo: &str, sub: &str) -> bool {
    Command::new(cargo)
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
