//! Инструменты сборки как крейт, а не как скрипты.
//!
//! `xtask` — член воркспейса намеренно: `cargo clippy --workspace` и
//! `cargo test --workspace` тогда покрывают и сам инструмент.

#![forbid(unsafe_code)]

mod corpus;
mod functions_audit;
mod ghidra;
mod msf;
mod msvc;
mod traps;

use std::process::Command;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("fuzz") => fuzz(),
        Some("corpus") => corpus::corpus(&args[1..]),
        Some("traps") => traps::traps(&args[1..]),
        Some("compare-ghidra") => ghidra::compare_ghidra(&args[1..]),
        Some("functions-audit") => functions_audit::functions_audit(&args[1..]),
        other => {
            eprintln!(
                "usage: cargo xtask <fuzz | corpus [--rebuild] [--only <name>] | traps [--rebuild] | compare-ghidra <exe> [--ghidra <dir>] [--pdb <file>] [--json <file>] [--out <dir>] [--limit <n>] [--c] [--all] | functions-audit <exe>>\n  (got: {other:?})"
            );
            std::process::exit(2);
        }
    }
}

/// Углублённый фаззинг `vect-image` через `cargo-fuzz`.
///
/// **Требует nightly и потому не является воротами.** Ворота — это
/// `crates/vect-image/tests/never_panics.rs`, который ходит в обычном
/// `cargo test` на stable. Здесь nightly запрашивается явно, чтобы
/// `rust-toolchain.toml` проекта остался stable.
fn fuzz() -> anyhow::Result<()> {
    let status = Command::new("cargo")
        .args(["+nightly", "fuzz", "run", "image_open", "--", "-max_total_time=60"])
        .status()?;
    anyhow::ensure!(status.success(), "cargo-fuzz reported failure");
    Ok(())
}
