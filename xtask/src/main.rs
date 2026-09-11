//! Инструменты сборки как крейт, а не как скрипты.
//!
//! `xtask` — член воркспейса намеренно: `cargo clippy --workspace` и
//! `cargo test --workspace` тогда покрывают и сам инструмент.

#![forbid(unsafe_code)]

use std::process::Command;

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("fuzz") => fuzz(),
        other => {
            eprintln!("usage: cargo xtask fuzz\n  (got: {other:?})");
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
        .args([
            "+nightly",
            "fuzz",
            "run",
            "image_open",
            "--",
            "-max_total_time=60",
        ])
        .status()?;
    anyhow::ensure!(status.success(), "cargo-fuzz reported failure");
    Ok(())
}
