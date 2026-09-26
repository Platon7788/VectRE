//! Инструменты сборки как крейт, а не как скрипты.
//!
//! `xtask` — член воркспейса намеренно: `cargo clippy --workspace` и
//! `cargo test --workspace` тогда покрывают и сам инструмент.

// `unsafe` — только вызов Win32 `GetDiskFreeSpaceExW` в `disk.rs` (точечный
// `#[allow]`); `deny`, а не `forbid`, потому что `forbid` не снимается.
#![deny(unsafe_code)]

mod checks;
mod corpus;
mod disk;
mod functions_audit;
mod ghidra;
mod msf;
mod msvc;
mod traps;

use std::process::Command;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("fuzz") => fuzz(&args[1..]),
        Some("check") => checks::check(&args[1..]),
        Some("gates") => checks::gates(&args[1..]),
        Some("measure") => checks::measure(&args[1..]),
        Some("corpus") => corpus::corpus(&args[1..]),
        Some("traps") => traps::traps(&args[1..]),
        Some("compare-ghidra") => ghidra::compare_ghidra(&args[1..]),
        Some("functions-audit") => functions_audit::functions_audit(&args[1..]),
        other => {
            eprintln!(
                "usage: cargo xtask <check [<step>...] | gates [<step>...] | measure [<step>...] | fuzz [image_open|minidump_open] [<secs>] | corpus [--rebuild] [--only <name>] | traps [--rebuild] | compare-ghidra <exe> [--ghidra <dir>] [--pdb <file>] [--json <file>] [--out <dir>] [--limit <n>] [--c] [--all] | functions-audit <exe>>\n  (got: {other:?})"
            );
            std::process::exit(2);
        }
    }
}

/// Углублённый фаззинг `vect-image` через `cargo-fuzz`:
/// `cargo xtask fuzz [image_open|minidump_open] [секунды]` (по умолчанию
/// `image_open`, 60 с).
///
/// **Требует nightly и `cargo install cargo-fuzz`, и потому не является
/// воротами.** Ворота — это `crates/vect-image/tests/never_panics.rs`,
/// который ходит в обычном `cargo test` на stable. Здесь nightly
/// запрашивается явно, чтобы `rust-toolchain.toml` проекта остался stable.
///
/// Крейт фаззинга — `crates/vect-image/fuzz` (свой воркспейс). Семена
/// `image_open` — `corpus/build/*.exe`: копируются в рабочий корпус
/// `fuzz/corpus/image_open` (он в `.gitignore`) при первом запуске, в
/// репозитории вторых копий нет. Семена `minidump_open` — маленькие дампы
/// `fuzz/seeds/minidump_open/*.dmp` (их сверяет с фикстурами
/// `minidump_test`), копируются так же.
fn fuzz(args: &[String]) -> anyhow::Result<()> {
    let target = args.first().map(String::as_str).unwrap_or("image_open");
    anyhow::ensure!(
        matches!(target, "image_open" | "minidump_open"),
        "unknown fuzz target {target:?}: image_open | minidump_open"
    );
    let seconds: u64 = match args.get(1) {
        Some(s) => s.parse().map_err(|e| anyhow::anyhow!("seconds {s:?}: {e}"))?,
        None => 60,
    };
    let root = corpus::repo_root();
    let dir = root.join("crates").join("vect-image").join("fuzz");
    let work = dir.join("corpus").join(target);
    std::fs::create_dir_all(&work)?;
    if std::fs::read_dir(&work)?.next().is_none() {
        let (seeds, ext) = match target {
            "image_open" => (root.join("corpus").join("build"), "exe"),
            _ => (dir.join("seeds").join(target), "dmp"),
        };
        for entry in std::fs::read_dir(&seeds)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)) {
                std::fs::copy(&path, work.join(path.file_name().expect("a file name")))?;
            }
        }
    }
    let mut cmd = Command::new("cargo");
    // Windows: цель собрана с ASan, и без `clang_rt.asan_dynamic-x86_64.dll`
    // в `PATH` падает на старте с `STATUS_DLL_NOT_FOUND` (0xc0000135). DLL
    // лежит рядом с `cl.exe` x64 — берём его каталог из `vcvarsall`.
    if cfg!(windows)
        && let Some(msvc) = msvc::find_msvc(msvc::Arch::X64)
        && let Some(bin) = msvc.cl.parent()
        && bin.join("clang_rt.asan_dynamic-x86_64.dll").is_file()
    {
        let old = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![bin.to_path_buf()];
        paths.extend(std::env::split_paths(&old));
        cmd.env("PATH", std::env::join_paths(paths)?);
    }
    let status = cmd
        .current_dir(&dir)
        .args(["+nightly", "fuzz", "run", target])
        .arg(&work)
        .args(["--", &format!("-max_total_time={seconds}")])
        .status()?;
    anyhow::ensure!(status.success(), "cargo-fuzz reported failure");
    Ok(())
}
