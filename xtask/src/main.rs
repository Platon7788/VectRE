//! Инструменты сборки как крейт, а не как скрипты.
//!
//! `xtask` — член воркспейса намеренно: `cargo clippy --workspace` и
//! `cargo test --workspace` тогда покрывают и сам инструмент.

// Точечные вызовы Win32 для диска/проверки локального тома (точечный
// `#[allow]`); `deny`, а не `forbid`, потому что `forbid` не снимается.
#![deny(unsafe_code)]

mod app_dir;
mod c_diff;
mod check_stamp;
mod checks;
mod compare;
mod corpus;
mod disk;
mod functions_audit;
mod ghidra;
mod hash_guard;
mod ida;
mod library_guard;
mod msf;
mod msvc;
mod outdated;
mod publish;
mod q0_source;
mod shots;
mod size_guard;
mod split_verify;
mod test_targets;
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
        Some("c-diff") => c_diff::run(&args[1..]),
        Some("traps") => traps::traps(&args[1..]),
        Some("compare-ghidra") => ghidra::compare_ghidra(&args[1..]),
        Some("compare-ida") => ida::compare_ida(&args[1..]),
        Some("functions-audit") => functions_audit::functions_audit(&args[1..]),
        Some("outdated") => outdated::outdated(&args[1..]),
        Some("publish") => publish::publish(&args[1..]),
        Some("q0-source") => q0_source::run(&args[1..]),
        Some("size") => size_guard::size(&args[1..]),
        Some("shots") => shots::shots(&args[1..]),
        Some("split-verify") => split_verify::split_verify(&args[1..]),
        other => {
            eprintln!(
                "usage: cargo xtask <check [<step>...] | gates [<step>...] | measure [<step>...] | fuzz [image_open|minidump_open] [<secs>] | corpus [--rebuild] [--only <name>] [--strings] [--x87] | traps [--rebuild] | compare-ghidra <exe> [--ghidra <dir>] [--pdb <file>] [--json <file>] [--out <dir>] [--limit <n>] [--c] [--all] | compare-ida <binary> [--ida-export <file>] [--idat <path>] [--ida-db <.i64>] [--pdb <file>] [--listing <file> | --no-names] [--limit <n>] [--json] | functions-audit <exe> | outdated [--offline] | size [--tighten] | shots [--batch <name>] [<scene>...] | split-verify --base <rev> --crate <path>>\n  (got: {other:?})"
            );
            eprintln!("       cargo xtask q0-source [--only <corpus-name>]");
            eprintln!("       cargo xtask c-diff --base <rev>");
            eprintln!(
                "       cargo xtask publish [--source <ref>] [--message <text>] [--push] [--allow-unpublished-deps]"
            );
            eprintln!(
                "         (release a checked private master to the public repo; dry run unless --push)"
            );
            std::process::exit(2);
        }
    }
}

/// Цели `crates/vect-image/fuzz`.
const FUZZ_TARGETS: &[&str] =
    &["image_open", "minidump_open", "image_layout", "dump_layout", "db_queries"];

/// Предел одного входа, секунды (libFuzzer `-timeout`): `db_queries` на
/// образе до 256 КиБ в release — доли секунды.
const FUZZ_TIMEOUT_S: u32 = 20;

/// Предел памяти процесса фаззера, МиБ (`-rss_limit_mb`; у libFuzzer по
/// умолчанию 2048): дамп генератора — до 1 МиБ данных и 20 000 регионов.
const FUZZ_RSS_MB: u32 = 4096;

/// Углублённый фаззинг `vect-image` через `cargo-fuzz`:
/// `cargo xtask fuzz [цель] [секунды]` (по умолчанию `image_open`, 60 с);
/// цели — [`FUZZ_TARGETS`].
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
/// `minidump_test`), копируются так же. `image_layout` и `db_queries`
/// сеются бинарями корпуса (`db_queries` — теми, что меньше его потолка
/// входа), и все три — семенем структурного генератора (его байт и
/// псевдослучайные решения).
///
/// Каждому входу — предел времени ([`FUZZ_TIMEOUT_S`]) и памяти
/// ([`FUZZ_RSS_MB`]): медленный или прожорливый вход — находка, не шум.
fn fuzz(args: &[String]) -> anyhow::Result<()> {
    let target = args.first().map(String::as_str).unwrap_or("image_open");
    anyhow::ensure!(
        FUZZ_TARGETS.contains(&target),
        "unknown fuzz target {target:?}: {}",
        FUZZ_TARGETS.join(" | ")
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
        let (seeds, ext, max_len) = match target {
            "image_open" | "image_layout" => (root.join("corpus").join("build"), "exe", u64::MAX),
            "db_queries" => (root.join("corpus").join("build"), "exe", 256 << 10),
            "minidump_open" => (dir.join("seeds").join(target), "dmp", u64::MAX),
            _ => (dir.join("seeds").join(target), "", 0),
        };
        for entry in std::fs::read_dir(&seeds).into_iter().flatten() {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext))
                && std::fs::metadata(&path)?.len() <= max_len
            {
                std::fs::copy(&path, work.join(path.file_name().expect("a file name")))?;
            }
        }
    }
    // Вход структурного генератора — по первому байту цели (`0xA5` —
    // модуль у `image_layout`, `0xD0` — дамп у `db_queries`; у
    // `dump_layout` генератор — весь вход): семя — этот байт и 4 КиБ
    // псевдослучайных решений.
    let marker = match target {
        "image_layout" => Some(0xA5u8),
        "db_queries" => Some(0xD0),
        "dump_layout" => Some(0x00),
        _ => None,
    };
    if let Some(marker) = marker {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut seed = vec![marker];
        seed.extend((0..4096).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        }));
        std::fs::write(work.join("generator-seed"), seed)?;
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
        .args([
            "--",
            &format!("-max_total_time={seconds}"),
            &format!("-timeout={FUZZ_TIMEOUT_S}"),
            &format!("-rss_limit_mb={FUZZ_RSS_MB}"),
        ])
        // Вход `dump_layout` — решения генератора: короткий вход — мало
        // решений (за 10 минут libFuzzer дорастил длину лишь до 43 байт),
        // поэтому длинные входы — с первого шага.
        .args(if target == "dump_layout" { &["-max_len=65536", "-len_control=0"][..] } else { &[] })
        .status()?;
    anyhow::ensure!(status.success(), "cargo-fuzz reported failure");
    Ok(())
}
