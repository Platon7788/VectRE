//! STR-2: журнал строк по образам — что находит скан и что ссылки, по видам,
//! с текстом каждой строки в файл, чтобы сравнить два прогона (до и после
//! правки правил) и глазами прочесть новые находки на System32 и целях.
//!
//! Не ворота — журнал: `cargo xtask measure strings` (release).
//! - `VECTRE_STRINGS_TAG` (`run`): каталог `target/strings-measure/<тег>`;
//! - `VECTRE_STRINGS_STEP` (20): каждая N-я нативная x64 DLL System32 по
//!   имени (≤ 32 МиБ), плюс постоянный набор (user32, shell32, kernel32,
//!   combase, mshtml);
//! - `VECTRE_STRINGS_EXTRA`: пути через `;` (цели владельца).
//!
//! Файл образа — строки `адрес \t вид \t источник \t текст` (escape Rust);
//! итог — stderr и `summary.txt`.

#[allow(dead_code)]
#[path = "fid/pairs.rs"]
mod pairs;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use vect_db::FoundString;

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// Строки образа с источником: скан (`scan`) и по ссылке (`ref`).
fn collect(path: &Path) -> Option<(Vec<(FoundString, &'static str)>, f64)> {
    let file = std::fs::read(path).ok()?;
    let (db, img) = vect_db::open(&file).ok()?;
    let t = Instant::now();
    let mut out: Vec<(FoundString, &'static str)> =
        vect_db::all_strings(&db, img).iter().map(|s| (s.clone(), "scan")).collect();
    out.extend(vect_db::referenced_strings(&db, img).iter().map(|s| (s.clone(), "ref")));
    out.sort_by_key(|(s, _)| s.addr);
    Some((out, t.elapsed().as_secs_f64()))
}

fn picked() -> Vec<PathBuf> {
    let step = env_num("VECTRE_STRINGS_STEP", 20) as usize;
    let sys = Path::new(r"C:\Windows\System32");
    let mut dlls: Vec<PathBuf> = std::fs::read_dir(sys)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")))
                .collect()
        })
        .unwrap_or_default();
    dlls.sort_by_key(|p| p.file_name().map(|n| n.to_ascii_lowercase()));
    let mut out: Vec<PathBuf> =
        ["user32.dll", "shell32.dll", "kernel32.dll", "combase.dll", "mshtml.dll"]
            .iter()
            .map(|n| sys.join(n))
            .filter(|p| p.is_file())
            .collect();
    let sampled: Vec<PathBuf> = dlls
        .into_iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= 32 << 20))
        .filter(|p| pairs::native_x64(p))
        .step_by(step.max(1))
        .filter(|p| !out.contains(p))
        .collect();
    out.extend(sampled);
    if let Ok(list) = std::env::var("VECTRE_STRINGS_EXTRA") {
        out.extend(list.split(';').filter(|s| !s.is_empty()).map(PathBuf::from));
    }
    out
}

#[test]
#[ignore = "measurement: cargo xtask measure strings"]
fn strings_by_kind_and_source() {
    let tag = std::env::var("VECTRE_STRINGS_TAG").unwrap_or_else(|_| "run".into());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/strings-measure").join(&tag);
    std::fs::create_dir_all(&dir).unwrap();
    let mut summary = String::new();
    let mut total: BTreeMap<String, usize> = BTreeMap::new();
    for path in picked() {
        let label = path.file_name().unwrap().to_string_lossy().into_owned();
        let run = std::panic::catch_unwind(|| collect(&path));
        let (strings, secs) = match run {
            Ok(Some(v)) => v,
            Ok(None) => {
                let _ = writeln!(summary, "{label}: does not open");
                continue;
            }
            Err(_) => {
                let _ = writeln!(summary, "{label}: PANICKED");
                continue;
            }
        };
        let mut file = String::new();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for (s, source) in &strings {
            let _ = writeln!(
                file,
                "{:#x}\t{:?}\t{source}\t{}",
                s.addr,
                s.kind,
                s.text.escape_default()
            );
            *counts.entry(format!("{source}/{:?}", s.kind)).or_default() += 1;
        }
        std::fs::write(dir.join(format!("{label}.tsv")), file).unwrap();
        let line: Vec<String> = counts.iter().map(|(k, n)| format!("{k} {n}")).collect();
        let _ = writeln!(summary, "{label} ({secs:.2} s): {}", line.join(", "));
        for (k, n) in counts {
            *total.entry(k).or_default() += n;
        }
    }
    let line: Vec<String> = total.iter().map(|(k, n)| format!("{k} {n}")).collect();
    let _ = writeln!(summary, "TOTAL: {}", line.join(", "));
    std::fs::write(dir.join("summary.txt"), &summary).unwrap();
    eprintln!("STRINGS measure ({tag}) -> {}\n{summary}", dir.display());
}
