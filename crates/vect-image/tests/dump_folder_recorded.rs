//! Записанные векторы паритета папок дампа (rdex 2a2, `DumpFolder::load`;
//! `cargo xtask measure dump_folder_recorded`). Без порогов: обходит каждый
//! `dump_manifest.json` под `VECTRE_DUMP_ROOT` (иначе `D:\Dll_DUMP`), открывает
//! папку (дверь rdex, F24; только чтение) и пишет один TSV в
//! `VECTRE_DFREC_OUT` (иначе `target/tmp/dump_folder_recorded.tsv`).
//!
//! Строки TSV (поля через табуляцию, папки по пути, куски по базе, затем
//! по имени — порядок не зависит от обхода каталога):
//! - `F folder schema key_v1 key pieces diag_total` — папка; `key_v1` —
//!   ключ до F24 (`SnapshotKeys::legacy`: должен совпасть с колонкой `key`
//!   записи 182338d7), `key` — ключ rdex V2
//!   ([`snapshot_keys`]) в hex либо `refused:<код>` (тогда `schema` и
//!   счёты — `-`);
//! - `P folder kind base size file mapped name` — кусок: `module` или
//!   `region` (`file` — `-`, если регион не записан);
//! - `D folder code count` — диагностики папки (`PE028…` rdex, наш
//!   `RGN0038`) по коду.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use vect_image::{Cancel, Image, MANIFEST_NAME, snapshot_keys, test_input};

const OWNER_ROOT: &str = r"D:\Dll_DUMP";

fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let path = e.path();
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            if path.join(MANIFEST_NAME).is_file() {
                out.push(path);
            } else {
                manifests(&path, out);
            }
        }
    }
}

/// Код в строке диагностики или отказа: первое слово `RGN…`/`PE…` с
/// цифрами (`not a usable dump folder: RGN0003: …` → `RGN0003`); нет —
/// текст до первого `:`.
fn code(line: &str) -> &str {
    line.split([':', ' '])
        .find(|w| {
            let digits = w.strip_prefix("RGN").or_else(|| w.strip_prefix("PE"));
            digits.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        })
        .unwrap_or_else(|| line.split(':').next().unwrap_or(line).trim())
}

/// Счёт сгруппированной строки `RGN…: summary (N): примеры` — первое
/// ` (<цифры>): `; без него — одна.
fn count(line: &str) -> usize {
    let mut rest = line;
    while let Some(i) = rest.find(" (") {
        rest = &rest[i + 2..];
        if let Some((n, _)) = rest.split_once("): ")
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
        {
            return n.parse().unwrap_or(1);
        }
    }
    1
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn record(dir: &Path, out: &mut String) -> String {
    let name = dir.display();
    let image = match Image::open_path_with(dir, &Cancel::none()) {
        Ok(image) => image,
        Err(e) => {
            let c = e.to_string();
            let _ = writeln!(out, "F\t{name}\t-\t-\trefused:{}\t-\t-", code(&c));
            return format!("{name}: refused {}", code(&c));
        }
    };
    let Some(info) = image.dump_meta().and_then(|m| m.snapshot.as_deref()) else {
        let _ = writeln!(out, "F\t{name}\t-\t-\trefused:no-passport\t-\t-");
        return format!("{name}: no passport");
    };
    let (key_v1, key) = match snapshot_keys(dir) {
        Ok(k) => (k.legacy.map_or_else(|| "-".to_owned(), |l| hex(&l)), hex(&k.key)),
        Err(e) => ("-".to_owned(), format!("refused:{}", code(&e.to_string()))),
    };
    let mut pieces: Vec<(u64, String, String)> = Vec::new();
    for m in &info.modules {
        pieces.push((
            m.base,
            m.name.clone(),
            format!("module\t{:#x}\t{}\t{}\t{}\t{}", m.base, m.size, m.file, m.mapped, m.name),
        ));
    }
    for r in &info.regions {
        let file = r.file.as_deref().unwrap_or("-");
        pieces.push((
            r.base,
            file.to_owned(),
            format!("region\t{:#x}\t{}\t{file}\t{}\t-", r.base, r.size, r.mapped),
        ));
    }
    pieces.sort();
    let mut rgn: BTreeMap<String, usize> = BTreeMap::new();
    let folder_code = |l: &&String| l.starts_with("RGN") || code(l).starts_with("PE028");
    for line in image.diagnostics().iter().filter(folder_code) {
        *rgn.entry(code(line).to_owned()).or_default() += count(line);
    }
    let total: usize = rgn.values().sum();
    let _ = writeln!(
        out,
        "F\t{name}\t{}\t{key_v1}\t{key}\t{}\t{total}",
        info.schema_version,
        pieces.len()
    );
    for (_, _, row) in &pieces {
        let _ = writeln!(out, "P\t{name}\t{row}");
    }
    for (c, n) in &rgn {
        let _ = writeln!(out, "D\t{name}\t{c}\t{n}");
    }
    let rgn_list: Vec<String> = rgn.iter().map(|(c, n)| format!("{c}×{n}")).collect();
    format!(
        "{name}: v{} key {} (v1 {}) pieces {} diag {total} [{}]",
        info.schema_version,
        key.get(..16).unwrap_or(&key),
        key_v1.get(..16).unwrap_or(&key_v1),
        pieces.len(),
        rgn_list.join(", ")
    )
}

#[test]
#[ignore = "measure: every real dump folder (cargo xtask measure dump_folder_recorded)"]
fn record_every_dump_folder() {
    let root = std::env::var_os("VECTRE_DUMP_ROOT")
        .map_or_else(|| PathBuf::from(OWNER_ROOT), PathBuf::from);
    if !root.is_dir() {
        test_input::missing(format_args!("dump root {}", root.display()));
        return;
    }
    let mut dirs = Vec::new();
    manifests(&root, &mut dirs);
    dirs.sort();
    let mut out = String::from(
        "# dump_folder_recorded v2: F folder schema key_v1 key pieces diag_total | P folder kind base size file mapped name | D folder code count\n",
    );
    for dir in &dirs {
        println!("{}", record(dir, &mut out));
    }
    let path = std::env::var_os("VECTRE_DFREC_OUT").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/tmp/dump_folder_recorded.tsv")
        },
        PathBuf::from,
    );
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("output directory");
    }
    std::fs::write(&path, out).expect("TSV written");
    println!("{} folders → {}", dirs.len(), path.display());
}
