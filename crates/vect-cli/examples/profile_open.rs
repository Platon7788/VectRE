//! Профилировщик пути открытия образа. Воспроизводит те же шаги, что
//! `vect-ui` в `load_functions` (`worker/discovery.rs`), с явным замером времени
//! каждой стадии — чтобы понять, где 25-30 минут на большом бинаре.
//!
//! Запуск:
//! ```
//! cargo run --release --example profile_open -p vect-cli -- <path>
//! ```
//!
//! Стадии: parse (`open_path_with_pdb`), seeds (entry+exports+guard+pdata+
//! scope/cxx через `Image::seed_entries` + `function_bounds`), discovery
//! (`functions_of`), pdb (`vect_symbols::pdb_functions`), catalog
//! (imports+exports+types).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, bail};
use vect_db::queries::{function_bounds, functions as functions_of};
use vect_db::{open_path_with_pdb, sidecar_pdb};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("usage: profile_open <path-to-pe>");
    }
    let path = PathBuf::from(&args[1]);
    if !path.is_file() {
        bail!("not a file: {}", path.display());
    }
    let size = std::fs::metadata(&path)?.len();
    println!("== profile_open ==");
    println!("file : {}", path.display());
    println!("size : {} bytes ({:.1} MB)", size, size as f64 / 1_048_576.0);

    // ─── PE parse + PDB attach ─────────────────────────────────────────
    let t = Instant::now();
    let pdb = sidecar_pdb(&path);
    let pdb_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "pdb sidecar read : {:>10.1} ms  ({} bytes)",
        pdb_ms,
        pdb.as_deref().map_or(0, <[u8]>::len)
    );

    let t = Instant::now();
    let (db, img) = open_path_with_pdb(&path, pdb.as_deref())?;
    let parse_ms = t.elapsed().as_secs_f64() * 1000.0;
    let parsed = img.parsed(&db);
    let bits = parsed.bits();
    let n_sections = parsed.sections().len();
    let n_exports = parsed.exports_slice().len();
    println!(
        "PE parse         : {:>10.1} ms  ({}-bit, {} sections, {} exports)",
        parse_ms, bits, n_sections, n_exports
    );

    // ─── seed enumeration (Image::seed_entries + function_bounds) ─────
    // Это то, что `queries::functions` делает ДО `discover_functions`.
    let t = Instant::now();
    let n_seeds = parsed.seed_entries().len();
    let seed_entries_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("seed_entries     : {:>10.1} ms  ({} seeds)", seed_entries_ms, n_seeds);

    let t = Instant::now();
    let n_bounds = function_bounds(&db, img).len();
    let bounds_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("function_bounds  : {:>10.1} ms  ({} pdata entries)", bounds_ms, n_bounds);

    // ─── discovery (functions_of) — обычно основной hotspot ────────────
    let t = Instant::now();
    let found = functions_of(&db, img);
    let discovery_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("discovery        : {:>10.1} ms  ({} functions)", discovery_ms, found.len());

    // ─── PDB names ────────────────────────────────────────────────────
    let base = parsed.base();
    let t = Instant::now();
    let pdb_names = match img.pdb(&db) {
        Some(bytes) => match vect_symbols::pdb_functions(bytes, base) {
            Ok(fns) => fns.len(),
            Err(_) => 0,
        },
        None => 0,
    };
    let pdb_names_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("pdb_functions    : {:>10.1} ms  ({} names)", pdb_names_ms, pdb_names);

    // ─── catalog (imports/exports/types) ──────────────────────────────
    let t = Instant::now();
    let n_imports = parsed.imports_slice().len();
    let n_exports = parsed.exports_slice().len();
    let catalog_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "catalog imp+exp  : {:>10.1} ms  ({} imports, {} exports)",
        catalog_ms, n_imports, n_exports
    );

    // ─── total ────────────────────────────────────────────────────────
    let total_ms =
        pdb_ms + parse_ms + seed_entries_ms + bounds_ms + discovery_ms + pdb_names_ms + catalog_ms;
    println!("──────────────────────────────────────────");
    println!("total            : {:>10.1} ms  ({:.2} s)", total_ms, total_ms / 1000.0);
    println!();
    println!("top hotspots (by ms):");
    let mut phases: Vec<(&str, f64)> = vec![
        ("pdb sidecar", pdb_ms),
        ("PE parse", parse_ms),
        ("seed_entries", seed_entries_ms),
        ("function_bounds", bounds_ms),
        ("discovery", discovery_ms),
        ("pdb_functions", pdb_names_ms),
        ("catalog", catalog_ms),
    ];
    phases.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
    for (name, ms) in &phases {
        println!("  {:>20} : {:>10.1} ms ({:>5.1}%)", name, ms, 100.0 * ms / total_ms);
    }
    Ok(())
}
