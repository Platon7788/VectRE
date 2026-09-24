//! R7 стадия 0 (план `docs/superpowers/plans/2026-09-24-rdex-integration.md`,
//! §7.3 P7.0): `rdex::facts::FunctionMap` против наших семян и против
//! PDB-правды корпуса — без изменения поведения, только таблица.
//!
//! ```text
//! cargo test -p vect-db --release --test function_map_parity -- --ignored --nocapture
//! ```
//!
//! Печатает: по родам доказательства карты — сколько начал, сколько из них
//! в PDB и сколько находит наше обнаружение; по родам наших семян — то же
//! против карты; начала только у нас / только у карты; кандидаты карты;
//! время `FunctionMap::of_file` против `vect_db::open` + `functions`.
//! Числа решают строки 1, 2 и 6 таблицы расхождений плана (§7.2).

mod common;
use common::corpus::*;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use rdex::facts::{Evidence, FunctionMap};
use vect_db::queries::functions;
use vect_symbols::pdb_functions;

/// Строка таблицы: сколько, сколько в PDB, сколько находит другая сторона.
#[derive(Default)]
struct Row {
    n: usize,
    in_pdb: usize,
    in_other: usize,
    in_pdb_not_other: usize,
}

impl Row {
    fn add(&mut self, in_pdb: bool, in_other: bool) {
        self.n += 1;
        self.in_pdb += usize::from(in_pdb);
        self.in_other += usize::from(in_other);
        self.in_pdb_not_other += usize::from(in_pdb && !in_other);
    }
}

/// Род доказательства без полезной нагрузки: `Pdata`, `Seed(GuardCfFunction)`,
/// `DirectCall`, … (`#[non_exhaustive]` — по `Debug`, не по `match`).
fn evidence_kind(e: &Evidence) -> String {
    let text = format!("{e:?}");
    let cut = |s: &str| -> String { s.split(['{', '(', ' ']).next().unwrap_or(s).to_owned() };
    match e {
        Evidence::Seed(kind) => format!("Seed({})", cut(&format!("{kind:?}"))),
        _ => cut(&text),
    }
}

fn print_table(title: &str, other: &str, rows: &BTreeMap<String, Row>) {
    eprintln!("\n{title}");
    eprintln!(
        "  {:<34} {:>7} {:>7} {:>9} {:>14}",
        "kind",
        "n",
        "in PDB",
        format!("in {other}"),
        format!("PDB, not {other}")
    );
    for (k, r) in rows {
        eprintln!(
            "  {:<34} {:>7} {:>7} {:>9} {:>14}",
            k, r.n, r.in_pdb, r.in_other, r.in_pdb_not_other
        );
    }
}

#[test]
#[ignore = "R7 stage 0 measurement over the corpus; run explicitly in release"]
fn function_map_against_our_seeds_and_the_pdb() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut by_evidence: BTreeMap<String, Row> = BTreeMap::new();
    let mut by_seed: BTreeMap<String, Row> = BTreeMap::new();
    let mut map_only = Row::default();
    let mut ours_only = Row::default();
    let mut both = 0usize;
    let mut candidates = Row::default();
    let mut map_only_sample: Vec<String> = Vec::new();
    let (mut t_map, mut t_open) = (Duration::ZERO, Duration::ZERO);

    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let file = std::fs::read(&exe).unwrap();
        let t0 = Instant::now();
        let map = FunctionMap::of_file(&file).expect("the map of a corpus exe");
        t_map += t0.elapsed();
        let t0 = Instant::now();
        let (db, img) = vect_db::open(&file).unwrap();
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        t_open += t0.elapsed();
        let image = img.parsed(&db);
        let base = image.base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let truth: BTreeSet<u64> =
            pdb_functions(&pdb_bytes, base).unwrap().iter().map(|f| f.addr).collect();

        // Карта: начала по родам доказательства (одно начало — во всех своих
        // родах), «найдено ли нашим обнаружением».
        let map_starts: BTreeSet<u64> =
            map.functions().iter().map(|f| base + u64::from(f.start)).collect();
        for f in map.functions() {
            let va = base + u64::from(f.start);
            let kinds: BTreeSet<String> = f.evidence.iter().map(evidence_kind).collect();
            for k in kinds {
                by_evidence.entry(k).or_default().add(truth.contains(&va), found.contains(&va));
            }
        }
        for c in map.candidates() {
            let va = base + u64::from(c.start);
            candidates.add(truth.contains(&va), found.contains(&va));
        }

        // Наши семена по родам против начал карты.
        let mut ours: Vec<(String, u64)> = Vec::new();
        ours.extend(image.entry_point().map(|a| ("entry_point".to_owned(), a)));
        ours.extend(image.exports_slice().iter().map(|e| ("export".to_owned(), e.addr)));
        ours.extend(image.seed_entries().iter().map(|s| (format!("{:?}", s.kind), s.addr)));
        ours.extend(
            image
                .function_bounds_slice()
                .iter()
                .filter(|b| b.parent.is_none())
                .map(|b| (".pdata".to_owned(), b.start)),
        );
        for (k, a) in &ours {
            by_seed.entry(k.clone()).or_default().add(truth.contains(a), map_starts.contains(a));
        }

        for &a in map_starts.difference(&found) {
            map_only.add(truth.contains(&a), false);
            if truth.contains(&a) && map_only_sample.len() < 12 {
                map_only_sample.push(format!("{name} {a:#x}"));
            }
        }
        for &a in found.difference(&map_starts) {
            ours_only.add(truth.contains(&a), false);
        }
        both += found.intersection(&map_starts).count();
    }

    print_table(
        "FunctionMap starts by evidence (other = VectRE functions())",
        "ours",
        &by_evidence,
    );
    print_table("VectRE seeds by kind (other = FunctionMap starts)", "map", &by_seed);
    eprintln!("\nstarts in both: {both}");
    eprintln!(
        "map only: {} ({} in PDB); VectRE only: {} ({} in PDB)",
        map_only.n, map_only.in_pdb, ours_only.n, ours_only.in_pdb
    );
    eprintln!("map-only starts that the PDB has (sample): {map_only_sample:?}");
    eprintln!(
        "candidates: {} ({} in PDB, {} found by VectRE)",
        candidates.n, candidates.in_pdb, candidates.in_other
    );
    eprintln!(
        "time: FunctionMap::of_file {:.1} ms, vect_db::open + functions {:.1} ms (whole corpus)",
        t_map.as_secs_f64() * 1e3,
        t_open.as_secs_f64() * 1e3
    );
}

/// Корпус собран без `/guard:cf`, TLS и C++ EH — строки 1, 2 и 6 таблицы
/// расхождений он не проверяет. System32 (C++ с EH, Guard CF): PDB нет, так
/// что только карта против нашего обнаружения и наших семян по родам.
#[test]
#[ignore = "R7 stage 0 measurement over System32; run explicitly in release"]
fn function_map_against_our_discovery_on_system_images() {
    const IMAGES: &[&str] = &[
        r"C:\Windows\System32\kernelbase.dll",
        r"C:\Windows\System32\combase.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\shell32.dll",
    ];
    let mut by_evidence: BTreeMap<String, Row> = BTreeMap::new();
    let mut by_seed: BTreeMap<String, Row> = BTreeMap::new();
    let (mut map_only, mut ours_only, mut both) = (0usize, 0usize, 0usize);
    let mut candidates = Row::default();
    for path in IMAGES {
        let Ok(file) = std::fs::read(path) else {
            eprintln!("skipping {path}: not present");
            continue;
        };
        let t0 = Instant::now();
        let map = FunctionMap::of_file(&file).expect("a system image's map");
        let t_map = t0.elapsed();
        let t0 = Instant::now();
        let (db, img) = vect_db::open(&file).unwrap();
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let t_ours = t0.elapsed();
        let image = img.parsed(&db);
        let base = image.base();
        let map_starts: BTreeSet<u64> =
            map.functions().iter().map(|f| base + u64::from(f.start)).collect();
        for f in map.functions() {
            let va = base + u64::from(f.start);
            let kinds: BTreeSet<String> = f.evidence.iter().map(evidence_kind).collect();
            for k in kinds {
                // «in PDB» здесь не знаем: колонка остаётся нулём.
                by_evidence.entry(k).or_default().add(false, found.contains(&va));
            }
        }
        for c in map.candidates() {
            candidates.add(false, found.contains(&(base + u64::from(c.start))));
        }
        for s in image.seed_entries() {
            by_seed
                .entry(format!("{:?}", s.kind))
                .or_default()
                .add(found.contains(&s.addr), map_starts.contains(&s.addr));
        }
        let (m, o, b) = (
            map_starts.difference(&found).count(),
            found.difference(&map_starts).count(),
            found.intersection(&map_starts).count(),
        );
        eprintln!(
            "{path}: map {} starts ({} candidates) in {:.0} ms; VectRE {} in {:.0} ms; both {b}, map only {m}, VectRE only {o}",
            map_starts.len(),
            map.candidates().len(),
            t_map.as_secs_f64() * 1e3,
            found.len(),
            t_ours.as_secs_f64() * 1e3
        );
        (map_only, ours_only, both) = (map_only + m, ours_only + o, both + b);
    }
    print_table(
        "FunctionMap starts by evidence (other = VectRE functions())",
        "ours",
        &by_evidence,
    );
    // Здесь «in PDB» = «найдено нашим обнаружением», «in map» = «начало карты».
    print_table("VectRE seed_entries by kind (in PDB := in our functions())", "map", &by_seed);
    eprintln!("\nboth {both}; map only {map_only}; VectRE only {ours_only}");
    eprintln!("candidates: {} ({} found by VectRE)", candidates.n, candidates.in_other);
}
