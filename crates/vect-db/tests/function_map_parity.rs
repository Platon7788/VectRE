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
            vect_image::test_input::missing(format_args!("{path}: not present"));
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

/// Таблица доверия P7.3 (§7.3 плана), **только замер**: обнаружение VectRE
/// (`discover_functions_checked`, тот же обход) с семенами и границами из
/// карты вместо `Image::seed_entries`/`.pdata` — против того, что находит
/// `functions()` сегодня. Конвейер не меняется.
///
/// Доверенные: `Pdata`, `Seed(EntryPoint|DllMain|Export|TlsCallback|
/// GuardCfFunction|SeHandler|ScopeFilter|ScopeHandler|ExceptionHandler)`,
/// `DirectCall`, `ImportThunk`, `DelayLoadStub`. Проверяемые:
/// `Seed(CxxFunclet)`, `VtableSlot`, `RelocatedPointer`, `candidates()`, плюс
/// наши `PointerTable` (расхождение 3) и `ScopeFilter`/`ScopeHandler` с
/// именами IMG-3 (расхождение 5). Границы — `extent` и `fragments`.
/// `GuardEhContinuation`/`GuardLongJumpTarget` не сеются (строка 1).
#[test]
#[ignore = "R7 stage 3 measurement only; run explicitly in release"]
fn discovery_seeded_from_the_function_map_against_todays_functions() {
    use vect_analysis::discover_functions_checked;
    use vect_db::PageSource;
    use vect_db::queries::disassembler;
    use vect_image::SeedKind;

    const TRUSTED: &[&str] = &[
        "Pdata",
        "DirectCall",
        "ImportThunk",
        "DelayLoadStub",
        "Seed(EntryPoint)",
        "Seed(DllMain)",
        "Seed(Export)",
        "Seed(TlsCallback)",
        "Seed(GuardCfFunction)",
        "Seed(SeHandler)",
        "Seed(ScopeFilter)",
        "Seed(ScopeHandler)",
        "Seed(ExceptionHandler)",
    ];
    let mut inputs: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = corpus_pairs()
        .into_iter()
        .map(|(exe, pdb)| {
            let name = exe.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&exe).unwrap(), Some(std::fs::read(&pdb).unwrap()))
        })
        .collect();
    for path in [
        r"C:\Windows\System32\kernelbase.dll",
        r"C:\Windows\System32\combase.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\shell32.dll",
    ] {
        if let Ok(file) = std::fs::read(path) {
            inputs.push((path.to_owned(), file, None));
        }
    }
    let (mut corpus_today, mut corpus_map) = ((0usize, 0usize, 0usize), (0usize, 0usize, 0usize));
    for (name, file, pdb) in inputs {
        let (db, img) = vect_db::open(&file).unwrap();
        let today: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let map = FunctionMap::of_file(&file).expect("map");
        let image = img.parsed(&db);
        let base = image.base();
        let va = |rva: u32| base + u64::from(rva);

        let mut seeds: Vec<u64> = Vec::new();
        let mut checked: Vec<u64> = Vec::new();
        let mut bounds: Vec<(u64, u64)> = Vec::new();
        for f in map.functions() {
            let kinds: BTreeSet<String> = f.evidence.iter().map(evidence_kind).collect();
            if kinds.iter().any(|k| TRUSTED.contains(&k.as_str())) {
                seeds.push(va(f.start));
            } else if !kinds.is_empty() {
                checked.push(va(f.start));
            }
            if let Some(e) = &f.extent {
                bounds.push((va(e.start), va(e.end)));
            }
            bounds.extend(f.fragments.iter().map(|r| (va(r.start), va(r.end))));
        }
        checked.extend(map.candidates().iter().map(|c| va(c.start)));
        for s in image.seed_entries() {
            match s.kind {
                SeedKind::PointerTable => checked.push(s.addr),
                SeedKind::ScopeFilter | SeedKind::ScopeHandler => seeds.push(s.addr),
                _ => {}
            }
        }
        // Как `queries::functions`: проверяемый адрес сеется, но проходит
        // проверку кода, только если его не назвал доверенный источник.
        seeds.sort_unstable();
        seeds.dedup();
        checked.sort_unstable();
        checked.dedup();
        checked.retain(|a| seeds.binary_search(a).is_err());
        let mut all_seeds = seeds.clone();
        all_seeds.extend(&checked);
        bounds.sort_unstable();
        bounds.dedup();
        let bounds = vect_analysis::clamp_overlapping_bounds(&bounds);
        let dis = disassembler(image.bits());
        let via_map: BTreeSet<u64> = discover_functions_checked(
            &PageSource::new(&db, img),
            &dis,
            &all_seeds,
            &checked,
            &bounds,
            vect_db::queries::function_chunks(&db, img),
        )
        .into_iter()
        .collect();

        let (gained, lost) =
            (via_map.difference(&today).count(), today.difference(&via_map).count());
        let gained_sample: Vec<String> = via_map
            .difference(&today)
            .take(3)
            .map(|&a| {
                let d = dis.decode_at(&image.bytes_at(a, 16).unwrap_or_default(), a);
                format!("{a:#x} `{}`", d.text)
            })
            .collect();
        match pdb {
            Some(pdb) => {
                let truth: BTreeSet<u64> =
                    pdb_functions(&pdb, base).unwrap().iter().map(|f| f.addr).collect();
                let hit = |s: &BTreeSet<u64>| s.intersection(&truth).count();
                let beyond = |s: &BTreeSet<u64>| s.difference(&truth).count();
                corpus_today.0 += hit(&today);
                corpus_today.1 += beyond(&today);
                corpus_map.0 += hit(&via_map);
                corpus_map.1 += beyond(&via_map);
                corpus_today.2 += truth.len();
                corpus_map.2 += truth.len();
                if gained + lost > 0 {
                    eprintln!(
                        "{name}: today {} (PDB hit {}, beyond {}), via map {} (PDB hit {}, beyond {}); +{gained} -{lost} {gained_sample:?}",
                        today.len(),
                        hit(&today),
                        beyond(&today),
                        via_map.len(),
                        hit(&via_map),
                        beyond(&via_map)
                    );
                }
            }
            None => eprintln!(
                "{name}: today {}, via map {}; +{gained} -{lost} {gained_sample:?}",
                today.len(),
                via_map.len()
            ),
        }
    }
    eprintln!(
        "corpus total: today PDB hit {}/{} beyond {}; via map PDB hit {}/{} beyond {}",
        corpus_today.0, corpus_today.2, corpus_today.1, corpus_map.0, corpus_map.2, corpus_map.1
    );
}
