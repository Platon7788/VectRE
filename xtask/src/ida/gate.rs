//! Ворота `ida_parity` (LST-3): сверка с IDA на фикстурах корпуса
//! (`xtask/tests/fixtures/ida/<бинарь>.ida.jsonl` — экспорт IDA 9.2, бинарь
//! и его PDB — в `corpus/build`), без IDA на машине.
//!
//! Храповик `recorded.txt` держит метрики трёх видов:
//! - `gate` — VectRE против правды (PDB): полнота и точность функций, число
//!   ложных, верные концы тел, «код или нет» — чья правда. Регресс —
//!   ошибка; улучшение — тоже, пока храповик не перезаписан
//!   (`VECTRE_IDA_PARITY_RECORD=1 cargo test -p xtask ida_parity`);
//! - `ida` — IDA против той же правды, для сравнения: экспорт и правда
//!   неизменны, сдвиг значит, что сменилась фикстура;
//! - `info` — совпадение с IDA (длины, мнемоники, виды операндов, имена
//!   кадра, ссылки): печатается, ворот не держит — совпасть с IDA не цель.
//!
//! Имена в операндах — ворота `ida_names_gate` в `vect-ui` (им нужен
//! листинг GUI).

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::corpus::repo_root;

const RECORD_ENV: &str = "VECTRE_IDA_PARITY_RECORD";

/// Вид метрики и куда лучше.
fn kind_of(metric: &str) -> (&'static str, bool) {
    match metric {
        "functions.ours.false" | "code.ida_right" => ("gate", false),
        "functions.ours.recall"
        | "functions.ours.precision"
        | "functions.ours.end_right"
        | "code.ours_right" => ("gate", true),
        "functions.ida.recall"
        | "functions.ida.precision"
        | "functions.ida.end_right"
        | "functions.ida.false" => ("ida", true),
        _ => ("info", true),
    }
}

fn fixtures() -> Vec<PathBuf> {
    let dir = repo_root().join("xtask").join("tests").join("fixtures").join("ida");
    let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("xtask/tests/fixtures/ida")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(".ida.jsonl"))
        .collect();
    v.sort();
    v
}

fn run() -> Vec<(String, String, f64)> {
    let mut rows = Vec::new();
    for fx in fixtures() {
        let name = fx.file_name().and_then(|n| n.to_str()).expect("name").to_owned();
        let stem = name.trim_end_matches(".ida.jsonl");
        let binary = repo_root().join("corpus").join("build").join(format!("{stem}.exe"));
        assert!(binary.is_file(), "{}: the corpus binary of a fixture", binary.display());
        let rep = super::compare(&binary, &fx, None, None, 0, 0).expect("compare");
        for (k, v) in rep.metrics {
            rows.push((stem.to_owned(), k, v));
        }
    }
    rows
}

fn fmt(v: f64) -> String {
    if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v:.6}") }
}

#[test]
fn ida_parity() {
    let rows = run();
    assert!(!rows.is_empty(), "no IDA fixtures");
    let path =
        repo_root().join("xtask").join("tests").join("fixtures").join("ida").join("recorded.txt");
    if std::env::var_os(RECORD_ENV).is_some() {
        let mut text =
            String::from("# ida_parity (xtask): binary\tmetric\tvalue\tkind (gate | ida | info)\n");
        for (b, m, v) in &rows {
            text.push_str(&format!("{b}\t{m}\t{}\t{}\n", fmt(*v), kind_of(m).0));
        }
        std::fs::write(&path, text).expect("write recorded.txt");
        return;
    }
    let old: BTreeMap<(String, String), f64> = std::fs::read_to_string(&path)
        .expect("recorded.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            ((c[0].to_owned(), c[1].to_owned()), c[2].parse().expect("a number"))
        })
        .collect();
    let mut problems = Vec::new();
    for (b, m, now) in &rows {
        let (kind, higher_better) = kind_of(m);
        if kind == "info" {
            continue;
        }
        let Some(&was) = old.get(&(b.clone(), m.clone())) else {
            problems.push(format!("{b} {m}: not recorded ({RECORD_ENV}=1)"));
            continue;
        };
        // Записано с шестью знаками.
        if (now - was).abs() < 1e-6 {
            continue;
        }
        let worse = if higher_better { *now < was } else { *now > was };
        problems.push(match (kind, worse) {
            ("ida", _) => {
                format!("{b} {m}: IDA side moved {was} -> {now} — the fixture or the truth changed")
            }
            (_, true) => format!("REGRESSION vs truth {b} {m}: {} -> {}", fmt(was), fmt(*now)),
            _ => {
                format!("improved {b} {m}: {} -> {} — tighten: {RECORD_ENV}=1", fmt(was), fmt(*now))
            }
        });
    }
    for (b, m, now) in rows.iter().filter(|(_, m, _)| kind_of(m).0 == "info") {
        eprintln!("ida_parity info {b} {m} = {}", fmt(*now));
    }
    assert!(problems.is_empty(), "ida_parity:\n{}", problems.join("\n"));
}

#[test]
fn metric_kinds_gate_only_truth() {
    assert_eq!(kind_of("functions.ours.recall"), ("gate", true));
    assert_eq!(kind_of("functions.ours.false"), ("gate", false));
    assert_eq!(kind_of("code.ida_right"), ("gate", false));
    assert_eq!(kind_of("functions.ida.precision"), ("ida", true));
    assert_eq!(kind_of("functions.ours.count").0, "info");
    assert_eq!(kind_of("insns.same_mnem").0, "info");
    assert_eq!(kind_of("frames.agree").0, "info");
    assert_eq!(kind_of("xrefs.ida_found_by_ours").0, "info");
}
