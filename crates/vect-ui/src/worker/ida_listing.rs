//! LST-3: наш листинг для сверки имён с IDA — строки инструкций чанков, как
//! их строит GUI (`build_chunk`), во всех трёх формах имени.
//!
//! - `ida_names_gate` — ворота имён на фикстурах корпуса
//!   (`xtask/tests/fixtures/ida/*.ida.jsonl`, экспорт IDA 9.2): вердикты
//!   расхождений против правды байтов (`proof.rs`), храповик
//!   `recorded-names.txt` (`VECTRE_IDA_PARITY_RECORD=1` перезаписывает);
//!   совпадение с IDA само по себе не ворота.
//!   Прежняя область без PDB и текущая с проверенным PDB имеют отдельные
//!   строки храповика; подключение символов не теряет прежние инструкции.
//! - `ida_listing_dump` (`#[ignore]`) — дамп `OurLine` для
//!   `cargo xtask compare-ida`: `VECTRE_IDA_LISTING=<бинарь>`,
//!   `VECTRE_IDA_LISTING_OUT=<файл>`.
//!
//! Разбор экспорта, доказательства и сверка — общие с `xtask` файлы
//! (`#[path]` наружу крейта, как общие фикстуры тестов).

// `export.rs` сам разрешает `dead_code` (зеркало схемы целиком).
#[path = "../../../../xtask/src/ida/export.rs"]
mod export;
#[allow(dead_code)]
#[path = "../../../../xtask/src/ida/names.rs"]
mod names;
#[allow(dead_code)]
#[path = "../../../../xtask/src/ida/proof.rs"]
mod proof;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use egui_listing::{LineKind, LinkTarget, TokenClass};
use vect_db::NameDisplay;

use super::ChunkProbe;
use crate::line_build::code_text;
use crate::listing_doc::{CHUNK, ListingDoc};

use names::{NameStats, OurLine, OurRef};

/// Адрес, который называет токен операнда (имя функции, метка, строка).
fn target_of(t: &egui_listing::Token) -> Option<u64> {
    if !matches!(t.class, TokenClass::Symbol | TokenClass::Label | TokenClass::String) {
        return None;
    }
    match t.link {
        Some(LinkTarget::Address(a) | LinkTarget::StringLit(a)) => Some(a),
        Some(LinkTarget::Symbol(s)) => Some(s.0),
        Some(LinkTarget::XrefList(_)) | None => t.symbol.map(|s| s.0),
    }
}

/// Строки инструкций кода, доказанного discovery (без приглушённой
/// линейной развёртки), всех исполняемых секций.
fn our_lines(probe: &ChunkProbe) -> Vec<OurLine> {
    probe.finish_discovery();
    let _ = probe.code_refs();
    // Имена функций — как у GUI (`names_arc` → `fold_names`): без них
    // ворота меряли листинг, в котором вызовы названы `sub_…` (VERIFY-1).
    let names = probe.folded_names();
    let mut out: BTreeMap<u64, OurLine> = BTreeMap::new();
    for s in probe.sections().iter().filter(|s| s.executable) {
        let mut key = ListingDoc::chunk_key(s.start);
        while key < s.end {
            let [short, full, mangled] =
                [NameDisplay::Short, NameDisplay::Full, NameDisplay::Mangled]
                    .map(|m| probe.chunk_named(key, m, &names).0);
            assert!(
                short.len() == full.len() && short.len() == mangled.len(),
                "chunk {key:#x}: the name mode changed the line count"
            );
            for ((l, f), m) in short.iter().zip(&full).zip(&mangled) {
                let Some(ea) = l.address.filter(|_| l.kind == LineKind::Instruction && !l.dim)
                else {
                    continue;
                };
                let refs = l
                    .operands
                    .iter()
                    .zip(&f.operands)
                    .zip(&m.operands)
                    .filter_map(|((ts, tf), tm)| {
                        Some(OurRef {
                            to: target_of(ts)?,
                            short: ts.text.to_string(),
                            full: tf.text.to_string(),
                            mangled: tm.text.to_string(),
                        })
                    })
                    .collect();
                let len = u8::try_from(l.bytes.len()).unwrap_or(u8::MAX);
                out.insert(ea, OurLine { ea, len, text: code_text(l), refs });
            }
            key += CHUNK;
        }
    }
    out.into_values().collect()
}

/// Сверка имён одного бинаря с экспортом IDA.
fn compare(
    binary: &Path,
    export: &export::Export,
    cap: usize,
    attach_pdb: bool,
) -> (NameStats, BTreeMap<u64, u8>) {
    let probe =
        if attach_pdb { ChunkProbe::open(binary) } else { ChunkProbe::open_without_pdb(binary) };
    let lines = our_lines(&probe);
    let (db, img) = probe.db_img();
    let ptr_relocs = vect_db::pointer_relocations(db, img).sites.clone();
    let code_relocs = vect_db::code_relocations(db, img).sites.clone();
    let proof =
        proof::Proof { image: img.parsed(db), ptr_relocs: &ptr_relocs, code_relocs: &code_relocs };
    let population = lines.iter().map(|line| (line.ea, line.len)).collect();
    let stats = names::compare(
        export,
        &lines,
        &proof,
        &BTreeMap::new(),
        &pdb_names(binary, img.parsed(db).base()),
        cap,
    );
    (stats, population)
}

/// Имена функций из PDB рядом с бинарём корпуса — правда об именах (как
/// `FuncTruth::names` в `xtask`).
fn pdb_names(binary: &Path, base: u64) -> BTreeMap<u64, Vec<String>> {
    let Ok(bytes) = std::fs::read(binary.with_extension("pdb")) else {
        return BTreeMap::new();
    };
    let mut out: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let procs = vect_symbols::pdb_functions(&bytes, base).unwrap_or_default();
    let publics = vect_symbols::pdb_public_functions(&bytes, base).unwrap_or_default();
    for f in procs.iter().chain(&publics) {
        let v = out.entry(f.addr).or_default();
        if !v.contains(&f.name) {
            v.push(f.name.clone());
        }
    }
    out
}

/// Метрики ворот имён: только против правды (байты, PDB), в фиксированной области.
fn metrics(st: &NameStats) -> Vec<(String, usize)> {
    let sum = |f: fn(&names::NameClass) -> usize| st.classes.values().map(f).sum::<usize>();
    vec![
        ("names.ida_right".into(), sum(|c| c.ida_right)),
        ("names.ours_right".into(), sum(|c| c.ours_right)),
        ("names.honest_unknown_wins".into(), st.honest_unknown_wins),
    ]
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../xtask/tests/fixtures/ida")
}

/// Ворота имён: регресс против правды — ошибка, улучшение — перезаписать
/// храповик (`VECTRE_IDA_PARITY_RECORD=1`).
#[test]
fn ida_names_gate() {
    let dir = fixtures_dir();
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let mut rows: Vec<String> = Vec::new();
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("xtask/tests/fixtures/ida")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(".ida.jsonl"))
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty(), "no IDA fixtures in {}", dir.display());
    for fx in &fixtures {
        let name = fx.file_name().and_then(|n| n.to_str()).expect("name");
        let stem = name.trim_end_matches(".ida.jsonl");
        let binary = corpus.join(format!("{stem}.exe"));
        if !binary.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", binary.display()));
            return;
        }
        let export = export::Export::read(std::io::BufReader::new(
            std::fs::File::open(fx).expect("open the fixture"),
        ))
        .expect("read the fixture");
        let evidence = std::env::var_os("VECTRE_IDA_PARITY_EVIDENCE").map(PathBuf::from);
        let mut legacy = None;
        for (scope, attach_pdb) in [("", false), ("-with-pdb", true)] {
            let (st, population) = compare(
                &binary,
                &export,
                if evidence.is_some() { usize::MAX } else { 3 },
                attach_pdb,
            );
            if let Some(old_population) = &legacy {
                let old_population: &BTreeMap<u64, u8> = old_population;
                assert!(
                    old_population.iter().all(|(ea, len)| population.get(ea) == Some(len)),
                    "{stem}: attaching PDB lost or changed a previously discovered instruction"
                );
            } else {
                legacy = Some(population.clone());
            }
            if let Some(dir) = &evidence {
                std::fs::create_dir_all(dir).expect("create evidence directory");
                std::fs::write(
                    dir.join(format!("{stem}{scope}.json")),
                    serde_json::to_vec_pretty(&st).expect("serialize name evidence"),
                )
                .expect("write name evidence");
                std::fs::write(
                    dir.join(format!("{stem}{scope}-population.json")),
                    serde_json::to_vec_pretty(&population)
                        .expect("serialize instruction population"),
                )
                .expect("write instruction population");
            }
            for (k, v) in metrics(&st) {
                rows.push(format!("{stem}{scope}\t{k}\t{v}"));
            }
        }
    }
    let recorded = dir.join("recorded-names.txt");
    let text = rows.join("\n") + "\n";
    if std::env::var_os("VECTRE_IDA_PARITY_RECORD").is_some() {
        // Шапка из комментариев (почему сдвинулись числа) переживает
        // перезапись; нет файла — одна строка формата.
        let header: String = std::fs::read_to_string(&recorded)
            .unwrap_or_default()
            .lines()
            .take_while(|l| l.starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        let header = if header.is_empty() {
            "# ida_names_gate (vect-ui): binary\tmetric\tvalue\n".to_owned()
        } else {
            header
        };
        std::fs::write(&recorded, format!("{header}{text}")).expect("write recorded-names.txt");
        return;
    }
    let old = std::fs::read_to_string(&recorded).expect("recorded-names.txt");
    let old: BTreeMap<(String, String), usize> = old
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            ((c[0].to_owned(), c[1].to_owned()), c[2].parse().expect("a count"))
        })
        .collect();
    let mut problems = Vec::new();
    for row in &rows {
        let c: Vec<&str> = row.split('\t').collect();
        let now: usize = c[2].parse().expect("a count");
        let Some(&was) = old.get(&(c[0].to_owned(), c[1].to_owned())) else {
            problems.push(format!("{}: {} not recorded", c[0], c[1]));
            continue;
        };
        let lower_is_better = c[1] == "names.ida_right";
        let regressed = if lower_is_better { now > was } else { now < was };
        if regressed {
            problems.push(format!("REGRESSION {} {}: {was} -> {now}", c[0], c[1]));
        } else if now != was {
            problems.push(format!(
                "improved {} {}: {was} -> {now} — tighten: VECTRE_IDA_PARITY_RECORD=1",
                c[0], c[1]
            ));
        }
    }
    assert!(problems.is_empty(), "ida_names_gate:\n{}", problems.join("\n"));
}

/// Дамп нашего листинга для `cargo xtask compare-ida` (см. шапку модуля).
#[test]
#[ignore = "needs VECTRE_IDA_LISTING=<binary> and VECTRE_IDA_LISTING_OUT=<file>"]
fn ida_listing_dump() {
    let (Some(binary), Some(out)) =
        (std::env::var_os("VECTRE_IDA_LISTING"), std::env::var_os("VECTRE_IDA_LISTING_OUT"))
    else {
        return;
    };
    // Запросы salsa на большом образе бывают глубокими — свой стек.
    let lines = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || our_lines(&ChunkProbe::open(Path::new(&binary))))
        .expect("dump thread")
        .join()
        .expect("dump");
    let mut f = std::io::BufWriter::new(std::fs::File::create(&out).expect("create the dump"));
    for l in &lines {
        serde_json::to_writer(&mut f, l).expect("write");
        f.write_all(b"\n").expect("write");
    }
    eprintln!("ida_listing_dump: {} lines -> {}", lines.len(), Path::new(&out).display());
}
