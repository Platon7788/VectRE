//! STR-1: ворота строк образа против двух истин (дизайн 2026-10-05 §6.2).
//!
//! **Истина 1** — литералы MSVC в PDB корпуса: публичный символ
//! `??_C@_0<len>@…` (узкий) / `??_C@_1<len>@…` (широкий) — адрес и длина в
//! байтах вместе с терминатором. Полнота — доля литералов, которые сканер
//! обязан найти (печатный текст без нулей внутри, ≥ `MIN_LEN` знаков;
//! правило «годен» здесь своё, не сканера), найденных ровно: тот же адрес,
//! та же длина, вид той же ширины. Точность — доля найденных строк, лежащих
//! на литерале, которые совпали с ним ровно (не разрезаны, не склеены, не
//! прочитаны другой кодировкой). Пороги — §6.2: полнота ≥ 0,99, точность ≥
//! 0,95.
//!
//! **Истина 2** — `corpus/strings/literals.c` (`cargo xtask corpus
//! --strings`): каждый массив `s_*` — строка известного вида; ожидание в
//! `literals.expected`. Найдено должно быть **всё**, ровно с адреса массива,
//! того же вида и текста; в массивах `none` — ни одной строки.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::corpus::*;
use vect_db::{FoundString, MIN_LEN, StringKind};
use vect_symbols::pdb_public_data;

/// Строки образа, его база и публичные символы данных PDB.
fn scan(exe: &Path, pdb: &Path) -> (Vec<FoundString>, Vec<(u64, String)>, Arc<vect_image::Image>) {
    let file = std::fs::read(exe).unwrap();
    let (db, img) = vect_db::open(&file).unwrap();
    let image = img.parsed(&db).clone();
    let found = vect_db::strings(&db, img).clone();
    let pdb_bytes = std::fs::read(pdb).unwrap();
    let data = pdb_public_data(&pdb_bytes, image.base())
        .unwrap()
        .into_iter()
        .map(|s| (s.addr, s.name))
        .collect();
    (found, data, image)
}

/// Литерал MSVC: `??_C@_0BA@…` — ширина (1 — узкий, 2 — широкий) и длина в
/// байтах с терминатором. Длина: одна цифра `0`–`9` — это `1`–`10`; иначе
/// шестнадцатеричные «цифры» `A`–`P` до `@`.
fn literal(name: &str) -> Option<(u64, u64)> {
    let rest = name.strip_prefix("??_C@_")?;
    let mut chars = rest.chars();
    let unit = match chars.next()? {
        '0' => 1,
        '1' => 2,
        _ => return None,
    };
    let enc: String = chars.collect();
    let first = enc.chars().next()?;
    let len = if first.is_ascii_digit() {
        u64::from(first.to_digit(10)?) + 1
    } else {
        let digits: String = enc.chars().take_while(|&c| c != '@').collect();
        digits.chars().try_fold(0u64, |acc, c| {
            let d = (c as u32).checked_sub('A' as u32).filter(|&d| d < 16)?;
            Some(acc * 16 + u64::from(d))
        })?
    };
    Some((unit, len))
}

/// Литерал, который сканер обязан найти: текст без нулей внутри, только
/// печатные знаки (и `\t \n \r`), с буквой или цифрой, ≥ `MIN_LEN` знаков.
/// Своя проверка, не сканера: истина не должна опираться на проверяемое.
fn eligible(image: &vect_image::Image, addr: u64, unit: u64, len: u64) -> bool {
    if len < unit * (MIN_LEN as u64 + 1) || !addr.is_multiple_of(unit) {
        return false;
    }
    let Some(bytes) = image.bytes_at(addr, len as usize) else { return false };
    let body = &bytes[..(len - unit) as usize];
    let text = match unit {
        1 => match std::str::from_utf8(body) {
            Ok(t) => t.to_owned(),
            Err(_) => return false,
        },
        _ => {
            let units: Vec<u16> =
                body.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
            match String::from_utf16(&units) {
                Ok(t) => t,
                Err(_) => return false,
            }
        }
    };
    let fine = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    text.chars().count() >= MIN_LEN
        && text.chars().all(fine)
        && text.chars().any(char::is_alphanumeric)
        && bytes[(len - unit) as usize..].iter().all(|&b| b == 0)
}

#[derive(Default)]
struct Tally {
    eligible: u64,
    exact: u64,
    on_literal: u64,
    on_literal_exact: u64,
    misses: Vec<String>,
    wrong: Vec<String>,
}

#[test]
fn strings_match_the_msvc_literals_of_the_corpus() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut by_unit: BTreeMap<u64, Tally> = BTreeMap::new();
    for (exe, pdb) in &pairs {
        let (found, data, image) = scan(exe, pdb);
        let lits: Vec<(u64, u64, u64)> = data
            .iter()
            .filter_map(|(a, n)| literal(n).map(|(unit, len)| (*a, unit, len)))
            .collect();
        let exe_name = exe.file_name().unwrap().to_string_lossy().into_owned();
        // Найденная строка, начинающаяся ровно здесь.
        let at = |addr: u64| found.binary_search_by_key(&addr, |s| s.addr).ok().map(|i| &found[i]);
        for &(addr, unit, len) in &lits {
            if !eligible(&image, addr, unit, len) {
                continue;
            }
            let t = by_unit.entry(unit).or_default();
            t.eligible += 1;
            match at(addr) {
                Some(s) if s.full_bytes() == len && s.kind.unit() == unit => t.exact += 1,
                other => t.misses.push(format!("{exe_name} {addr:#x} len {len}: {other:?}")),
            }
        }
        // Точность: найденные строки, начало которых лежит внутри литерала.
        for s in &found {
            let i = lits.partition_point(|&(a, _, _)| a <= s.addr);
            let Some(&(addr, unit, len)) = i.checked_sub(1).map(|i| &lits[i]) else { continue };
            if s.addr >= addr + len {
                continue;
            }
            let t = by_unit.entry(s.kind.unit().min(2)).or_default();
            t.on_literal += 1;
            if s.addr == addr && s.full_bytes() == len && s.kind.unit() == unit {
                t.on_literal_exact += 1;
            } else {
                t.wrong.push(format!(
                    "{exe_name} {:#x} {:?} {:?} on literal {addr:#x}+{len}",
                    s.addr, s.kind, s.text
                ));
            }
        }
    }
    let mut report = String::new();
    let mut bad = Vec::new();
    for (unit, t) in &by_unit {
        let recall = t.exact as f64 / t.eligible.max(1) as f64;
        let precision = t.on_literal_exact as f64 / t.on_literal.max(1) as f64;
        report += &format!(
            "unit {unit}: recall {}/{} = {recall:.4}, precision {}/{} = {precision:.4}\n",
            t.exact, t.eligible, t.on_literal_exact, t.on_literal
        );
        // Мерить нечего — не провал: у корпуса нет широких литералов (их
        // проверяет синтетика, вторые ворота).
        if t.eligible > 0 && recall < 0.99 {
            bad.push(format!(
                "unit {unit} recall {recall:.4}: {:?}",
                &t.misses[..t.misses.len().min(8)]
            ));
        }
        if t.on_literal > 0 && precision < 0.95 {
            bad.push(format!(
                "unit {unit} precision {precision:.4}: {:?}",
                &t.wrong[..t.wrong.len().min(8)]
            ));
        }
    }
    eprintln!("STRINGS truth 1 (MSVC literals, {} binaries)\n{report}", pairs.len());
    assert!(by_unit.get(&1).is_some_and(|t| t.eligible > 100), "too few narrow literals: {report}");
    assert!(bad.is_empty(), "{report}{}", bad.join("\n"));
}

/// Литерал любой длины, который строка по ссылке обязана найти, если на
/// него ссылаются: текст без нулей внутри, печатные знаки (и `\t \n \r`),
/// хотя бы один знак не пробел. Своя проверка, как у [`eligible`].
fn eligible_any(image: &vect_image::Image, addr: u64, unit: u64, len: u64) -> bool {
    if len < unit * 2 || !addr.is_multiple_of(unit) {
        return false;
    }
    let Some(bytes) = image.bytes_at(addr, len as usize) else { return false };
    let body = &bytes[..(len - unit) as usize];
    let text = match unit {
        1 => match std::str::from_utf8(body) {
            Ok(t) => t.to_owned(),
            Err(_) => return false,
        },
        _ => {
            let units: Vec<u16> =
                body.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
            match String::from_utf16(&units) {
                Ok(t) => t,
                Err(_) => return false,
            }
        }
    };
    let fine = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    !text.trim().is_empty()
        && text.chars().all(fine)
        && bytes[(len - unit) as usize..].iter().all(|&b| b == 0)
}

/// STR-2: литералы MSVC **любой длины**, на начало которых ссылается код
/// или слот-указатель, — полнота строк листинга (скан ∪ по ссылке), и
/// точность строк по ссылке: на литерале — ровно он; на публичном символе
/// данных PDB, который **не** литерал (таблица, глобал, vftable), — ложная.
#[test]
fn referenced_literals_of_any_length_are_found() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let (mut eligible, mut exact, mut scan_exact) = (0u64, 0u64, 0u64);
    let (mut by_ref, mut on_literal, mut on_literal_exact, mut on_data) = (0u64, 0u64, 0u64, 0u64);
    let (mut misses, mut wrong, mut false_data) = (Vec::new(), Vec::new(), Vec::new());
    for (exe, pdb) in &pairs {
        let file = std::fs::read(exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let image = img.parsed(&db).clone();
        let data: Vec<(u64, String)> = pdb_public_data(&std::fs::read(pdb).unwrap(), image.base())
            .unwrap()
            .into_iter()
            .map(|s| (s.addr, s.name))
            .collect();
        let listed = vect_db::listing_strings(&db, img);
        let scan = vect_db::all_strings(&db, img);
        let refs = vect_db::referenced_strings(&db, img);
        let code = vect_db::data_refs(&db, img);
        let ptrs = vect_db::data_pointer_refs(&db, img);
        let lits: Vec<(u64, u64, u64)> = data
            .iter()
            .filter_map(|(a, n)| literal(n).map(|(unit, len)| (*a, unit, len)))
            .collect();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let at = |v: &[vect_db::FoundString], addr: u64| {
            v.binary_search_by_key(&addr, |s| s.addr).ok().map(|i| v[i].clone())
        };
        for &(addr, unit, len) in &lits {
            if !(code.is_target(addr) || ptrs.is_target(addr))
                || !eligible_any(&image, addr, unit, len)
            {
                continue;
            }
            eligible += 1;
            let hit = |s: &Option<vect_db::FoundString>| {
                s.as_ref().is_some_and(|s| s.full_bytes() == len && s.kind.unit() == unit)
            };
            scan_exact += u64::from(hit(&at(scan, addr)));
            let found = at(listed, addr);
            if hit(&found) {
                exact += 1;
            } else {
                let i = listed.partition_point(|s| s.addr <= addr);
                let around = i.checked_sub(1).map(|i| &listed[i]);
                let why = (code.to(addr), ptrs.to(addr));
                misses.push(format!(
                    "{name} {addr:#x} len {len}: {found:?}, after {around:?}, refs {why:?}"
                ));
            }
        }
        for s in refs {
            by_ref += 1;
            let i = lits.partition_point(|&(a, _, _)| a <= s.addr);
            if let Some(&(addr, unit, len)) = i.checked_sub(1).map(|i| &lits[i])
                && s.addr < addr + len
            {
                on_literal += 1;
                if s.addr == addr && s.full_bytes() == len && s.kind.unit() == unit {
                    on_literal_exact += 1;
                } else {
                    wrong.push(format!(
                        "{name} {:#x} {:?} {:?} on {addr:#x}+{len}",
                        s.addr, s.kind, s.text
                    ));
                }
                continue;
            }
            if let Some((_, sym)) = data.iter().find(|(a, n)| *a == s.addr && literal(n).is_none())
            {
                on_data += 1;
                false_data.push(format!("{name} {:#x} {:?} {:?} on {sym}", s.addr, s.kind, s.text));
            } else if std::env::var_os("VECTRE_STRINGS_UNKNOWN").is_some() {
                // Ни литерал, ни имя PDB: что это — читать глазами.
                let near = data.partition_point(|(a, _)| *a <= s.addr);
                let sym = near.checked_sub(1).map(|i| &data[i]);
                eprintln!("unknown {name} {:#x} {:?} {:?} after {sym:?}", s.addr, s.kind, s.text);
            }
        }
    }
    let recall = exact as f64 / eligible.max(1) as f64;
    let precision = on_literal_exact as f64 / on_literal.max(1) as f64;
    let report = format!(
        "referenced literals: {eligible}; listing exact {exact} = {recall:.4} (scan alone {scan_exact}); \
         by reference {by_ref}: on a literal {on_literal_exact}/{on_literal} = {precision:.4}, \
         on a named non-literal {on_data}"
    );
    eprintln!("STRINGS truth 1 by reference ({} binaries)\n{report}", pairs.len());
    eprintln!("misses: {:?}", &misses[..misses.len().min(12)]);
    eprintln!("wrong: {:?}", &wrong[..wrong.len().min(12)]);
    eprintln!("false on data: {:?}", &false_data[..false_data.len().min(12)]);
    assert!(eligible > 100, "{report}");
    assert!(recall >= 0.99, "{report}\n{:?}", &misses[..misses.len().min(16)]);
    assert!(precision >= 0.95, "{report}\n{:?}", &wrong[..wrong.len().min(16)]);
    assert!(
        on_data * 100 <= by_ref.max(1),
        "{report}\n{:?}",
        &false_data[..false_data.len().min(16)]
    );
}

/// Строка эталона: символ, вид и найдена ли только ссылкой, текст.
type Expected = (String, Option<(StringKind, bool)>, String);

/// `literals.expected`: символ, вид (`StringKind` или `none`; с `ref:` —
/// находится только ссылкой), текст.
fn expected() -> Vec<Expected> {
    let path = corpus_dir().join("strings").join("literals.expected");
    let text = std::fs::read_to_string(&path).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let mut f = l.splitn(3, '\t');
            let sym = f.next().unwrap().to_owned();
            let word = f.next().unwrap();
            let (by_ref, word) = match word.strip_prefix("ref:") {
                Some(w) => (true, w),
                None => (false, word),
            };
            let kind = match word {
                "Ascii" => Some(StringKind::Ascii),
                "Utf8" => Some(StringKind::Utf8),
                "Utf16Le" => Some(StringKind::Utf16Le),
                "Utf16Be" => Some(StringKind::Utf16Be),
                "Utf32Le" => Some(StringKind::Utf32Le),
                "none" => None,
                other => panic!("{path:?}: unknown kind {other:?}"),
            };
            (sym, kind.map(|k| (k, by_ref)), unescape(f.next().unwrap_or("")))
        })
        .collect()
}

/// Escape-запись Rust: `\t \r \n \\` и `\u{…}`.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some('u') => {
                let hex: String = it.by_ref().skip(1).take_while(|&c| c != '}').collect();
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
            }
            other => panic!("bad escape {other:?} in {s:?}"),
        }
    }
    out
}

fn strings_build() -> Vec<(PathBuf, PathBuf)> {
    let dir = corpus_dir().join("strings").join("build");
    let mut out: Vec<(PathBuf, PathBuf)> = std::fs::read_dir(&dir)
        .map(|d| d.flatten().map(|e| e.path()).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "exe"))
        .filter_map(|exe| {
            let pdb = exe.with_extension("pdb");
            pdb.is_file().then_some((exe, pdb))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn every_synthetic_literal_is_found_with_its_kind_and_text() {
    let builds = strings_build();
    assert_eq!(builds.len(), 4, "corpus/strings/build — run `cargo xtask corpus --strings`");
    let want = expected();
    let mut bad = Vec::new();
    for (exe, pdb) in &builds {
        let (_, data, _) = scan(exe, pdb);
        // STR-2: строки окна после анализа — скан и по ссылке.
        let file = std::fs::read(exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let found = vect_db::strings_with_refs(&db, img);
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let sym = |s: &str| {
            data.iter()
                .position(|(_, n)| n == s || n.strip_prefix('_') == Some(s))
                .map(|i| (data[i].0, data.get(i + 1).map_or(u64::MAX, |d| d.0)))
        };
        for (s, kind, text) in &want {
            let Some((addr, next)) = sym(s) else {
                bad.push(format!("{name}: no PDB symbol {s}"));
                continue;
            };
            match kind {
                Some((kind, by_ref)) => {
                    let hit = found.iter().find(|(f, _)| f.addr == addr);
                    if !hit.is_some_and(|(f, r)| f.kind == *kind && f.text == *text && r == by_ref)
                    {
                        bad.push(format!(
                            "{name} {s} @ {addr:#x}: want {kind:?} {text:?} by_ref {by_ref}, got {hit:?}"
                        ));
                    }
                }
                None => {
                    let inside: Vec<_> =
                        found.iter().filter(|(f, _)| (addr..next).contains(&f.addr)).collect();
                    if !inside.is_empty() {
                        bad.push(format!("{name} {s} @ {addr:#x}: not a string, found {inside:?}"));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{} mismatches:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn literal_names_decode_their_byte_length() {
    assert_eq!(literal("??_C@_0BA@JFNIOLAK@Hello?5world?$CB?$AA@"), Some((1, 16)));
    assert_eq!(literal("??_C@_05ABCDEFGH@hello?$AA@"), Some((1, 6)));
    assert_eq!(literal("??_C@_1BC@ABCDEFGH@?$AAk?$AAe?$AAr@"), Some((2, 18)));
    assert_eq!(literal("?not_a_literal@@3HA"), None);
}
