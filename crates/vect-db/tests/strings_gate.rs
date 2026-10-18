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

/// `literals.expected`: символ, вид (`StringKind` или `none`), текст.
fn expected() -> Vec<(String, Option<StringKind>, String)> {
    let path = corpus_dir().join("strings").join("literals.expected");
    let text = std::fs::read_to_string(&path).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let mut f = l.splitn(3, '\t');
            let sym = f.next().unwrap().to_owned();
            let kind = match f.next().unwrap() {
                "Ascii" => Some(StringKind::Ascii),
                "Utf8" => Some(StringKind::Utf8),
                "Utf16Le" => Some(StringKind::Utf16Le),
                "Utf16Be" => Some(StringKind::Utf16Be),
                "Utf32Le" => Some(StringKind::Utf32Le),
                "none" => None,
                other => panic!("{path:?}: unknown kind {other:?}"),
            };
            (sym, kind, unescape(f.next().unwrap_or("")))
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
        let (found, data, _) = scan(exe, pdb);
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
                Some(kind) => {
                    let hit = found.iter().find(|f| f.addr == addr);
                    if !hit.is_some_and(|f| f.kind == *kind && f.text == *text) {
                        bad.push(format!(
                            "{name} {s} @ {addr:#x}: want {kind:?} {text:?}, got {hit:?}"
                        ));
                    }
                }
                None => {
                    let inside: Vec<_> =
                        found.iter().filter(|f| (addr..next).contains(&f.addr)).collect();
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
