//! `find_bytes` читает байты страницами базы: патч виден поиску.

use std::str::FromStr;

use vect_analysis::CodeSource;
use vect_db::{PageSource, Pattern, PatternError, find_bytes, open, patch};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

/// Шаблон из точных байт: `"48 8b c4"`.
fn exact(bytes: &[u8]) -> Pattern {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ").parse().unwrap()
}

#[test]
fn a_pattern_parses_hex_pairs_and_wildcards() {
    let p = Pattern::from_str("48 8b ?? 05").unwrap();
    assert_eq!(p.len(), 4);
    assert_eq!(p.as_slice(), &[Some(0x48), Some(0x8b), None, Some(0x05)]);
    assert_eq!(Pattern::from_str("  48\t8B  ").unwrap().as_slice(), &[Some(0x48), Some(0x8b)]);
    assert!(matches!("4g".parse::<Pattern>(), Err(PatternError::BadToken(_))));
    assert!(matches!("48 8".parse::<Pattern>(), Err(PatternError::BadToken(_))));
    assert!(matches!("?".parse::<Pattern>(), Err(PatternError::BadToken(_))));
    assert!(matches!("".parse::<Pattern>(), Err(PatternError::Empty)));
    assert!(matches!("   ".parse::<Pattern>(), Err(PatternError::Empty)));
    let long = ["00"; 17].join(" ");
    assert!(matches!(long.parse::<Pattern>(), Err(PatternError::TooLong(17))));
    assert_eq!(["00"; 16].join(" ").parse::<Pattern>().unwrap().len(), 16);
}

#[test]
fn the_entry_bytes_are_found_at_the_entry_and_wildcards_find_a_superset() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let src = PageSource::new(&db, img);
    let head = src.bytes_at(entry, 4).unwrap().to_vec();
    let hits = find_bytes(&db, img, &exact(&head));
    assert!(hits.contains(&entry), "{entry:#x} not among {hits:x?}");
    assert!(hits.windows(2).all(|w| w[0] < w[1]), "hits not sorted");

    let loose: Pattern = format!("{:02x} ?? {:02x} ??", head[0], head[2]).parse().unwrap();
    let loose_hits = find_bytes(&db, img, &loose);
    assert!(hits.iter().all(|h| loose_hits.contains(h)), "wildcard misses an exact hit");
    assert!(loose_hits.len() >= hits.len());
}

#[test]
fn after_a_patch_the_new_bytes_are_found_and_the_old_are_not() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (mut db, img) = open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let old = PageSource::new(&db, img).bytes_at(entry, 8).unwrap().to_vec();
    // Восемь байт, которых в образе заведомо нет как последовательности.
    let new: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xf0, 0x0d];
    assert!(find_bytes(&db, img, &exact(&new)).is_empty());
    assert!(find_bytes(&db, img, &exact(&old)).contains(&entry));

    patch(&mut db, entry, &new).unwrap();
    assert_eq!(find_bytes(&db, img, &exact(&new)), vec![entry]);
    assert!(!find_bytes(&db, img, &exact(&old)).contains(&entry));
}

#[test]
fn a_match_across_a_page_boundary_is_found_once() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let src = PageSource::new(&db, img);
    // Первая исполняемая секция: граница между её первой и второй страницей.
    let text = img.parsed(&db).sections().iter().find(|s| s.executable).unwrap();
    let boundary = text.start + vect_db::PAGE;
    assert!(boundary < text.end, "the section is shorter than one page");
    let across = src.bytes_at(boundary - 8, 16).unwrap().to_vec();
    let hits = find_bytes(&db, img, &exact(&across));
    assert_eq!(hits.iter().filter(|&&h| h == boundary - 8).count(), 1, "{hits:x?}");
    assert!(hits.windows(2).all(|w| w[0] < w[1]));
}
