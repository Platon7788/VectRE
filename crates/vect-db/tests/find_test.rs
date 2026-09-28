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

/// RV-H 22: страницы `find_bytes` продолжают скан с места курсора. Скан с
/// адреса `from` отдаёт ровно хвост полного списка и страниц кода до `from`
/// не трогает; подсчёт с пределом честно говорит «обрезано».
#[test]
fn a_scan_resumes_from_an_address_and_a_capped_count_says_so() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let pattern: Pattern = "cc cc".parse().unwrap();
    let all = find_bytes(&db, img, &pattern);
    assert!(all.len() > 20, "notepad has int3 padding: {}", all.len());
    let never = || false;

    // Первая страница: 5 находок, счёт всех.
    let first = vect_db::find_bytes_scan(&db, img, &pattern, 0, 6, Some(usize::MAX), &never);
    assert_eq!(first.hits, all[..6]);
    assert_eq!((first.counted, first.truncated, first.stopped), (all.len(), false, false));

    // Со средней находки (включительно): хвост списка, и страниц кода —
    // меньше, чем у полного скана.
    let mid = all[all.len() / 2];
    let pages = std::cell::Cell::new(0usize);
    let counting = || {
        pages.set(pages.get() + 1);
        false
    };
    let rest = vect_db::find_bytes_scan(&db, img, &pattern, mid, usize::MAX, None, &counting);
    assert_eq!(rest.hits, all[all.len() / 2..]);
    let from_mid = pages.replace(0);
    vect_db::find_bytes_scan(&db, img, &pattern, 0, usize::MAX, None, &counting);
    assert!(from_mid < pages.get(), "resumed scan read {from_mid} pages of {}", pages.get());

    // Без счёта скан кончается на `keep`-й находке.
    let page = vect_db::find_bytes_scan(&db, img, &pattern, mid, 3, None, &never);
    assert_eq!(page.hits, all[all.len() / 2..all.len() / 2 + 3]);
    assert!(!page.truncated);

    // Предел счёта: число — нижняя граница, и это сказано.
    let capped = vect_db::find_bytes_scan(&db, img, &pattern, 0, 2, Some(10), &never);
    assert_eq!((capped.counted, capped.truncated), (10, true));
    assert_eq!(capped.hits, all[..2]);
    let exact_cap = vect_db::find_bytes_scan(&db, img, &pattern, 0, 2, Some(all.len()), &never);
    assert_eq!((exact_cap.counted, exact_cap.truncated), (all.len(), false));

    // Проба остановки прерывает скан.
    let stopped = vect_db::find_bytes_scan(&db, img, &pattern, 0, 2, None, &|| true);
    assert!(stopped.stopped && stopped.hits.is_empty());
}
