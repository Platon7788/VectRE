//! Тесты `pe.rs`: семена, диапазоны, куски регионов модулей, потолок PE.

use super::*;
use crate::seeds::{SeedEntry, merge_seeds};

/// IMG-4: дубль ищется по исходному срезу, не по дописываемому вектору.
/// Старый код на этом входе искал `30` в `[10, 30, 5, 20]` двоичным
/// поиском, не находил и дописывал второй `30`.
#[test]
fn merged_seeds_have_no_duplicates_and_loader_kinds_win() {
    let s = |addr, kind| SeedEntry { addr, kind };
    let loader = vec![s(10, crate::SeedKind::GuardCf), s(30, crate::SeedKind::TlsCallback)];
    let pointer: Vec<SeedEntry> =
        [5, 10, 20, 30].iter().map(|&a| s(a, crate::SeedKind::PointerTable)).collect();
    let merged = merge_seeds(loader, pointer);
    assert_eq!(
        merged,
        vec![
            s(5, crate::SeedKind::PointerTable),
            s(10, crate::SeedKind::GuardCf),
            s(20, crate::SeedKind::PointerTable),
            s(30, crate::SeedKind::TlsCallback),
        ]
    );
}

/// IMG-2: двоичный поиск по слитым диапазонам отвечает так же, как
/// линейный `any` по секциям.
/// RV-H (4): неизменяемая память — секции без `MEM_WRITE` за вычетом
/// записываемых, что на них налезли; диапазон — целиком внутри.
#[test]
fn read_only_ranges_exclude_writable_overlap_and_need_the_whole_span() {
    let ro = merged_ranges(vec![(0x1000, 0x3000), (0x5000, 0x6000)]);
    let rw = merged_ranges(vec![(0x2000, 0x2400), (0x5800, 0x7000)]);
    let r = ranges_minus(&ro, &rw);
    assert_eq!(r, vec![(0x1000, 0x2000), (0x2400, 0x3000), (0x5000, 0x5800)]);
    assert!(span_in_ranges(&r, 0x1000, 0x1000));
    assert!(!span_in_ranges(&r, 0x1ffc, 8), "straddles the writable hole");
    assert!(!span_in_ranges(&r, 0x2100, 4));
    assert!(span_in_ranges(&r, 0x57fc, 4));
    assert!(!span_in_ranges(&r, 0x57fc, 5));
    assert!(!span_in_ranges(&r, u64::MAX, 2));
}

#[test]
fn exec_ranges_answer_like_a_linear_scan() {
    let sec = |start, end, executable| Section { name: String::new(), start, end, executable };
    let sections = vec![
        sec(0x3000, 0x3800, true),
        sec(0x1000, 0x2000, true),
        sec(0x2000, 0x2400, true),
        sec(0x2400, 0x3000, false),
        sec(0x5000, 0x5000, true),
        sec(0x6000, 0x7000, true),
    ];
    let exec = exec_ranges(&sections);
    assert_eq!(exec, vec![(0x1000, 0x2400), (0x3000, 0x3800), (0x6000, 0x7000)]);
    for addr in (0..0x8000u64).step_by(0x80) {
        let linear = sections.iter().any(|s| s.executable && s.contains(addr));
        assert_eq!(in_ranges(&exec, addr), linear, "{addr:#x}");
    }
}

/// RV-B (22): фильтр слотов релокаций по коду модуля — слитые
/// диапазоны и двоичный поиск; пересекающиеся и вложенные секции
/// (враждебная таблица) отвечают как линейный `any`.
#[test]
fn overlapping_code_ranges_answer_like_a_linear_scan() {
    let raw = vec![
        (0x1000, 0x3000),
        (0x1800, 0x2000),
        (0x2800, 0x4000),
        (0x5000, 0x4000),
        (0x6000, 0x6010),
    ];
    let merged = merged_ranges(raw.clone());
    assert_eq!(merged, vec![(0x1000, 0x4000), (0x6000, 0x6010)]);
    for addr in (0..0x7000u64).step_by(0x8) {
        let linear = raw.iter().any(|r: &(u64, u64)| (r.0..r.1).contains(&addr));
        assert_eq!(in_ranges(&merged, addr), linear, "{addr:#x}");
    }
}

/// Прежняя нарезка региона (до RV-B 12): линейные `find`/`min` по
/// отсортированной таблице на каждый кусок.
fn region_piece_linear(s: &Section, me: u64, spans: &[SectionSpan], at: u64) -> (u64, bool) {
    if at >= me {
        (s.end, s.executable)
    } else if let Some(&(_, e, x)) = spans.iter().find(|x| x.0 <= at && at < x.1) {
        (e.min(s.end), x)
    } else {
        let next = spans.iter().map(|x| x.0).filter(|&a| a > at).min().unwrap_or(me);
        (next.min(me).min(s.end), false)
    }
}

fn cut(
    s: &Section,
    me: u64,
    spans: &[SectionSpan],
    piece: fn(&Section, u64, &[SectionSpan], u64) -> (u64, bool),
) -> Vec<(u64, u64, bool)> {
    let mut out = Vec::new();
    let mut at = s.start;
    while at < s.end {
        let (stop, exec) = piece(s, me, spans, at);
        let stop = stop.max(at + 1);
        out.push((at, stop, exec));
        at = stop;
    }
    out
}

/// RV-B (12): нарезка региона дампа по таблице секций модуля — двоичным
/// поиском по непересекающимся кускам — режет так же, как прежний
/// линейный поиск, и на враждебной таблице (пересечения, вложения,
/// равные начала; пустых `module_section_spans` не отдаёт).
#[test]
fn region_pieces_follow_the_first_section_like_the_linear_search() {
    let mut spans: Vec<SectionSpan> = vec![
        (0x1000, 0x3000, true),
        (0x1000, 0x2000, false),
        (0x1800, 0x5000, false),
        (0x2800, 0x2900, true),
        (0x7000, 0x8000, true),
        (0x7800, 0x9000, false),
        (0xB000, 0xC000, true),
    ];
    spans.sort_unstable();
    let region = Section { name: "m".into(), start: 0x800, end: 0xE000, executable: true };
    for me in [0xD000, 0xA000, 0x7400] {
        assert_eq!(
            cut(&region, me, &disjoint_spans(spans.clone()), region_piece),
            cut(&region, me, &spans, region_piece_linear),
            "module end {me:#x}"
        );
    }
    // 65535 секций (`NumberOfSections` без потолка) — двоичный поиск.
    let many: Vec<SectionSpan> =
        (0..0xFFFFu64).map(|i| (0x1000 + i * 0x10, 0x1000 + i * 0x10 + 8, i % 2 == 0)).collect();
    let big = Section { name: "m".into(), start: 0, end: 0x20_0000, executable: false };
    assert_eq!(cut(&big, 0x20_0000, &disjoint_spans(many), region_piece).len(), 2 * 0xFFFF + 1);
}

/// IMG-12: файл больше потолка — отказ по имени, до чтения.
#[test]
fn a_pe_file_over_the_cap_is_refused_by_size_before_reading() {
    assert!(check_pe_file_size(0).is_ok());
    assert!(check_pe_file_size(MAX_PE_FILE_SIZE).is_ok());
    let err = check_pe_file_size(MAX_PE_FILE_SIZE + 1).unwrap_err().to_string();
    assert!(err.contains("cap for a PE file"), "{err}");
}
