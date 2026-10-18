//! Аудит поиска (2026-09-24): регистр, ASCII/UTF-16LE и их стык, подстрока
//! и «целиком», hex/шаблон с `??`, имена (функции, overlay, экспорты,
//! импорты), «только в текущей функции» по протяжённости функции, порядок и
//! дедуп, строки в исполняемой секции, отмена, предел, дамп.

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;
#[path = "helpers/search_fixture.rs"]
mod search_fixture;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use vect_db::{
    HitKind, SearchError, SearchHit, SearchMode, SearchOptions, SearchQuery, queries::functions,
    search, search_with,
};

const BASE: u64 = pe_fixture::PREFERRED_BASE_64;
const TEXT: u64 = BASE + pe_fixture::TEXT_RVA as u64;
const DATA: u64 = BASE + pe_fixture::PDATA_RVA as u64;
/// Файловое смещение `.pdata` фикстуры (`SIZE_OF_HEADERS + FILE_ALIGNMENT`):
/// без записей `.pdata` её 0x200 байт — свободная секция данных.
const DATA_RAW: usize = (pe_fixture::SIZE_OF_HEADERS + pe_fixture::FILE_ALIGNMENT) as usize;

fn utf16(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

/// `.text` — `ret` на входе и строки в **исполняемой** секции: ASCII
/// `Hello World` (+0x10), UTF-16LE `WideSecret` (+0x40), стык ASCII→UTF-16
/// `ABCDE\0F\0G\0H\0I\0J\0` (+0x80; STR-1 читает `E\0` концом узкой
/// `ABCDE`, широкая — `FGHIJ` с +0x86). `.pdata` (данные) — ASCII `data
/// hello` (+0x20).
fn strings_pe() -> Vec<u8> {
    let mut text = vec![0u8; 0x100];
    text[0] = 0xC3;
    text[0x10..0x10 + 11].copy_from_slice(b"Hello World");
    let wide = utf16("WideSecret");
    text[0x40..0x40 + wide.len()].copy_from_slice(&wide);
    let seam = b"ABCDE\0F\0G\0H\0I\0J\0";
    text[0x80..0x80 + seam.len()].copy_from_slice(seam);
    let mut file = pe_fixture::x64().with_text(text).build();
    file[DATA_RAW + 0x20..DATA_RAW + 0x20 + 10].copy_from_slice(b"data hello");
    file
}

struct Ctx {
    names: BTreeMap<u64, String>,
    overlay: BTreeMap<u64, String>,
}

impl Ctx {
    fn new() -> Self {
        Self { names: BTreeMap::new(), overlay: BTreeMap::new() }
    }

    fn run(
        &self,
        file: &[u8],
        mode: SearchMode,
        query: &str,
        opts: &SearchOptions,
    ) -> Result<Vec<SearchHit>, SearchError> {
        let (db, img) = vect_db::open(file).expect("open fixture");
        let q = SearchQuery {
            mode,
            query,
            insn_addr: None,
            names: &self.names,
            overlay: &self.overlay,
        };
        search_with(&db, img, &q, opts)
    }
}

fn addrs(hits: &[SearchHit]) -> Vec<u64> {
    hits.iter().map(|h| h.addr).collect()
}

fn strings_of(file: &[u8], query: &str, opts: &SearchOptions) -> Vec<SearchHit> {
    Ctx::new().run(file, SearchMode::String, query, opts).expect("string search")
}

#[test]
fn string_search_ignores_case_by_default_and_honours_it_on_request() {
    let file = strings_pe();
    let hits = strings_of(&file, "hello", &SearchOptions::default());
    assert_eq!(addrs(&hits), [TEXT + 0x10, DATA + 0x20], "{hits:?}");
    assert_eq!(hits[0].kind, HitKind::Ascii);
    assert_eq!(hits[0].text, "Hello World");
    assert_eq!(hits[0].preview, "ascii  Hello World", "CLI/MCP preview keeps its form");

    let case = SearchOptions { case_sensitive: true, ..Default::default() };
    assert_eq!(addrs(&strings_of(&file, "hello", &case)), [DATA + 0x20]);
    assert_eq!(addrs(&strings_of(&file, "Hello", &case)), [TEXT + 0x10]);
    // Регистр иглы тоже не важен без флага.
    assert_eq!(addrs(&strings_of(&file, "WIDESECRET", &SearchOptions::default())), [TEXT + 0x40]);
}

#[test]
fn utf16_strings_in_an_executable_section_are_found() {
    // Защищённые/упакованные образы держат строки в секции кода.
    let file = strings_pe();
    let image = vect_image::Image::open(&file).unwrap();
    assert!(image.is_executable(TEXT + 0x40));
    let hits = strings_of(&file, "secret", &SearchOptions::default());
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].addr, TEXT + 0x40);
    assert_eq!(hits[0].kind, HitKind::Utf16);
    assert_eq!(hits[0].text, "WideSecret");
    assert_eq!(hits[0].preview, "utf16  WideSecret");
}

#[test]
fn a_match_on_the_ascii_utf16_seam_is_reported_once() {
    // `ABCDE\0F\0G\0H\0I\0J\0`: ASCII `ABCDE` с терминатором и UTF-16
    // `FGHIJ` — байт `E` в одной строке, не в двух (STR-1: `E\0` — конец
    // узкой строки, широкая начинается за ним).
    let file = strings_pe();
    let d = SearchOptions::default();
    let e = strings_of(&file, "e", &d);
    let seam: Vec<_> = e.iter().filter(|h| (TEXT + 0x80..TEXT + 0x90).contains(&h.addr)).collect();
    assert_eq!(seam.len(), 1, "the byte `E` is one match, not two: {e:?}");
    assert_eq!((seam[0].addr, seam[0].kind), (TEXT + 0x80, HitKind::Ascii));
    // Совпадение только в UTF-16 части — одна находка UTF-16.
    let fg = strings_of(&file, "fg", &d);
    assert_eq!(addrs(&fg), [TEXT + 0x86]);
    assert_eq!(fg[0].kind, HitKind::Utf16);
    // Разные байты у двух видов — обе находки.
    let both = strings_of(&file, "abc", &d);
    assert_eq!(addrs(&both), [TEXT + 0x80]);
}

#[test]
fn whole_matches_the_entire_string_only() {
    let file = strings_pe();
    let whole = SearchOptions { whole: true, ..Default::default() };
    assert!(strings_of(&file, "hello", &whole).is_empty());
    assert_eq!(addrs(&strings_of(&file, "hello world", &whole)), [TEXT + 0x10]);
    let both = SearchOptions { whole: true, case_sensitive: true, ..Default::default() };
    assert!(strings_of(&file, "hello world", &both).is_empty());
    assert_eq!(addrs(&strings_of(&file, "Hello World", &both)), [TEXT + 0x10]);
}

#[test]
fn hex_and_pattern_find_bytes_in_code_and_data_sorted() {
    let file = strings_pe();
    let c = Ctx::new();
    let d = SearchOptions::default();
    // `ello` — в `Hello World` (код) и `data hello` (данные).
    let hex = c.run(&file, SearchMode::Hex, "65 6c 6c 6f", &d).unwrap();
    assert_eq!(addrs(&hex), [TEXT + 0x11, DATA + 0x26]);
    assert_eq!(hex[0].kind, HitKind::Bytes);
    assert_eq!(hex[0].text, "65 6c 6c 6f");
    let pat = c.run(&file, SearchMode::Pattern, "65 ?? 6c 6F", &d).unwrap();
    assert_eq!(addrs(&pat), addrs(&hex));
    // `??` — только в шаблоне; «одни ??» — отказ.
    assert!(matches!(c.run(&file, SearchMode::Hex, "65 ?? 6c", &d), Err(SearchError::BadQuery(_))));
    assert!(matches!(
        c.run(&file, SearchMode::Pattern, "?? ??", &d),
        Err(SearchError::BadQuery(_))
    ));
}

#[test]
fn the_limit_keeps_the_first_hits_by_address() {
    let file = strings_pe();
    let c = Ctx::new();
    let one = SearchOptions { limit: Some(1), ..Default::default() };
    let hits = c.run(&file, SearchMode::Hex, "6c 6c", &one).unwrap();
    assert_eq!(addrs(&hits), [TEXT + 0x12]);
    // Без предела у окна поиска — все находки.
    let all = SearchOptions { limit: Some(usize::MAX), ..Default::default() };
    assert_eq!(
        addrs(&c.run(&file, SearchMode::Hex, "6c 6c", &all).unwrap()),
        [TEXT + 0x12, DATA + 0x27]
    );
}

/// RV-H 22: `search_bounded` говорит, что находок больше предела, — CLI и
/// MCP печатают `total` как нижнюю границу, а не как «всего».
#[test]
fn a_bounded_search_says_when_more_hits_exist() {
    let file = strings_pe();
    let (db, img) = vect_db::open(&file).unwrap();
    let (names, overlay) = (BTreeMap::new(), BTreeMap::new());
    let q = SearchQuery {
        mode: SearchMode::Hex,
        query: "6c 6c",
        insn_addr: None,
        names: &names,
        overlay: &overlay,
    };
    let one = SearchOptions { limit: Some(1), ..Default::default() };
    let (hits, more) = vect_db::search_bounded(&db, img, &q, &one).unwrap();
    assert_eq!((addrs(&hits), more), (vec![TEXT + 0x12], true));
    let two = SearchOptions { limit: Some(2), ..Default::default() };
    let (hits, more) = vect_db::search_bounded(&db, img, &q, &two).unwrap();
    assert_eq!((addrs(&hits), more), (vec![TEXT + 0x12, DATA + 0x27], false));
    let (hits, more) = vect_db::search_bounded(&db, img, &q, &SearchOptions::default()).unwrap();
    assert_eq!((hits.len(), more), (2, false));
}

#[test]
fn a_raised_cancel_flag_stops_every_mode() {
    let file = strings_pe();
    let c = Ctx::new();
    let cancel =
        SearchOptions { cancel: Some(Arc::new(AtomicBool::new(true))), ..Default::default() };
    for (mode, q) in [
        (SearchMode::String, "hello"),
        (SearchMode::Hex, "65 6c"),
        (SearchMode::Pattern, "65 ??"),
        (SearchMode::Name, "sub"),
    ] {
        assert_eq!(c.run(&file, mode, q, &cancel), Err(SearchError::Cancelled), "{mode}");
    }
}

/// `f` (вход, 0x1000): `jmp 0x1040`; `g` (экспорт, 0x1010): `nop; nop; ret`;
/// хвост `f` (0x1040): `nop; nop; ret`. Байты `g` лежат **между** кусками `f`.
fn split_function_pe() -> Vec<u8> {
    let mut text = vec![0xCCu8; 0x100];
    text[0..5].copy_from_slice(&[0xE9, 0x3B, 0, 0, 0]);
    text[0x10..0x13].copy_from_slice(&[0x90, 0x90, 0xC3]);
    text[0x40..0x43].copy_from_slice(&[0x90, 0x90, 0xC3]);
    pe_fixture::x64()
        .with_text(text)
        .with_exports(vec![pe_fixture::Export { name: "g_func", rva: pe_fixture::TEXT_RVA + 0x10 }])
        .build()
}

#[test]
fn current_function_scope_follows_the_function_extent_not_address_order() {
    let file = split_function_pe();
    let (db, img) = vect_db::open(&file).unwrap();
    let found = functions(&db, img);
    assert!(found.contains(&TEXT) && found.contains(&(TEXT + 0x10)), "{found:x?}");
    assert!(!found.contains(&(TEXT + 0x40)), "the tail is part of f: {found:x?}");
    let c = Ctx::new();
    let all = c.run(&file, SearchMode::Hex, "90 90 c3", &SearchOptions::default()).unwrap();
    assert_eq!(addrs(&all), [TEXT + 0x10, TEXT + 0x40]);

    let in_f = SearchOptions { scope: Some(TEXT), ..Default::default() };
    let hits = c.run(&file, SearchMode::Hex, "90 90 c3", &in_f).unwrap();
    // «До следующей функции по адресу» ([0x1000, 0x1010)) не нашло бы ничего,
    // а находку `g` отдало бы при другом пороге.
    assert_eq!(addrs(&hits), [TEXT + 0x40], "only f's own tail");
    assert_eq!(hits[0].func, Some(TEXT), "the hit belongs to f, not to g by address order");
    let hits = c.run(&file, SearchMode::Pattern, "90 ?? c3", &in_f).unwrap();
    assert_eq!(addrs(&hits), [TEXT + 0x40]);

    let in_g = SearchOptions { scope: Some(TEXT + 0x10), ..Default::default() };
    assert_eq!(addrs(&c.run(&file, SearchMode::Hex, "90 90 c3", &in_g).unwrap()), [TEXT + 0x10]);
    // Не функция — отказ, а не «весь образ».
    let bad = SearchOptions { scope: Some(TEXT + 0x40), ..Default::default() };
    assert_eq!(
        c.run(&file, SearchMode::Hex, "90", &bad),
        Err(SearchError::NeedFunction { addr: TEXT + 0x40 })
    );
}

#[test]
fn insn_hits_are_sorted_by_address() {
    // `f`: 0x1000 `jmp 0x1040`; 0x1040 `nop; jmp 0x1020`; 0x1020 `nop; ret` —
    // блоки в порядке обхода 0x1000, 0x1040, 0x1020.
    let mut text = vec![0xCCu8; 0x100];
    text[0..5].copy_from_slice(&[0xE9, 0x3B, 0, 0, 0]);
    text[0x40..0x43].copy_from_slice(&[0x90, 0xEB, 0xDD]);
    text[0x20..0x22].copy_from_slice(&[0x90, 0xC3]);
    let file = pe_fixture::x64().with_text(text).build();
    let (db, img) = vect_db::open(&file).unwrap();
    let (names, overlay) = (BTreeMap::new(), BTreeMap::new());
    let q = SearchQuery {
        mode: SearchMode::Insn,
        query: "nop",
        insn_addr: Some(TEXT),
        names: &names,
        overlay: &overlay,
    };
    let hits = search(&db, img, &q).unwrap();
    assert_eq!(addrs(&hits), [TEXT + 0x20, TEXT + 0x40], "{hits:?}");
    assert!(hits.iter().all(|h| h.kind == HitKind::Insn && h.func == Some(TEXT)));
    let whole = SearchOptions { whole: true, ..Default::default() };
    let q = SearchQuery { query: "NOP", ..q };
    assert_eq!(addrs(&search_with(&db, img, &q, &whole).unwrap()), [TEXT + 0x20, TEXT + 0x40]);
    let q = SearchQuery { query: "no", ..q };
    assert!(search_with(&db, img, &q, &whole).unwrap().is_empty());
}

#[test]
fn name_search_covers_functions_overlay_and_exports_sorted_without_repeats() {
    let file = split_function_pe();
    let mut c = Ctx::new();
    c.names.insert(TEXT, "EntryMain".into());
    // Экспорт `g_func` и имя функции на том же адресе — одна находка.
    c.names.insert(TEXT + 0x10, "g_func".into());
    // Overlay (RVA): переименованная метка данных, кириллица.
    c.overlay.insert(u64::from(pe_fixture::PDATA_RVA), "Проверка_данных".into());
    let d = SearchOptions::default();
    let hits = c.run(&file, SearchMode::Name, "g_FUNC", &d).unwrap();
    assert_eq!(addrs(&hits), [TEXT + 0x10], "{hits:?}");
    assert_eq!(hits[0].kind, HitKind::Function, "the function wins over its export");

    let hits = c.run(&file, SearchMode::Name, "ПРОВЕРКА", &d).unwrap();
    assert_eq!(addrs(&hits), [DATA], "Unicode case folding: {hits:?}");
    assert_eq!(hits[0].kind, HitKind::Label);
    let case = SearchOptions { case_sensitive: true, ..Default::default() };
    assert!(c.run(&file, SearchMode::Name, "ПРОВЕРКА", &case).unwrap().is_empty());

    // Все имена по «_»: по адресу, без повторов. Метка overlay ниже всех
    // функций раньше шла после них (функции, затем overlay, затем экспорты).
    c.overlay.insert(0x800, "hdr_label".into());
    let hits = c.run(&file, SearchMode::Name, "_", &d).unwrap();
    assert_eq!(addrs(&hits), [BASE + 0x800, TEXT + 0x10, DATA], "{hits:?}");
    let whole = SearchOptions { whole: true, ..Default::default() };
    assert!(c.run(&file, SearchMode::Name, "entry", &whole).unwrap().is_empty());
    assert_eq!(addrs(&c.run(&file, SearchMode::Name, "entrymain", &whole).unwrap()), [TEXT]);
}

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if !p.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", p.display()));
        return None;
    }
    Some(std::fs::read(p).unwrap())
}

#[test]
fn name_search_finds_imports_by_name_and_by_dll_bang_name() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let image = vect_image::Image::open(&file).unwrap();
    let imp = image
        .imports_slice()
        .iter()
        .find(|i| i.name.as_deref().is_some_and(|n| n.len() > 6))
        .expect("a named import")
        .clone();
    let name = imp.name.clone().unwrap();
    let c = Ctx::new();
    let d = SearchOptions::default();
    let hits = c.run(&file, SearchMode::Name, &name.to_lowercase(), &d).unwrap();
    let hit = hits.iter().find(|h| h.addr == imp.iat_addr).expect("the IAT slot is a hit");
    assert_eq!(hit.kind, HitKind::Import);
    assert_eq!(hit.text, format!("{}!{name}", imp.dll));
    let full = format!("{}!{name}", imp.dll);
    let whole = SearchOptions { whole: true, ..Default::default() };
    let hits = c.run(&file, SearchMode::Name, &full, &whole).unwrap();
    assert!(hits.iter().any(|h| h.addr == imp.iat_addr), "{hits:?}");
    assert!(hits.windows(2).all(|w| w[0].addr < w[1].addr));
}

#[test]
fn dump_regions_are_searched_in_address_order() {
    // Регион модуля (выше по адресу) идёт в `sections()` первым — строки и
    // байты всё равно по адресу; UTF-16 и ASCII в разных регионах.
    let lo: u64 = 0x10_0000;
    let hi: u64 = 0x7FF6_0000_0000;
    let mut low = vec![0u8; 0x1000];
    let wide = utf16("dump needle");
    low[0x100..0x100 + wide.len()].copy_from_slice(&wide);
    let mut high = vec![0u8; 0x1000];
    high[0x200..0x200 + 11].copy_from_slice(b"Needle high");
    let bytes = minidump::minidump_with_ranges(&[(lo, &low), (hi, &high)], hi, 0x1000, "app.exe");
    let dump = minidump::DumpFile::write(&bytes);
    let (db, img) = vect_db::open_path(&dump.0).expect("open dump");
    let sections = img.parsed(&db).sections();
    assert!(sections[0].start > sections[1].start, "module region listed first: {sections:?}");
    let (names, overlay) = (BTreeMap::new(), BTreeMap::new());
    let q = SearchQuery {
        mode: SearchMode::String,
        query: "NEEDLE",
        insn_addr: None,
        names: &names,
        overlay: &overlay,
    };
    let hits = search(&db, img, &q).unwrap();
    assert_eq!(addrs(&hits), [lo + 0x100, hi + 0x200], "{hits:?}");
    assert_eq!((hits[0].kind, hits[1].kind), (HitKind::Utf16, HitKind::Ascii));
    let q = SearchQuery { mode: SearchMode::Hex, query: "65 65 64 6c", ..q };
    let hits = search(&db, img, &q).unwrap();
    assert_eq!(addrs(&hits), [hi + 0x201], "{hits:?}");
}

#[test]
fn paging_all_modes_agrees_with_full_ordered_search_beyond_the_default_limit() {
    let count = 640usize;
    let mut text = vec![0x90; count + 1];
    text[count] = 0xc3;
    let code = search_fixture::image(text);
    let mut text = vec![0; count * 12 + 1];
    text[0] = 0xc3;
    for i in 0..count {
        let at = 1 + i * 12;
        text[at..at + 10].copy_from_slice(b"NeedleText");
    }
    let strings = search_fixture::image(text);
    let names = BTreeMap::new();
    let overlay: BTreeMap<_, _> =
        (0..count).map(|i| (i as u64 + 0x1000, format!("Needle{i}"))).collect();
    for (mode, query, file, addr) in [
        (SearchMode::Name, "needle", &code, None),
        (SearchMode::Comment, "needle", &code, None),
        (SearchMode::String, "needle", &strings, None),
        (SearchMode::Insn, "nop", &code, Some(TEXT)),
        (SearchMode::Hex, "90", &code, None),
        (SearchMode::Pattern, "90 ??", &code, None),
    ] {
        let (db, img) = vect_db::open(file).unwrap();
        let q = SearchQuery { mode, query, insn_addr: addr, names: &names, overlay: &overlay };
        let full =
            search_with(&db, img, &q, &SearchOptions { limit: Some(10_000), ..Default::default() })
                .unwrap();
        assert!(full.len() > 500, "non-vacuous {mode} oracle: {}", full.len());
        let mut paged = Vec::new();
        let mut from = 0;
        loop {
            let opts = SearchOptions { from, limit: Some(37), ..Default::default() };
            let (page, more) = vect_db::search_bounded(&db, img, &q, &opts).unwrap();
            assert!(page.len() <= 37);
            if more {
                assert_eq!(page.len(), 37);
                let next = page.last().unwrap().addr.checked_add(1).unwrap();
                assert!(next > from);
                from = next;
            }
            paged.extend(page);
            if !more {
                break;
            }
            assert!(paged.len() <= full.len(), "{mode} page must progress");
        }
        assert_eq!(paged, full, "all addresses/previews/kinds and priority: {mode}");
    }
}

#[test]
fn string_paging_does_not_resurrect_the_overlapping_utf16_match() {
    let file = strings_pe();
    let all = strings_of(&file, "e", &SearchOptions::default());
    let from = TEXT + 0x81;
    let page =
        strings_of(&file, "e", &SearchOptions { from, limit: Some(1), ..Default::default() });
    let expected: Vec<_> = all.into_iter().filter(|h| h.addr >= from).take(1).collect();
    assert_eq!(page, expected);
}
