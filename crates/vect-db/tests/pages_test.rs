//! Страницы кода как входы базы и `PageSource` над ними.
//!
//! Реальный образ — как в `census_test`: тест пропускается, если файла нет на
//! хосте. Смысл набора — один: `PageSource` и `Image` отдают одни и те же байты
//! по каждому исполняемому адресу и каждой длине до `HALO + 1`. Ровно при этом
//! условии CFG, снятый через базу, равен CFG, снятому напрямую.

use vect_analysis::CodeSource;
use vect_db::{Db, HALO, PAGE, PageSource, open};

fn notepad() -> Option<Vec<u8>> {
    let p = r"C:\Windows\System32\notepad.exe";
    if !std::path::Path::new(p).exists() {
        eprintln!("skipping {p}: not present on this host");
        return None;
    }
    Some(std::fs::read(p).unwrap())
}

#[test]
fn pages_cover_every_executable_byte_and_nothing_else() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let text: Vec<_> = image.sections().iter().filter(|s| s.executable).collect();
    let expected: u64 = text.iter().map(|s| (s.end - s.start).div_ceil(PAGE)).sum();
    assert_eq!(db.pages().len() as u64, expected);
    assert!(db.pages().page_at(text[0].start).is_some());
    assert!(
        db.pages().page_at(text[0].start - 1).is_none()
            || image.sections().iter().any(|s| s.executable && s.contains(text[0].start - 1))
    );
    // Последний байт каждой секции принадлежит странице, первый байт за ней —
    // нет: нахлёст хранится, но адресом не владеет.
    for s in &text {
        assert!(db.pages().page_at(s.end - 1).is_some(), "{:#x}", s.end - 1);
        let next_is_code = text.iter().any(|t| t.contains(s.end));
        assert_eq!(db.pages().page_at(s.end).is_some(), next_is_code, "{:#x}", s.end);
    }
}

#[test]
fn page_source_agrees_with_the_image_on_every_executable_address_and_length() {
    // Ровно то условие, при котором CFG через базу равен CFG напрямую.
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let src = PageSource::new(&db, img);
    let started = std::time::Instant::now();
    let mut checked = 0u64;
    for s in image.sections().iter().filter(|s| s.executable) {
        for addr in s.start..s.end {
            for len in 1..=(HALO + 1) {
                assert_eq!(src.bytes_at(addr, len), image.bytes_at(addr, len), "{addr:#x}+{len}");
                checked += 1;
            }
            assert_eq!(src.is_executable(addr), image.is_executable(addr));
        }
    }
    eprintln!("{checked} (addr, len) pairs in {:?}", started.elapsed());
}

#[test]
fn a_request_longer_than_the_halo_is_refused() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let start = img.parsed(&db).sections().iter().find(|s| s.executable).unwrap().start;
    let src = PageSource::new(&db, img);
    assert!(src.bytes_at(start, HALO + 1).is_some());
    assert!(src.bytes_at(start, HALO + 2).is_none());
}

#[test]
fn an_address_outside_the_code_has_no_bytes_and_is_not_executable() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let src = PageSource::new(&db, img);
    let before_the_image = image.base() - 1;
    assert!(src.bytes_at(before_the_image, 1).is_none());
    assert!(!src.is_executable(before_the_image));
    assert!(db.pages().page_at(before_the_image).is_none());
}

#[test]
fn a_file_that_is_not_a_pe_is_an_open_error() {
    assert!(open(b"not a pe").is_err());
}
