//! Страницы кода как входы базы и `PageSource` над ними.
//!
//! Реальный образ — как в `census_test`: тест пропускается, если файла нет на
//! хосте. Смысл набора — один: `PageSource` и `Image` отдают одни и те же байты
//! по каждому исполняемому адресу и каждой длине до `HALO + 1`. Ровно при этом
//! условии CFG, снятый через базу, равен CFG, снятому напрямую.

use std::collections::HashMap;

use vect_analysis::CodeSource;
use vect_db::{Db, HALO, PAGE, PageSource, open, patch};
use vect_image::Image;

fn notepad() -> Option<Vec<u8>> {
    let p = r"C:\Windows\System32\notepad.exe";
    if !std::path::Path::new(p).exists() {
        vect_image::test_input::missing(format_args!("{p}: not present on this host"));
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

/// Образ с наложенными байтами — эталон для страниц после патчей: `Image`
/// с картой `адрес → байт` поверх. Границы те же, что у `Image::bytes_at`
/// (решает образ), байты — из плоской копии с патчами.
struct Overlay<'a> {
    image: &'a Image,
    flat: Vec<u8>,
}

impl<'a> Overlay<'a> {
    fn new(image: &'a Image, patched: &HashMap<u64, u8>) -> Self {
        // Длина образа наружу не отдаётся — находится двоичным поиском по
        // `bytes_at(base, n)`.
        let (mut lo, mut hi) = (0usize, 1usize << 32);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if image.bytes_at(image.base(), mid).is_some() { lo = mid } else { hi = mid - 1 }
        }
        let mut flat = image.bytes_at(image.base(), lo).unwrap().to_vec();
        for (&addr, &byte) in patched {
            flat[usize::try_from(addr - image.base()).unwrap()] = byte;
        }
        Self { image, flat }
    }
}

impl CodeSource for Overlay<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.image.bytes_at(addr, len)?;
        let off = usize::try_from(addr - self.image.base()).unwrap();
        Some(std::borrow::Cow::Borrowed(&self.flat[off..off + len]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.image.is_executable(addr)
    }
}

/// После патчей `PageSource` равен образу с теми же патчами — по каждому
/// исполняемому адресу и каждой длине до `HALO + 1`. Патчи ложатся туда, где
/// страница хранит чужие байты: в первые байты страницы (нахлёст предыдущей)
/// и в начало секции, примыкающей к предыдущей (нахлёст её последней
/// страницы), — и многобайтовые, чтобы нахлёст обновлялся не по одному байту.
#[test]
fn page_source_agrees_with_the_patched_image_after_patches() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let image = img.parsed(&db).clone();
    let code: Vec<_> = image.sections().iter().filter(|s| s.executable).cloned().collect();
    // Начала страниц, чьи первые байты лежат в нахлёсте предыдущей: вторая
    // страница первой секции и первая страница каждой секции, примыкающей к
    // коду, — как в `patch_test::patching_the_first_bytes_of_a_page_…`.
    let mut starts = vec![code[0].start + PAGE];
    starts
        .extend(code[1..].iter().map(|s| s.start).filter(|&a| db.pages().page_at(a - 1).is_some()));
    assert!(starts.len() >= 2, "{starts:x?}");

    let mut plan: Vec<(u64, Vec<u8>)> = Vec::new();
    for (i, &start) in starts.iter().enumerate() {
        // Весь нахлёст целиком, от первого байта страницы; ещё один байт
        // сразу за ним и один — в глубине страницы, вне чужого нахлёста.
        plan.push((
            start,
            (0..HALO as u8).map(|k| k.wrapping_mul(37).wrapping_add(i as u8)).collect(),
        ));
        plan.push((start + HALO as u64, vec![0xC3]));
        plan.push((start + PAGE / 2, vec![0x90, 0x90, 0x90]));
        // Последние байты предыдущей страницы — владелец один, нахлёста нет.
        plan.push((start - 2, vec![0xCC, 0xCC]));
    }
    let mut overlay: HashMap<u64, u8> = HashMap::new();
    for (addr, bytes) in &plan {
        patch(&mut db, *addr, bytes).unwrap_or_else(|e| panic!("{addr:#x}: {e}"));
        for (k, &b) in bytes.iter().enumerate() {
            overlay.insert(addr + k as u64, b);
        }
    }
    assert_eq!(overlay.len(), starts.len() * (HALO + 6));

    let expected = Overlay::new(&image, &overlay);
    let src = PageSource::new(&db, img);
    let mut checked = 0u64;
    for s in &code {
        for addr in s.start..s.end {
            for len in 1..=(HALO + 1) {
                assert_eq!(
                    src.bytes_at(addr, len),
                    expected.bytes_at(addr, len),
                    "{addr:#x}+{len}"
                );
                checked += 1;
            }
        }
    }
    // Каждый патченный байт читается патченным — и не только с одной страницы.
    for (&addr, &byte) in &overlay {
        assert_eq!(src.bytes_at(addr, 1).unwrap()[0], byte, "{addr:#x}");
    }
    eprintln!("{} patched bytes, {checked} (addr, len) pairs", overlay.len());
}

#[test]
fn data_reads_come_from_the_image_and_a_read_into_code_goes_through_the_pages() {
    // Таблицы указателей на функции лежат в `.rdata`; `discover_functions`
    // читает их через тот же `PageSource`, и байты — ровно как в образе.
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let src = PageSource::new(&db, img);
    let data = image.sections().iter().find(|s| !s.executable && s.name == ".rdata").unwrap();
    for len in [1usize, 4, 8, HALO + 1] {
        assert_eq!(src.bytes_at(data.start, len), image.bytes_at(data.start, len));
    }
    assert!(!src.is_executable(data.start));
    // Диапазон, начавшийся в данных и залезающий в код, страницы не обходит:
    // конец в коде — ответ по страницам (а страницы им не владеют — `None`).
    let text = image.sections().iter().find(|s| s.executable).unwrap();
    if text.start > image.base() && !image.is_executable(text.start - 1) {
        assert!(src.bytes_at(text.start - 1, 2).is_none());
    }
}
