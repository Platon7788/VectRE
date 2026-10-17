//! `imports` и `strings` — запросы по образу, не по функции.

use vect_db::{StringKind, imports, open, strings};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn imports_of_notepad64_name_get_proc_address_from_kernel32() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let list = imports(&db, img);
    // На Windows 11 `GetProcAddress` импортируется из API-набора
    // `api-ms-win-core-libraryloader-l1-2-0.dll`, а не из `KERNEL32.dll`;
    // регистр DLL — как в образе, сравнение без учёта регистра.
    assert!(
        list.iter().any(|i| i.name.as_deref() == Some("GetProcAddress")
            && (i.dll.eq_ignore_ascii_case("KERNEL32.dll")
                || i.dll.to_ascii_lowercase().starts_with("api-ms-win-core-libraryloader"))),
        "{list:?}"
    );
    assert!(list.windows(2).all(|w| w[0].iat_addr < w[1].iat_addr), "not sorted by iat_addr");
    // Из кэша: второй вызов — та же ссылка.
    assert!(std::ptr::eq(list, imports(&db, img)));
}

#[test]
fn strings_of_notepad64_contain_notepad_in_utf16_and_are_sorted() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let list = strings(&db, img);
    assert!(
        list.iter().any(|s| s.kind == StringKind::Utf16Le && s.text.contains("Notepad")),
        "no UTF-16 'Notepad' among {} strings",
        list.len()
    );
    assert!(list.iter().any(|s| s.kind == StringKind::Ascii), "no ASCII strings at all");
    assert!(list.iter().all(|s| s.text.chars().count() >= 4), "a string shorter than 4");
    // STR-1: текст — печатные знаки любого письма и `\t \n \r`, без
    // управляющих; байты текста — ровно байты образа в кодировке строки.
    let fine = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    assert!(list.iter().all(|s| s.text.chars().all(fine)));
    let image = img.parsed(&db);
    for s in list.iter() {
        let bytes = image.bytes_at(s.addr, s.bytes as usize).expect("string bytes");
        assert_eq!(&*bytes, s.kind.encode(&s.text).as_slice(), "{s:?}");
    }
    for s in list.iter().filter(|s| !s.text.is_ascii()) {
        eprintln!("  {:#x} {:?} {:?}", s.addr, s.kind, s.text);
    }
    assert!(list.windows(2).all(|w| w[0].addr < w[1].addr), "not sorted by addr");
    eprintln!("notepad64: {} strings", list.len());
}
