//! Импорты образа: над директорией импорта rdex, адреса IAT — в адресах, не
//! в RVA.

mod pe_fixture;

use std::collections::HashSet;

use vect_image::Image;

const NOTEPAD64: &str = r"C:\Windows\System32\notepad.exe";
const NOTEPAD32: &str = r"C:\Windows\SysWOW64\notepad.exe";

fn check(path: &str) {
    if !std::path::Path::new(path).exists() {
        vect_image::test_input::missing(format_args!("{path}: not present on this host"));
        return;
    }
    let file = std::fs::read(path).unwrap();
    let image = Image::open(&file).unwrap();
    let imports = image.imports_slice();
    // На Windows 11 `GetProcAddress` импортируется из API-набора
    // `api-ms-win-core-libraryloader-l1-2-0.dll`, а не из `KERNEL32.dll`;
    // регистр DLL — как в образе, сравнение без учёта регистра.
    assert!(
        imports.iter().any(|i| i.name.as_deref() == Some("GetProcAddress")
            && (i.dll.eq_ignore_ascii_case("KERNEL32.dll")
                || i.dll.to_ascii_lowercase().starts_with("api-ms-win-core-libraryloader"))),
        "{path}: {imports:?}"
    );
    // Именованный импорт — без ординала, ординальный — без имени.
    assert!(imports.iter().all(|i| i.name.is_some() != i.ordinal.is_some()));
    // Адреса IAT уникальны, внутри образа и по возрастанию.
    let mut seen = HashSet::new();
    let width = usize::try_from(image.bits() / 8).unwrap();
    for i in imports {
        assert!(seen.insert(i.iat_addr), "{path}: duplicate IAT slot {:#x}", i.iat_addr);
        assert!(image.bytes_at(i.iat_addr, width).is_some(), "{path}: {:#x} outside", i.iat_addr);
    }
    assert!(imports.windows(2).all(|w| w[0].iat_addr < w[1].iat_addr), "{path}: not sorted");
}

#[test]
fn notepad64_imports_get_proc_address_from_kernel32_or_its_api_set() {
    check(NOTEPAD64);
}

#[test]
fn notepad32_imports_get_proc_address_from_kernel32_or_its_api_set() {
    check(NOTEPAD32);
}

#[test]
fn an_image_without_an_import_directory_imports_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.imports_slice().is_empty());
}

/// IMG-3: отложенные импорты (`/DELAYLOAD`) — в том же списке, с `delay`.
/// Системные образы с delay-load есть на любом Windows; какой именно —
/// берём первый найденный из списка.
#[test]
fn delay_load_imports_are_listed_and_flagged() {
    let candidates = [
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\shell32.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\System32\mmc.exe",
    ];
    let mut checked = 0;
    for path in candidates {
        let Ok(file) = std::fs::read(path) else { continue };
        let image = Image::open(&file).unwrap();
        let imports = image.imports_slice();
        let delayed: Vec<_> = imports.iter().filter(|i| i.delay).collect();
        if delayed.is_empty() {
            continue;
        }
        checked += 1;
        let width = usize::try_from(image.bits() / 8).unwrap();
        for i in &delayed {
            assert!(image.bytes_at(i.iat_addr, width).is_some(), "{path}: {i:?} outside");
            assert!(i.name.is_some() != i.ordinal.is_some(), "{path}: {i:?}");
        }
        assert!(imports.windows(2).all(|w| w[0].iat_addr <= w[1].iat_addr), "{path}: not sorted");
        assert!(imports.iter().any(|i| !i.delay), "{path}: ordinary imports are still there");
        assert!(
            image.diagnostics().iter().all(|d| !d.contains("import directory")),
            "{:?}",
            image.diagnostics()
        );
    }
    if checked == 0 {
        vect_image::test_input::missing(format_args!(
            "no candidate with delay-load imports on this host"
        ));
    }
}

/// IMG-9: директория импорта, которую rdex не прочитал, — не молчаливое
/// «импортов нет», а строка в `diagnostics()`; образ при этом открывается.
#[test]
fn an_unreadable_import_directory_is_named_in_diagnostics() {
    let mut file = pe_fixture::x64().build();
    // Слот директории импорта (индекс 1) — сразу за слотом экспорта.
    let slot = pe_fixture::export_directory_size_offset() - 4 + 8;
    pe_fixture::write32(&mut file, slot, pe_fixture::TEXT_RVA);
    pe_fixture::write32(&mut file, slot + 4, 40);
    // Дескриптор в начале `.text` (файловое смещение SIZE_OF_HEADERS): все
    // RVA — далеко за образом.
    let at = pe_fixture::SIZE_OF_HEADERS as usize;
    for field in [0, 12, 16] {
        pe_fixture::write32(&mut file, at + field, 0x7FFF_0000);
    }
    let image = Image::open(&file).expect("an import table must not close the image");
    assert!(image.imports_slice().is_empty());
    let diag = image.diagnostics();
    assert!(diag.iter().any(|d| d.starts_with("import directory: ")), "{diag:?}");
}

/// SYNC-FIX: отказы двух директорий — две строки: склеенные получили бы один
/// уровень на двоих, по первому коду.
#[test]
fn two_refused_import_directories_are_two_lines() {
    let mut file = pe_fixture::x64().build();
    let import = pe_fixture::export_directory_size_offset() - 4 + 8;
    let at = pe_fixture::SIZE_OF_HEADERS as usize;
    // Обычные импорты (индекс 1) и отложенные (13): дескриптор каждой — в
    // `.text`, все его RVA далеко за образом.
    for (slot, offset, size) in [(import, 0, 40), (import + 12 * 8, 64, 64)] {
        pe_fixture::write32(&mut file, slot, pe_fixture::TEXT_RVA + offset);
        pe_fixture::write32(&mut file, slot + 4, size);
        for field in (0..32).step_by(4) {
            pe_fixture::write32(&mut file, at + offset as usize + field, 0x7FFF_0000);
        }
    }
    let image = Image::open(&file).expect("an import table must not close the image");
    let diag = image.diagnostics();
    let of = |what: &str| diag.iter().filter(|d| d.starts_with(what)).count();
    assert_eq!(of("import directory: "), 1, "{diag:?}");
    assert_eq!(of("delay-load import directory: "), 1, "{diag:?}");
}
