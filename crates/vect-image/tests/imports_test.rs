//! Импорты образа: над директорией импорта rdex, адреса IAT — в адресах, не
//! в RVA.

mod pe_fixture;

use std::collections::HashSet;

use vect_image::Image;

const NOTEPAD64: &str = r"C:\Windows\System32\notepad.exe";
const NOTEPAD32: &str = r"C:\Windows\SysWOW64\notepad.exe";

fn check(path: &str) {
    if !std::path::Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return;
    }
    let file = std::fs::read(path).unwrap();
    let image = Image::open(&file).unwrap();
    let imports = image.imports();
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
    for i in &imports {
        assert!(seen.insert(i.iat_addr), "{path}: duplicate IAT slot {:#x}", i.iat_addr);
        assert!(image.bytes_at(i.iat_addr, width).is_some(), "{path}: {:#x} outside", i.iat_addr);
    }
    assert!(imports.windows(2).all(|w| w[0].iat_addr < w[1].iat_addr), "{path}: not sorted");
}

#[test]
fn notepad64_imports_get_proc_address_from_kernel32() {
    check(NOTEPAD64);
}

#[test]
fn notepad32_imports_get_proc_address_from_kernel32() {
    check(NOTEPAD32);
}

#[test]
fn an_image_without_an_import_directory_imports_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.imports().is_empty());
}
