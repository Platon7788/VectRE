//! Папка v1 открывается одним образом: модули по базам заголовков, регионы
//! по своим адресам, между ними — ничего; паспорт с подсказками дампера.

use super::*;

#[test]
fn a_v1_folder_is_one_dump_image_with_modules_and_regions() {
    let dir = v1("open");
    let image = open(&dir).unwrap();
    assert!(image.is_dump());
    assert_eq!(image.bits(), 32);
    assert_eq!(image.base(), MAIN);
    assert_eq!(image.entry_point(), Some(MAIN + 0x1000), "the main module's entry");
    let bases: Vec<(String, u64)> =
        image.modules().iter().map(|m| (m.name.clone(), m.base)).collect();
    assert_eq!(bases, [("app.exe".to_owned(), MAIN), ("lib.dll".to_owned(), DLL)]);
    // Модуль дампа читается rdex по памяти: экспорт DLL — по её базе.
    let foo = image.exports_slice().iter().find(|e| e.name == "Foo").expect("Foo");
    assert_eq!(foo.addr, DLL + 0x1000);
    // Регионы — по своим адресам, первые 4 байта — база.
    assert_eq!(image.bytes_at(RW, 4).as_deref(), Some(&(RW as u32).to_le_bytes()[..]));
    assert_eq!(image.bytes_at(RX + 4, 2).as_deref(), Some(&[0xCC, 0xCC][..]));
    // Дыра между регионами — не нули, а ничего.
    assert_eq!(image.bytes_at(RW + 0x1000, 1), None);
    assert_eq!(image.bytes_at(RW + 0xFFE, 4), None, "a read into the hole");
    // Код модуля — исполняемый, регион RX — тоже (RGN-2, `code.rs`).
    assert!(image.is_executable(MAIN + 0x1000));
    assert!(image.is_executable(RX));
    assert!(image.is_read_only(RX, 1) && !image.is_read_only(RW, 1));
    let info = image.dump_meta().and_then(|m| m.snapshot.as_deref()).expect("passport");
    assert_eq!(info.schema_version, 1);
    assert_eq!(info.process_name.as_deref(), Some("app.exe"));
    assert_eq!(info.pid, Some(7));
    assert_eq!(info.regions.len(), 2);
    assert_eq!(info.regions[1].category.as_deref(), Some("UnpackedCodeCandidate"));
    assert_eq!(info.regions[1].hints, ["may contain unpacked code"]);
    assert_eq!(info.regions[1].mapped, 0x1000);
    assert!(info.modules.iter().all(|m| !m.base_from_manifest), "v1: bases from headers");
    assert_eq!(info.skipped_modules.len(), 1);
    assert!(info.skipped_modules[0].reason.contains("WOW64"));
    let skipped = diag(&image, "RGN0017").expect("skipped module line");
    assert!(skipped.contains("ntdll.dll"), "{skipped}");
}

#[test]
fn the_manifest_the_regions_file_and_the_folder_open_the_same_image() {
    let dir = v1("paths");
    let a = open(&dir).unwrap();
    let b = open(&dir.join("dump_manifest.json")).unwrap();
    let c = open(&dir.join("regions_manifest.json")).unwrap();
    for other in [&b, &c] {
        assert_eq!(other.modules().len(), a.modules().len());
        assert_eq!(other.sections().len(), a.sections().len());
        assert_eq!(other.diagnostics(), a.diagnostics());
    }
    assert_eq!(vect_image::snapshot_folder(&dir.join("regions_manifest.json")), Some(dir.clone()));
    assert_eq!(vect_image::snapshot_folder(&dir.join("app.exe")), None, "a PE is not a folder");
}

#[test]
fn listing_sections_cut_modules_by_their_section_table_and_keep_regions() {
    let dir = v1("listing");
    let image = open(&dir).unwrap();
    let sections = image.listing_sections();
    let text = sections.iter().find(|s| s.start == MAIN + 0x1000).expect(".text of app.exe");
    assert!(text.executable && text.name == "app.exe");
    assert!(sections.iter().any(|s| s.start == RW && s.name.is_empty() && !s.executable));
    assert!(sections.windows(2).all(|w| w[0].start <= w[1].start));
}
