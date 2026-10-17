//! RGN-2: код в регионах папки. Исполняемый регион (`RX` / `RWX`, у
//! дампера — `UnpackedCodeCandidate`) — код: его первый байт — семя
//! (проверяемое как код); вызов из него в модуль — ссылка на экспорт, не
//! новая функция модуля;
//! исполняемая отображённая секция (`MappedSection`, v2 `type: mapped`) по
//! умолчанию не код — строка `RGN0038`.

use vect_analysis::discover_functions;
use vect_disasm::Disassembler;
use vect_image::SeedKind;

use super::*;

/// Отображённая секция `RX` — дальше от остальных регионов.
const MAPPED: u64 = 0x0098_0000;

/// `push ebp; mov ebp, esp; call Foo; pop ebp; ret` по адресу `RX`.
fn region_code(export: u64) -> Vec<u8> {
    let rel = (export as i64 - (RX as i64 + 8)) as i32;
    let mut code = vec![0x55, 0x8B, 0xEC, 0xE8];
    code.extend_from_slice(&rel.to_le_bytes());
    code.extend_from_slice(&[0x5D, 0xC3]);
    let mut b = vec![0xCC; 0x1000];
    b[..code.len()].copy_from_slice(&code);
    b
}

fn code_folder(name: &str) -> PathBuf {
    let dir = folder(name);
    let export = DLL + 0x1000;
    write(&dir, "app.exe", &module(MAIN, vec![]));
    write(&dir, "lib.dll", &module(DLL, vec![pe_fixture::Export::code("Foo", 0x1000)]));
    // Данные держат указатели на код региона: не семена (кучу RGN-2 не
    // прочёсывает — это чтение всей кучи).
    let mut data = vec![0u8; 0x1000];
    data[0x10..0x14].copy_from_slice(&(RX as u32).to_le_bytes());
    data[0x20..0x24].copy_from_slice(&(RX as u32).to_le_bytes());
    write(&dir, &region_name(RW, 0x1000, "RW"), &data);
    write(&dir, &region_name(RX, 0x1000, "RX"), &region_code(export));
    write(&dir, &region_name(MAPPED, 0x1000, "RX"), &region_code(export));
    write_json(&dir, "dump_manifest.json", &v1_manifest());
    let mut regions = v1_regions();
    regions["regions"].as_array_mut().unwrap().push(json!({
        "base": format!("{MAPPED:#018x}"), "size": 4096, "protection": "RX",
        "category": "MappedSection", "file": region_name(MAPPED, 0x1000, "RX"),
        "non_resident_bytes": 0, "hints": ["file/section mapping"]
    }));
    write_json(&dir, "regions_manifest.json", &regions);
    dir
}

#[test]
fn an_executable_region_is_code_and_a_mapped_section_is_not_by_default() {
    let dir = code_folder("code");
    let image = open(&dir).unwrap();
    assert!(image.is_executable(RX), "an unpacked-code candidate is code");
    assert!(image.is_read_only(RX, 1), "RX: not writable");
    assert!(!image.is_executable(MAPPED), "a mapped section is not code by default");
    assert!(!image.is_executable(RW));
    let line = diag(&image, "RGN0038").expect("the mapped section's line");
    assert!(line.contains(&region_name(MAPPED, 0x1000, "RX")), "{line}");
    assert!(!line.contains(&region_name(RX, 0x1000, "RX")), "{line}");
    let listed = image.listing_sections();
    assert!(listed.iter().any(|s| s.start == RX && s.executable && s.name.is_empty()));
}

#[test]
fn a_function_at_a_regions_start_is_found_and_its_call_names_a_module_export() {
    let dir = code_folder("calls");
    let image = open(&dir).unwrap();
    let starts: Vec<u64> = image
        .seed_entries()
        .iter()
        .filter(|s| s.kind == SeedKind::RegionStart)
        .map(|s| s.addr)
        .collect();
    assert_eq!(starts, [RX], "only the code region, not the mapped section or the data");
    assert!(SeedKind::RegionStart.starts_a_function() && SeedKind::RegionStart.needs_code_check());
    assert!(image.diagnostics().iter().any(|l| l.contains("1 executable region(s) seeded")));
    let dis = Disassembler::new(image.bits()).expect("32");
    let functions = discover_functions(&image, &dis, &starts, &[]);
    let export = DLL + 0x1000;
    // Функция региона — одна: её вызов в модуль функцией модуля не делает
    // (функции модуля — его собственный анализ, здесь — экспорт `Foo`).
    assert_eq!(functions, [RX]);
    let with_export = discover_functions(&image, &dis, &[RX, export], &[]);
    assert_eq!(with_export, [RX, export]);
    let call = dis.decode_at(&image.bytes_at(RX + 3, 5).unwrap(), RX + 3);
    assert_eq!((call.flow, call.target), (vect_disasm::Flow::Call, Some(export)), "calls Foo");
    let named = image.exports_slice().iter().find(|e| e.addr == export).map(|e| e.name.as_str());
    assert_eq!(named, Some("Foo"), "the call's target is the module's export");
}
