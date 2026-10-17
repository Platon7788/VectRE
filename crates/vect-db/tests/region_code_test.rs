//! RGN-2: функции папки дампа с кодом в регионах — модули отдельно, регионы
//! следом (`region_code`). Модуль зовёт середину региона, первый байт
//! которого — не код: функция региона находится по адресу, о котором
//! спросил код модуля, а не по началу региона.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use std::path::{Path, PathBuf};

const MAIN: u64 = 0x0040_0000;
const RX: u64 = 0x0090_0000;
const TARGET: u64 = RX + 0x10;

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vectre-db-rgn2-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Модуль в раскладке памяти: вход — `call TARGET; ret`.
fn module() -> Vec<u8> {
    let entry = MAIN + u64::from(pe_fixture::TEXT_RVA);
    let rel = (TARGET as i64 - (entry as i64 + 5)) as i32;
    let mut text = vec![0xE8];
    text.extend_from_slice(&rel.to_le_bytes());
    text.push(0xC3);
    let file = pe_fixture::x86().with_base(MAIN).with_text(text).build();
    let image = vect_image::Image::open(&file).unwrap();
    let len = pe_fixture::SIZE_OF_IMAGE as usize;
    image.pe().unwrap().image().get(0..len).unwrap().into_owned()
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

#[test]
fn a_region_function_the_module_calls_is_found_and_the_modules_are_untouched() {
    let dir = folder("calls");
    std::fs::write(dir.join("app.exe"), module()).unwrap();
    // Первый байт региона — `int3`: начало региона кодом не читается.
    let mut region = vec![0xCC; 0x1000];
    region[0x10..0x13].copy_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret
    let file = format!("region_{RX:016X}_00001000_RX.bin");
    std::fs::write(dir.join(&file), region).unwrap();
    let size = pe_fixture::SIZE_OF_IMAGE;
    write(
        &dir,
        "dump_manifest.json",
        &format!(
            r#"{{"schema_version": 1, "dump_status": "ok",
              "process": {{"pid": 7, "name": "app.exe", "bitness": 32}},
              "image_base_main": "0x400000",
              "main": {{"file": "app.exe", "bytes": {size}, "status": "ok", "warnings": 0}},
              "sidecars": [], "loose_regions_manifest": "regions_manifest.json"}}"#
        ),
    );
    write(
        &dir,
        "regions_manifest.json",
        &format!(
            r#"{{"schema_version": 1, "pid": 7, "process_name": "app.exe", "bitness": 32,
              "regions": [{{"base": "{RX:#018x}", "size": 4096, "protection": "RX",
                "category": "UnpackedCodeCandidate", "file": "{file}",
                "non_resident_bytes": 0, "hints": []}}]}}"#
        ),
    );
    let (db, img) = vect_db::open_path(&dir).unwrap();
    let found = vect_db::queries::functions(&db, img);
    let entry = MAIN + u64::from(pe_fixture::TEXT_RVA);
    assert_eq!(found, &vec![entry, TARGET], "{found:x?}");
    let _ = std::fs::remove_dir_all(&dir);
}
