//! F24: права страниц модуля v2 — из карты памяти процесса (rdex); секция,
//! исполняемая по таблице секций, со страницами RW на момент снятия
//! (протектор, распаковщик) остаётся кодом для анализа — `RGN0039`.

use super::*;

/// Папка vex0r v2: `app.exe`, его `.text` (`0x1000..0x2000`) в карте памяти
/// — `RW` (`protect 0x4`), остальное — `R`.
fn rw_text_folder(name: &str) -> PathBuf {
    let dir = folder(name);
    std::fs::create_dir_all(dir.join("_capture")).unwrap();
    write(&dir, "_capture/module_app.memory.bin", &module(MAIN, vec![]));
    let size = pe_fixture::SIZE_OF_IMAGE;
    let row = |base: u64, size: u64, protect: &str, protection: &str| {
        json!({"base": format!("{base:#x}"), "size": size, "allocation_base": format!("{MAIN:#x}"),
               "protect": protect, "protection": protection, "state": "commit", "type": "image",
               "module": "app.exe", "module_base": format!("{MAIN:#x}"), "file": null,
               "holes": null, "hints": [], "status": "skipped",
               "skip_reason": "covered_by_saved_payload"})
    };
    write_json(
        &dir,
        "dump_manifest.json",
        &json!({
            "schema_version": 2, "dump_status": "ok",
            "process": {"pid": 9, "name": "app.exe", "bitness": 32},
            "image_base_main": format!("{MAIN:#x}"),
            "modules": [
                {"name": "app.exe", "base": format!("{MAIN:#x}"), "size": size,
                 "file": "_capture/module_app.memory.bin", "file_role": "captured",
                 "capture_file": "_capture/module_app.memory.bin",
                 "layout": "memory", "status": "ok", "warnings": []}
            ],
            "regions": [
                row(MAIN, 0x1000, "0x2", "R"),
                row(MAIN + 0x1000, 0x1000, "0x4", "RW"),
                row(MAIN + 0x2000, u64::from(size) - 0x2000, "0x2", "R"),
            ]
        }),
    );
    dir
}

#[test]
fn a_section_executable_by_its_table_stays_code_when_its_pages_were_rw_at_capture() {
    let dir = rw_text_folder("rw-text");
    let image = open(&dir).unwrap();
    assert!(!image.is_read_only(MAIN + 0x1000, 1), "the pages were RW in the process");
    assert!(
        image.is_executable(MAIN + 0x1000),
        "code by the section table: {:#?}",
        image.diagnostics()
    );
    assert!(!image.is_executable(MAIN + 0x2000), "a data section stays data");
    let line = diag(&image, "RGN0039").expect("the RGN0039 line");
    assert!(line.ends_with("app.exe"), "{line}");
}
