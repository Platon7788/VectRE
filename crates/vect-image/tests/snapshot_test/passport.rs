//! DUMP-SEED: паспорт дампера v2 в форме, которую пишет vex0r (папка
//! Walhalla `l2.bin_dump_15-10-2026_22_49_30`): `null` вместо списков,
//! запись загрузчика о входе модуля, старты потоков. Роль файла модуля
//! (`file_role`, `capture_file`) — как у vex0r: без неё rdex читает папку
//! диалектом паспорта, где `analysis_file` не читается (HANDOFF §1.6).

use vect_image::SeedKind;

use super::*;

const ENTRY: u64 = MAIN + 0x1000;
const THREAD: u64 = MAIN + 0x1010;

fn passport_folder(name: &str, main_base_in_manifest: u64) -> PathBuf {
    let dir = folder(name);
    // Как у vex0r: снятый модуль — в `_capture/`, рядом — файл для анализа.
    std::fs::create_dir_all(dir.join("_capture")).unwrap();
    write(&dir, "_capture/module_app.memory.bin", &module(MAIN, vec![]));
    write(&dir, "app.exe", &module(MAIN, vec![]));
    write(&dir, &region_name(RW, 0x3000, "RW"), &region(RW, 0x3000, 0x22));
    let size = pe_fixture::SIZE_OF_IMAGE;
    write_json(
        &dir,
        "dump_manifest.json",
        &json!({
            "schema_version": 2, "dump_status": "partial",
            "process": {"pid": 9, "name": "app.exe", "bitness": 32, "wow64": true},
            "main": {"file": "app.exe", "bytes": size, "status": "ok", "warnings": []},
            "sidecars": null,
            "loose_regions_manifest": null,
            "modules": [
                {"name": "app.exe", "base": format!("{main_base_in_manifest:#x}"), "size": size,
                 "file": "_capture/module_app.memory.bin", "file_role": "captured",
                 "capture_file": "_capture/module_app.memory.bin", "analysis_file": "app.exe",
                 "layout": "memory", "status": "ok", "skip_reason": null, "warnings": []}
            ],
            "module_observations": [
                {"observation_index": 0, "base": "0x400000", "size": size,
                 "entry_point": format!("{ENTRY:#x}"), "name": "app.exe"},
                {"observation_index": 1, "base": "0x7ffce3ac0000", "size": 4096,
                 "entry_point": null, "name": "ntdll.dll"}
            ],
            "threads": [
                {"tid": 1, "start_address": format!("{THREAD:#x}")},
                {"tid": 2, "start_address": format!("{ENTRY:#x}")},
                {"tid": 3, "start_address": null},
                {"tid": 4, "start_address": "0x7ffce3b16290"}
            ],
            "regions": [
                // Строка карты под модулем (`MEM_IMAGE`, как у vex0r): по ней
                // rdex отображает захваченный файл модуля.
                {"base": format!("{MAIN:#x}"), "size": size, "allocation_base": format!("{MAIN:#x}"),
                 "protect": "0x20", "protection": "RX", "state": "commit", "type": "image",
                 "module": "app.exe", "module_base": format!("{MAIN:#x}"), "file": null,
                 "holes": null, "hints": [], "status": "skipped",
                 "skip_reason": "covered_by_saved_payload"},
                {"base": format!("{RW:#x}"), "size": 0x3000, "allocation_base": format!("{RW:#x}"),
                 "protect": "0x4", "protection": "RW", "state": "commit",
                 "type": "private", "file": region_name(RW, 0x3000, "RW"),
                 "holes": [], "category": null, "hints": null},
                {"base": "0x1000", "size": 61440, "state": "free", "protection": null,
                 "type": null, "file": null, "holes": null, "hints": [],
                 "non_resident_bytes": null, "status": "skipped",
                 "skip_reason": "not_committed"}
            ]
        }),
    );
    dir
}

fn passport_seeds(image: &Image) -> Vec<(u64, SeedKind)> {
    image
        .seed_entries()
        .iter()
        .filter(|s| matches!(s.kind, SeedKind::LoaderEntry | SeedKind::ThreadStart))
        .map(|s| (s.addr, s.kind))
        .collect()
}

#[test]
fn a_v2_manifest_with_nulls_opens_and_seeds_the_loader_entry_and_thread_starts() {
    let dir = passport_folder("passport", MAIN);
    let image = open(&dir).unwrap();
    // Вход загрузчика сильнее старта потока на том же адресе; потоки вне
    // модулей образа и `null` — не семена.
    let want = vec![(ENTRY, SeedKind::LoaderEntry), (THREAD, SeedKind::ThreadStart)];
    assert_eq!(passport_seeds(&image), want);
    assert!(image.diagnostics().iter().any(|d| d.starts_with("dump passport")));
    assert!(SeedKind::LoaderEntry.starts_a_function() && !SeedKind::LoaderEntry.needs_code_check());
    assert!(SeedKind::ThreadStart.starts_a_function() && !SeedKind::ThreadStart.needs_code_check());

    // Один PE из папки — те же семена его модуля.
    let alone = Image::open_path(&dir.join("app.exe")).unwrap();
    assert_eq!(passport_seeds(&alone), want);
}

#[test]
fn a_pe_outside_its_folder_or_at_another_base_gets_no_passport_seeds() {
    let dir = passport_folder("passport-base", MAIN + 0x10_0000);
    let other_base = Image::open_path(&dir.join("app.exe")).unwrap();
    assert!(passport_seeds(&other_base).is_empty(), "the manifest names another base");

    let lone = folder("passport-lone");
    write(&lone, "app.exe", &module(MAIN, vec![]));
    let image = Image::open_path(&lone.join("app.exe")).unwrap();
    assert!(passport_seeds(&image).is_empty());
    assert!(!image.diagnostics().iter().any(|d| d.starts_with("dump passport")));
}
