//! Манифест v2: базы модулей из манифеста, регионы в нём же, дыры,
//! незаписанные регионы, снятие без остановки потоков.

use super::*;

fn v2_folder(name: &str, dll_base_in_manifest: u64) -> PathBuf {
    let dir = folder(name);
    write(&dir, "app.exe", &module(MAIN, vec![]));
    write(&dir, "lib.dll", &module(DLL, vec![pe_fixture::Export::code("Foo", 0x1000)]));
    write(&dir, &region_name(RW, 0x3000, "RW"), &region(RW, 0x3000, 0x22));
    let size = pe_fixture::SIZE_OF_IMAGE;
    write_json(
        &dir,
        "dump_manifest.json",
        &json!({
            "schema_version": 2, "dump_status": "ok",
            "dumper": {"name": "vex0r", "version": "1.4.0", "process_suspended": false},
            "process": {"pid": 9, "name": "app.exe", "bitness": 32, "wow64": true},
            "image_base_main": "0x400000",
            "modules": [
                {"name": "app.exe", "base": "0x00400000", "size": size, "file": "app.exe",
                 "layout": "memory", "status": "ok", "warnings": []},
                {"name": "lib.dll", "base": format!("{dll_base_in_manifest:#x}"), "size": size,
                 "file": "lib.dll", "layout": "memory", "status": "ok",
                 "warnings": [{"code": "x", "message": "y"}]},
                {"name": "ntdll.dll", "base": "0x7FF000000000", "bitness": 64, "file": null,
                 "status": "skipped", "skip_reason": "WOW64 64-bit module omitted"}
            ],
            "regions": [
                {"base": format!("{RW:#x}"), "size": 0x3000, "protection": "RW", "protect": "0x04",
                 "type": "private", "file": region_name(RW, 0x3000, "RW"),
                 "holes": [{"offset": 0x1000, "size": 0x1000, "filled": "zero"}],
                 "category": "DataMemoryWritable", "hints": []},
                {"base": "0x00A00000", "size": 0x1000, "protection": "R", "type": "mapped",
                 "file": null, "skip_reason": "reserve"}
            ]
        }),
    );
    dir
}

#[test]
fn v2_bases_come_from_the_manifest_and_holes_are_unknown_bytes() {
    let dir = v2_folder("v2", DLL);
    let image = open(&dir).unwrap();
    let info = image.dump_meta().and_then(|m| m.snapshot.as_deref()).unwrap();
    assert_eq!(info.schema_version, 2);
    assert_eq!(info.dumper.as_deref(), Some("vex0r 1.4.0"));
    assert_eq!(info.wow64, Some(true));
    assert!(info.modules.iter().all(|m| m.base_from_manifest));
    assert!(diag(&image, "RGN0014").is_none(), "manifest and header agree");
    // Дыра v2: второй лист региона не отображён.
    assert!(image.bytes_at(RW, 4).is_some());
    assert_eq!(image.bytes_at(RW + 0x1000, 1), None, "the hole is unknown, not zeros");
    assert_eq!(image.bytes_at(RW + 0x2000, 1).as_deref(), Some(&[0x22][..]));
    let rw = info.regions.iter().find(|r| r.base == RW).unwrap();
    assert_eq!(rw.kind.as_deref(), Some("private"));
    assert_eq!((rw.mapped, rw.holes.as_slice()), (0x2000, &[(0x1000, 0x1000)][..]));
    let reserve = info.regions.iter().find(|r| r.base == 0xA0_0000).unwrap();
    assert_eq!((reserve.file.as_deref(), reserve.mapped), (None, 0));
    assert!(diag(&image, "RGN0018").is_some(), "a listed region without a file");
    assert!(diag(&image, "RGN0028").is_some(), "not suspended");
    assert!(image.exports_slice().iter().any(|e| e.name == "Foo" && e.addr == DLL + 0x1000));
}

#[test]
fn a_v2_base_that_differs_from_the_header_wins_and_is_reported() {
    let moved = 0x2000_0000;
    let dir = v2_folder("v2-moved", moved);
    let image = open(&dir).unwrap();
    assert!(image.modules().iter().any(|m| m.name == "lib.dll" && m.base == moved));
    let line = diag(&image, "RGN0014").expect("base conflict");
    assert!(line.contains("lib.dll") && line.contains("0x20000000"), "{line}");
}

#[test]
fn v1_and_v2_of_the_same_bytes_have_one_key() {
    let a = v1("key-v1");
    // Та же папка, но манифест v2 с теми же базами и размерами.
    let b = v1("key-v2");
    let size = pe_fixture::SIZE_OF_IMAGE;
    let mut regions = v1_regions()["regions"].clone();
    regions.as_array_mut().unwrap().iter_mut().for_each(|r| r["type"] = json!("private"));
    write_json(
        &b,
        "dump_manifest.json",
        &json!({
            "schema_version": 2, "process": {"name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": [
                {"name": "app.exe", "base": "0x400000", "size": size, "file": "app.exe"},
                {"name": "lib.dll", "base": "0x10000000", "size": size, "file": "lib.dll"}
            ],
            "regions": regions
        }),
    );
    std::fs::remove_file(b.join("regions_manifest.json")).unwrap();
    let ka = vect_image::snapshot_identity(&a).unwrap();
    assert_eq!(ka, vect_image::snapshot_identity(&b).unwrap());
    assert_eq!(ka, vect_image::snapshot_identity(&a.join("dump_manifest.json")).unwrap());
    // Один байт региона — другой ключ.
    write(&b, &region_name(RW, 0x1000, "RW"), &region(RW, 0x1000, 0x12));
    assert_ne!(ka, vect_image::snapshot_identity(&b).unwrap());
}
