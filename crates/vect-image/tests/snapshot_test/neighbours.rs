//! N1: a PE file from a dump folder knows the other modules of the folder —
//! an address outside it has a module and, at an export, the export's names.
//! Only the folder the passport reads, only with this file's name and base,
//! never through a link; ranges with two owners are refused.

use super::*;

const MEMBER: &str = "?f@A@@QAEXH@Z";

/// `app.exe` at [`MAIN`], `lib.dll` at [`DLL`] exporting [`MEMBER`] at
/// `+0x1000`, and `extra` modules `(name, base)`; the manifest names
/// `app.exe` at `app_base`.
fn neighbour_folder(name: &str, app_base: u64, extra: &[(&str, u64)]) -> PathBuf {
    let dir = folder(name);
    write(&dir, "app.exe", &module(MAIN, vec![]));
    write(&dir, "lib.dll", &module(DLL, vec![pe_fixture::Export::code(MEMBER, 0x1000)]));
    let size = pe_fixture::SIZE_OF_IMAGE;
    let entry = |name: &str, base: u64| {
        json!({"name": name, "base": format!("{base:#x}"), "size": size, "file": name,
               "layout": "memory", "status": "ok", "warnings": []})
    };
    let mut modules = vec![entry("app.exe", app_base), entry("lib.dll", DLL)];
    for &(name, base) in extra {
        write(&dir, name, &module(base, vec![pe_fixture::Export::code("g", 0x1000)]));
        modules.push(entry(name, base));
    }
    write_json(
        &dir,
        "dump_manifest.json",
        &json!({
            "schema_version": 2, "dump_status": "ok",
            "process": {"pid": 9, "name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "modules": modules,
            "regions": []
        }),
    );
    dir
}

#[test]
fn an_address_in_a_neighbour_has_its_module_and_export_names() {
    let dir = neighbour_folder("nb-two", MAIN, &[]);
    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    let (m, e) = nb.export_at(DLL + 0x1000).expect("the export of lib.dll");
    assert_eq!((m.name.as_str(), m.base), ("lib.dll", DLL));
    assert_eq!(e.names, vec![MEMBER.to_owned()]);
    assert!(e.code, "the export lies in .text");
    assert!(nb.export_at(DLL + 0x1001).is_none());
    assert_eq!(nb.module_at(DLL + 0x2000).map(|m| m.name.as_str()), Some("lib.dll"));
    assert!(nb.module_at(MAIN + 0x1000).is_none(), "the image is no neighbour of itself");
    assert_ne!(nb.digest(), [0; 32]);

    // Another export name: another digest.
    write(&dir, "lib.dll", &module(DLL, vec![pe_fixture::Export::code("h", 0x1000)]));
    let again = Image::open_path(&dir.join("app.exe")).unwrap();
    assert_ne!(again.neighbours().digest(), nb.digest());
}

#[test]
fn a_file_the_manifest_lists_at_another_base_or_outside_a_folder_has_none() {
    let dir = neighbour_folder("nb-base", MAIN + 0x10_0000, &[]);
    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    assert!(image.neighbours().is_empty());

    let lone = folder("nb-lone");
    write(&lone, "app.exe", &module(MAIN, vec![]));
    write(&lone, "lib.dll", &module(DLL, vec![pe_fixture::Export::code(MEMBER, 0x1000)]));
    let image = Image::open_path(&lone.join("app.exe")).unwrap();
    assert!(image.neighbours().is_empty(), "a DLL beside a program is not read");
}

/// rdex places no module whose range another one holds: such a module is no
/// neighbour (the table refuses it too: `neighbours::tests`).
#[test]
fn modules_whose_ranges_overlap_the_image_or_each_other_are_no_neighbours() {
    let over = DLL + 0x2000;
    let inside = MAIN + 0x1000;
    let dir = neighbour_folder("nb-overlap", MAIN, &[("over.dll", over), ("inside.dll", inside)]);
    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    let names: Vec<&str> = nb.modules().iter().map(|m| m.name.as_str()).collect();
    assert!(!names.contains(&"over.dll") && !names.contains(&"inside.dll"), "{names:?}");
    assert!(nb.module_at(inside).is_none());
    assert!(nb.export_at(over + 0x1000).is_none());
}

#[cfg(windows)]
#[test]
fn a_folder_with_a_link_gives_no_neighbours() {
    let dir = neighbour_folder("nb-link", MAIN, &[]);
    let outside = folder("nb-link-outside");
    let link = dir.join("out");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, &outside])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let empty = image.neighbours().is_empty();
    std::fs::remove_dir(&link).unwrap();
    assert!(empty);
}

/// N4: a protector's stub outside every module (`jmp [cell]`, `jmp rel32`)
/// that lands on a neighbour's export is that export; an undecorated export
/// a stub or the image's own code reaches frees what its body's `ret N`
/// says. `lib.dll`: `Foo` at `+0x1000` (`ret 8`), `Bar` at `+0x1010`
/// (`ret 4`). `RX + 0x20`: `jmp [RX + 0x40]` (the cell holds `Foo`);
/// `RX + 0x30`: `jmp Foo`; `RX + 0x50`: `jmp [RX + 0x44]` into `Foo + 1`.
/// `app.exe` calls `Bar` directly.
#[test]
fn a_stub_outside_the_modules_is_the_export_it_jumps_to() {
    const RXB: u64 = RX;
    let foo = DLL + 0x1000;
    let bar = DLL + 0x1010;
    let dir = v1("nb-stubs");
    let mut lib_text = vec![0xC2, 0x08, 0x00];
    lib_text.resize(0x10, 0xCC);
    lib_text.extend([0xC2, 0x04, 0x00]);
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(lib_text)
        .with_exports(vec![
            pe_fixture::Export::code("Foo", 0x1000),
            pe_fixture::Export::code("Bar", 0x1010),
        ])
        .build();
    let lib = Image::open(&lib).unwrap();
    let lib = lib.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap();
    write(&dir, "lib.dll", &lib);
    let mut app_text = vec![0xE8];
    app_text.extend((bar.wrapping_sub(MAIN + 0x1005) as u32).to_le_bytes());
    app_text.push(0xC3);
    let app = pe_fixture::x86().with_base(MAIN).with_text(app_text).build();
    let app = Image::open(&app).unwrap();
    let app = app.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap();
    write(&dir, "app.exe", &app);
    let mut rx = region(RXB, 0x1000, 0xCC);
    rx[0x20..0x22].copy_from_slice(&[0xFF, 0x25]);
    rx[0x22..0x26].copy_from_slice(&((RXB + 0x40) as u32).to_le_bytes());
    rx[0x30] = 0xE9;
    rx[0x31..0x35].copy_from_slice(&(foo.wrapping_sub(RXB + 0x35) as u32).to_le_bytes());
    rx[0x40..0x44].copy_from_slice(&(foo as u32).to_le_bytes());
    rx[0x44..0x48].copy_from_slice(&((foo + 1) as u32).to_le_bytes());
    rx[0x50..0x52].copy_from_slice(&[0xFF, 0x25]);
    rx[0x52..0x56].copy_from_slice(&((RXB + 0x44) as u32).to_le_bytes());
    write(&dir, &region_name(RXB, 0x1000, "RX"), &rx);

    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    assert_eq!(nb.stub_at(RXB + 0x20), Some(foo), "{:?}", nb.notes());
    assert_eq!(nb.stub_at(RXB + 0x30), Some(foo));
    assert_eq!(nb.stub_at(RXB + 0x50), None, "past the export's start");
    assert_eq!(nb.stub_at(RXB + 0x21), None);
    assert_eq!(nb.export_at(foo).map(|(_, e)| e.freed), Some(Some(8)));
    assert_eq!(nb.export_at(bar).map(|(_, e)| e.freed), Some(Some(4)), "called by the image");
}

/// What never returns: an export with a known name its body does not
/// contradict, or one every path of which ends in such a call — directly or
/// through a cell holding its address. `lib.dll`: `ExitProcess` at `+0x1000`
/// (`ud2`), `Fail` at `+0x1010` (`push 1; call ExitProcess; ret`), `exit` at
/// `+0x1020` (only `ret`: the name is refused), `Quit` at `+0x1030` (`ret`),
/// `Through` at `+0x1040` (`jmp [RX + 0x40]`, the cell holding
/// `ExitProcess`). `app.exe` calls `Fail`, `exit`, `Quit` and `Through`.
#[test]
fn an_export_that_never_returns_is_known_by_its_name_or_its_body() {
    let at = |off: u64| DLL + 0x1000 + off;
    let dir = v1("nb-noreturn");
    let mut t = vec![0x0F, 0x0B];
    t.resize(0x10, 0xCC);
    t.extend([0x6A, 0x01, 0xE8]);
    t.extend((at(0).wrapping_sub(at(0x17)) as u32).to_le_bytes());
    t.push(0xC3);
    t.resize(0x20, 0xCC);
    t.push(0xC3);
    t.resize(0x30, 0xCC);
    t.push(0xC3);
    t.resize(0x40, 0xCC);
    t.extend([0xFF, 0x25]);
    t.extend(((RX + 0x40) as u32).to_le_bytes());
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(t)
        .with_exports(vec![
            pe_fixture::Export::code("ExitProcess", 0x1000),
            pe_fixture::Export::code("Fail", 0x1010),
            pe_fixture::Export::code("exit", 0x1020),
            pe_fixture::Export::code("Quit", 0x1030),
            pe_fixture::Export::code("Through", 0x1040),
        ])
        .build();
    let lib = Image::open(&lib).unwrap();
    let lib = lib.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap();
    write(&dir, "lib.dll", &lib);
    let mut app_text = Vec::new();
    for target in [at(0x10), at(0x20), at(0x30), at(0x40)] {
        let next = MAIN + 0x1000 + app_text.len() as u64 + 5;
        app_text.push(0xE8);
        app_text.extend((target.wrapping_sub(next) as u32).to_le_bytes());
    }
    app_text.push(0xC3);
    let app = pe_fixture::x86().with_base(MAIN).with_text(app_text).build();
    let app = Image::open(&app).unwrap();
    let app = app.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap();
    write(&dir, "app.exe", &app);
    let mut rx = region(RX, 0x1000, 0xCC);
    rx[0x40..0x44].copy_from_slice(&(at(0) as u32).to_le_bytes());
    write(&dir, &region_name(RX, 0x1000, "RX"), &rx);

    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    let never = |off: u64| nb.export_at(at(off)).map(|(_, e)| e.noreturn);
    assert_eq!(never(0), Some(true), "a known name: {:?}", nb.notes());
    assert_eq!(never(0x10), Some(true), "its body ends in ExitProcess");
    assert_eq!(never(0x20), Some(false), "a body that only returns refuses the name");
    assert_eq!(never(0x30), Some(false));
    assert_eq!(never(0x40), Some(true), "through the cell");
}

/// A name that is not UTF-8 refuses no module: rdex refuses the whole
/// table (`DSETUP.dll`: one name of noise, eighteen readable), the
/// neighbour table reads it again under the same bounds, every byte that is
/// not ASCII as `\xNN`.
#[test]
fn an_export_name_that_is_not_utf8_keeps_its_module_readable() {
    let dir = neighbour_folder("nb-utf8", MAIN, &[]);
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(vec![0xC3; 0x20])
        .with_exports(vec![
            pe_fixture::Export::code("Bad1", 0x1000),
            pe_fixture::Export::code("Good", 0x1010),
        ])
        .build();
    let lib = Image::open(&lib).unwrap();
    let mut lib =
        lib.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap().into_owned();
    let at = lib.windows(5).position(|w| w == b"Bad1\0").expect("the name in the image");
    lib[at..at + 4].copy_from_slice(&[b'B', 0xE9, 0xFF, b'\\']);
    write(&dir, "lib.dll", &lib);

    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    let names = |off: u64| nb.export_at(DLL + off).map(|(_, e)| e.names.clone());
    assert_eq!(names(0x1010), Some(vec!["Good".to_owned()]), "{:?}", nb.notes());
    assert_eq!(names(0x1000), Some(vec![r"B\xE9\xFF\\".to_owned()]));
}

/// Read again, the table keeps rdex's bounds: a later name that does not
/// end inside the module still refuses it.
#[test]
fn a_table_read_again_keeps_the_bound_on_a_name() {
    let dir = neighbour_folder("nb-utf8-long", MAIN, &[]);
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(vec![0xC3; 0x20])
        .with_exports(vec![
            pe_fixture::Export::code("Bad1", 0x1000),
            pe_fixture::Export::code("Long", 0x1010),
        ])
        .build();
    let lib = Image::open(&lib).unwrap();
    let mut lib =
        lib.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap().into_owned();
    let at = lib.windows(5).position(|w| w == b"Bad1\0").expect("the name in the image");
    lib[at + 1] = 0xE9;
    let long = lib.windows(5).position(|w| w == b"Long\0").expect("the name in the image");
    lib[long..].fill(b'o');
    write(&dir, "lib.dll", &lib);

    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    assert!(nb.module_at(DLL).is_none());
    assert!(nb.notes().iter().any(|n| n.contains("no end within")), "{:?}", nb.notes());
}

/// A stub in an executable run larger than a stub page is still found: the
/// run is scanned a chunk at a time (`neighbour_stubs::MAX_STUB_BYTES` in
/// all). `BIG + 0x10_0020`: `jmp Foo`, past the first mebibyte.
#[test]
fn a_stub_in_a_large_executable_run_is_found() {
    const BIG: u64 = 0x0200_0000;
    const LEN: u64 = 0x11_0000;
    let foo = DLL + 0x1000;
    let dir = v1("nb-stubs-big");
    let mut big = region(BIG, LEN as usize, 0xCC);
    let at = 0x10_0020usize;
    big[at] = 0xE9;
    big[at + 1..at + 5]
        .copy_from_slice(&(foo.wrapping_sub(BIG + at as u64 + 5) as u32).to_le_bytes());
    write(&dir, &region_name(BIG, LEN, "RX"), &big);
    let mut regions = v1_regions();
    regions["regions"].as_array_mut().unwrap().push(json!({
        "base": format!("{BIG:#018x}"), "size": LEN, "protection": "RX",
        "category": "UnpackedCodeCandidate", "file": region_name(BIG, LEN, "RX"),
        "non_resident_bytes": 0, "hints": []
    }));
    write_json(&dir, "regions_manifest.json", &regions);

    let image = Image::open_path(&dir.join("app.exe")).unwrap();
    let nb = image.neighbours();
    assert_eq!(nb.stub_at(BIG + at as u64), Some(foo), "{:?}", nb.notes());
    assert!(nb.notes().iter().all(|n| !n.contains("not read for stubs")), "{:?}", nb.notes());
}
