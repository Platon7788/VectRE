//! F24: имена слотов IAT по двум путям (`vect_db::iat_name`) на синтетической
//! папке дампа v1: путь 2 — адрес загрузчика в слоте на экспорт модуля
//! снимка, путь 1 — таблица импорта дампера в `.idata2`. Каждый случай —
//! свой слот одной папки.

#[path = "../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use std::path::{Path, PathBuf};

use serde_json::json;
use vect_db::{IatSource, IatUnnamed, iat_name};

const MAIN: u64 = 0x0040_0000;
const DLL: u64 = 0x1000_0000;
const RW: u64 = 0x0090_0000;
/// `fwd.dll`: экспорт `Qux` — форвардер на `lib.Foo`.
const FWD: u64 = 0x2000_0000;
/// `lib.dll!Foo`.
const FOO: u64 = DLL + 0x1000;
/// Слоты исходной IAT `app.exe` — в `.rdata`-подобной странице `0x2000`.
const IAT: u32 = 0x2100;
const IDATA2: u32 = pe_fixture::SIZE_OF_IMAGE;

fn w32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn memory_layout(file: &[u8]) -> Vec<u8> {
    let image = vect_image::Image::open(file).unwrap();
    image.pe().unwrap().image().get(0..pe_fixture::SIZE_OF_IMAGE as usize).unwrap().into_owned()
}

/// `app.exe`: шесть слотов `IAT + 4·k` со значениями загрузчика и `.idata2`
/// с двумя дескрипторами `lib.dll` — `FirstThunk` на исходную IAT:
/// `[Foo, Bar]` на слоты 0, 1 и `[Baz]` на слот 5.
fn app() -> Vec<u8> {
    let mut b = memory_layout(&pe_fixture::x86().with_base(MAIN).build());
    b.resize(IDATA2 as usize + 0x1000, 0);
    let values = [FOO, FOO, FOO, DLL + 0x1004, RW + 0x10, 0x7000_0000, FOO, RW + 0x20, RW + 0x30];
    for (k, v) in values.into_iter().enumerate() {
        w32(&mut b, IAT as usize + 4 * k, v as u32);
    }
    let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(b[pe + 6..pe + 8].try_into().unwrap());
    let opt_size = u16::from_le_bytes(b[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let opt = pe + 24;
    b[pe + 6..pe + 8].copy_from_slice(&(sections + 1).to_le_bytes());
    w32(&mut b, opt + 56, IDATA2 + 0x1000);
    w32(&mut b, opt + 96 + 8, IDATA2);
    w32(&mut b, opt + 96 + 12, 80);
    let sh = opt + opt_size + usize::from(sections) * 40;
    b[sh..sh + 8].copy_from_slice(b".idata2\0");
    for (off, v) in [(8, 0x1000), (12, IDATA2), (16, 0x1000), (20, IDATA2), (36, 0xC000_0040)] {
        w32(&mut b, sh + off, v);
    }
    let at = |rva: u32| rva as usize;
    let name = IDATA2 + 0x80;
    b[at(name)..at(name) + 8].copy_from_slice(b"lib.dll\0");
    let hint = |k: u32| IDATA2 + 0x200 + 0x10 * k;
    for (k, s) in [b"Foo\0".as_slice(), b"Bar\0", b"Baz\0"].into_iter().enumerate() {
        let h = at(hint(k as u32));
        b[h + 2..h + 2 + s.len()].copy_from_slice(s);
    }
    // Дескриптор 0: INT `IDATA2+0x100` = [Foo, Bar, 0], FirstThunk `IAT`.
    let int0 = IDATA2 + 0x100;
    w32(&mut b, at(int0), hint(0));
    w32(&mut b, at(int0) + 4, hint(1));
    w32(&mut b, at(IDATA2), int0);
    w32(&mut b, at(IDATA2) + 12, name);
    w32(&mut b, at(IDATA2) + 16, IAT);
    // Дескриптор 1: INT `IDATA2+0x140` = [Baz, 0], FirstThunk `IAT + 20`.
    let int1 = IDATA2 + 0x140;
    w32(&mut b, at(int1), hint(2));
    w32(&mut b, at(IDATA2) + 20, int1);
    w32(&mut b, at(IDATA2) + 32, name);
    w32(&mut b, at(IDATA2) + 36, IAT + 20);
    // Дескриптор 2: `fwd.dll` INT [Qux], FirstThunk `IAT + 24`; `fwd.dll!Qux`
    // — форвардер на `lib.Foo`.
    let fwd = IDATA2 + 0x90;
    b[at(fwd)..at(fwd) + 8].copy_from_slice(b"fwd.dll\0");
    let qux = hint(3);
    b[at(qux) + 2..at(qux) + 6].copy_from_slice(b"Qux\0");
    let int2 = IDATA2 + 0x180;
    w32(&mut b, at(int2), qux);
    w32(&mut b, at(IDATA2) + 40, int2);
    w32(&mut b, at(IDATA2) + 52, fwd);
    w32(&mut b, at(IDATA2) + 56, IAT + 24);
    b
}

fn folder() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-db-iat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
    write("app.exe", &app());
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_exports(vec![pe_fixture::Export::code("Foo", 0x1000)])
        .build();
    write("lib.dll", &memory_layout(&lib));
    let fwd = pe_fixture::x86()
        .with_base(FWD)
        .with_exports(vec![pe_fixture::Export::forward("Qux", "lib.Foo")])
        .build();
    write("fwd.dll", &memory_layout(&fwd));
    let rw_name = format!("region_{RW:016X}_00001000_RW.bin");
    // `RW + 0x20`: a redirect stub `jmp dword [RW + 0x40]`, the cell holding
    // `lib.dll!Foo`; `RW + 0x30`: `jmp dword [RW + 0x44]` into lib.dll past
    // its export (a hook) — no name.
    let mut rw = vec![0x90u8; 0x1000];
    rw[0x20..0x26].copy_from_slice(&[0xFF, 0x25, 0x40, 0, 0x90, 0]);
    rw[0x30..0x36].copy_from_slice(&[0xFF, 0x25, 0x44, 0, 0x90, 0]);
    rw[0x40..0x44].copy_from_slice(&(FOO as u32).to_le_bytes());
    rw[0x44..0x48].copy_from_slice(&((DLL + 0x1004) as u32).to_le_bytes());
    write(&rw_name, &rw);
    let size = pe_fixture::SIZE_OF_IMAGE;
    write(
        "dump_manifest.json",
        &serde_json::to_vec(&json!({
            "schema_version": 1, "dump_status": "ok",
            "process": {"pid": 7, "name": "app.exe", "bitness": 32},
            "image_base_main": "0x400000",
            "main": {"file": "app.exe", "bytes": IDATA2 + 0x1000, "status": "ok"},
            "sidecars": [{"name": "lib.dll", "file": "lib.dll", "bytes": size, "status": "ok"},
                         {"name": "fwd.dll", "file": "fwd.dll", "bytes": size, "status": "ok"}],
            "loose_regions_manifest": "regions_manifest.json"
        }))
        .unwrap(),
    );
    write(
        "regions_manifest.json",
        &serde_json::to_vec(&json!({
            "schema_version": 1, "bitness": 32,
            "regions": [{"base": format!("{RW:#x}"), "size": 4096, "protection": "RW",
                         "category": "DataMemoryWritable", "file": rw_name,
                         "non_resident_bytes": 0, "hints": []}]
        }))
        .unwrap(),
    );
    dir
}

fn slot(k: u64) -> u64 {
    MAIN + u64::from(IAT) + 4 * k
}

#[test]
fn a_slot_is_named_by_the_loaded_address_and_the_dumpers_table_is_its_witness() {
    let dir = folder();
    let (db, img) =
        vect_db::open_path_with_sidecar(Path::new(&dir), &vect_image::Cancel::none()).unwrap();
    let name = |k| iat_name(&db, img, slot(k));
    // 0: оба пути — `lib.dll!Foo`.
    let n = name(0).unwrap();
    assert_eq!((n.token.as_str(), n.source), ("lib.dll!Foo", IatSource::Both));
    // 1: таблица дампера говорит `Bar`, адрес — `Foo`: верим адресу.
    let n = name(1).unwrap();
    assert_eq!(n.token, "lib.dll!Foo");
    assert_eq!(n.source, IatSource::LoaderOverDumper("lib.dll!Bar".into()));
    assert_eq!(n.source.word(), "loader (dumper disagrees: lib.dll!Bar)");
    // 2: записи импорта нет — только загрузчик.
    assert_eq!(name(2).unwrap().source, IatSource::Loader);
    // 3: адрес внутри lib.dll, но не экспорт — hook / trampoline, без имени.
    assert!(matches!(name(3), Err(IatUnnamed::NotAnExport { value, .. }) if value == DLL + 0x1004));
    // 4: адрес в памяти вне модулей — trampoline, без имени.
    assert!(matches!(name(4), Err(IatUnnamed::OutsideModules { value }) if value == RW + 0x10));
    // 5: адреса нет в снимке — путь 2 невозможен, имя таблицы дампера.
    let n = name(5).unwrap();
    assert_eq!((n.token.as_str(), n.source), ("lib.dll!Baz", IatSource::Dumper));
    // 6: таблица называет форвардер `fwd.dll!Qux`, адрес — его цель `Foo`:
    // пути согласны через форвардер.
    let n = name(6).unwrap();
    assert_eq!((n.token.as_str(), n.source), ("lib.dll!Foo", IatSource::Both));
    // 7: a stub outside the modules jumps through a cell onto `Foo`.
    let n = name(7).unwrap();
    assert_eq!((n.token.as_str(), n.source), ("lib.dll!Foo", IatSource::Stub(RW + 0x20)));
    // 8: the stub lands inside lib.dll but not on an export — no name.
    assert!(matches!(name(8), Err(IatUnnamed::OutsideModules { value }) if value == RW + 0x30));
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
