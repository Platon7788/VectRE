//! RGN-1: папка дампа регионов как один образ — на синтетических папках
//! под `TMP` (`target/tmp` у `cargo xtask`), не на C:.
//!
//! Папка: главный модуль и DLL с экспортом (PE в раскладке памяти, база в
//! заголовке — адрес загрузки, как пишет дампер), регионы `RW` / `RX`,
//! пропущенный модуль. Разделы: открытие v1 (`open.rs`), v2 (`v2.rs`),
//! битые папки и отказы (`refuse.rs`), чтение окнами и ключ (`bytes.rs`).

#[path = "../pe_fixture/mod.rs"]
mod pe_fixture;

mod bytes;
mod code;
mod idata2;
mod neighbours;
mod open;
mod passport;
mod refuse;
mod rights;
mod v2;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use vect_image::{Cancel, Image, ImageError};

/// База главного модуля и DLL (32-битный процесс).
pub const MAIN: u64 = 0x0040_0000;
pub const DLL: u64 = 0x1000_0000;
/// Регионы: `RW` и `RX` (оба по странице), между ними — дыра.
pub const RW: u64 = 0x0090_0000;
pub const RX: u64 = 0x0090_3000;

/// Свежая папка `name` под временным каталогом процесса.
pub fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vectre-rgn-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Модуль в раскладке памяти с базой `base` в заголовке.
pub fn module(base: u64, exports: Vec<pe_fixture::Export>) -> Vec<u8> {
    let file = pe_fixture::x86().with_base(base).with_exports(exports).build();
    let image = Image::open(&file).unwrap();
    let len = pe_fixture::SIZE_OF_IMAGE as usize;
    image.pe().unwrap().image().get(0..len).unwrap().into_owned()
}

/// Байты региона: `fill` по всей длине, первые 4 — база (узнаваемо).
pub fn region(base: u64, len: usize, fill: u8) -> Vec<u8> {
    let mut b = vec![fill; len];
    b[..4].copy_from_slice(&(base as u32).to_le_bytes());
    b
}

pub fn region_name(base: u64, len: u64, prot: &str) -> String {
    format!("region_{base:016X}_{len:08X}_{prot}.bin")
}

pub fn write(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).unwrap();
}

pub fn write_json(dir: &Path, name: &str, v: &Value) {
    std::fs::write(dir.join(name), serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

/// Папка v1 как у AdenLand: `dump_manifest.json` (main + sidecars, без баз)
/// и `regions_manifest.json`.
pub fn v1(name: &str) -> PathBuf {
    let dir = folder(name);
    write(&dir, "app.exe", &module(MAIN, vec![]));
    write(&dir, "lib.dll", &module(DLL, vec![pe_fixture::Export::code("Foo", 0x1000)]));
    write(&dir, &region_name(RW, 0x1000, "RW"), &region(RW, 0x1000, 0x11));
    write(&dir, &region_name(RX, 0x1000, "RX"), &region(RX, 0x1000, 0xCC));
    write_json(&dir, "dump_manifest.json", &v1_manifest());
    write_json(&dir, "regions_manifest.json", &v1_regions());
    dir
}

pub fn v1_manifest() -> Value {
    json!({
        "schema_version": 1, "dump_status": "ok",
        "process": {"pid": 7, "name": "app.exe", "bitness": 32},
        "image_base_main": "0x400000",
        "main": {"file": "app.exe", "bytes": pe_fixture::SIZE_OF_IMAGE, "status": "ok", "warnings": 0},
        "sidecars": [
            {"name": "ntdll.dll", "file": null, "bytes": 0, "status": "skipped", "warnings": 0,
             "skip_reason": "WOW64 64-bit module omitted (32-bit view)"},
            {"name": "lib.dll", "file": "lib.dll", "bytes": pe_fixture::SIZE_OF_IMAGE, "status": "ok", "warnings": 0}
        ],
        "loose_regions_manifest": "regions_manifest.json"
    })
}

pub fn v1_regions() -> Value {
    json!({
        "schema_version": 1, "pid": 7, "process_name": "app.exe", "bitness": 32,
        "regions": [
            {"base": format!("{RW:#018x}"), "size": 4096, "protection": "RW",
             "category": "DataMemoryWritable", "file": region_name(RW, 0x1000, "RW"),
             "non_resident_bytes": 0, "hints": ["may contain decrypted strings"]},
            {"base": format!("{RX:#018x}"), "size": 4096, "protection": "RX",
             "category": "UnpackedCodeCandidate", "file": region_name(RX, 0x1000, "RX"),
             "non_resident_bytes": 0, "hints": ["may contain unpacked code"]}
        ]
    })
}

pub fn open(dir: &Path) -> Result<Image, ImageError> {
    Image::open_path_with(dir, &Cancel::none())
}

/// Строка диагностики с кодом `code` (`RGN…` наш, `PE…` rdex), если есть.
pub fn diag<'a>(image: &'a Image, code: &str) -> Option<&'a String> {
    image.diagnostics().iter().find(|l| l.starts_with(code))
}
