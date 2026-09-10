//! Host-oracle: тот же приём, что в `rdex/tests/pe_image_host_oracle.rs`.
//! Проверяет не эталонное значение, а то, что на настоящих образах ничего не
//! разваливается и результат правдоподобен. Синтетическая фикстура этого
//! доказать не может — у неё три секции и одна инструкция.

use std::path::Path;

use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

/// Небольшие системные DLL, присутствующие на любой современной Windows.
const SAMPLES_64: &[&str] = &[
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\System32\netapi32.dll",
];
const SAMPLES_32: &[&str] = &[r"C:\Windows\SysWOW64\wintrust.dll"];

fn check(path: &str) {
    if !Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("a system DLL is a valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");

    let bounds: Vec<(u64, u64)> = image
        .function_bounds()
        .iter()
        .map(|b| (b.start, b.end))
        .collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    let functions = discover_functions(&image, &dis, &seeds, &bounds);
    assert!(
        functions.len() > 50,
        "{path}: found only {} functions, which is not plausible",
        functions.len()
    );

    // CFG первых полусотни функций строится и непуст.
    for &start in functions.iter().take(50) {
        let limit = bounds.iter().find(|(b, _)| *b == start).map(|(_, e)| *e);
        let cfg = recover_cfg(&image, &dis, start, limit);
        assert!(!cfg.is_empty(), "{path}: empty CFG at {start:#x}");
    }
}

#[test]
fn x64_system_dlls_yield_plausible_function_sets() {
    for path in SAMPLES_64 {
        check(path);
    }
}

#[test]
fn x86_system_dlls_yield_plausible_function_sets() {
    // На x86 `.pdata` нет — весь набор приходит из экспортов и спуска. Это тот
    // путь, которым пойдёт половина целевых образов.
    for path in SAMPLES_32 {
        check(path);
    }
}
