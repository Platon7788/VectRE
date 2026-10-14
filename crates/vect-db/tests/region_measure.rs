//! RGN-3, замер на настоящем регионе (без порогов, `cargo xtask measure
//! region_measure`): один файл сырого региона кода из папки дампа владельца
//! — открытие, обнаружение функций от начала региона (семя — его первый
//! байт; линейного прочёсывания нет), счёт функций и время, сколько байт
//! прочитано окнами и частная память. Файл — `VECTRE_REGION_FILE`, иначе
//! `region_0000000006CD0000_02DF2000_RX.bin` (48 МБ, начинается с
//! `55 8B EC`) из `D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25`.
//! Только чтение; нет файла — пропуск (`test_input::missing`).

use std::path::PathBuf;
use std::time::Instant;

use vect_image::test_input;

const OWNER_REGION: &str =
    r"D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25\region_0000000006CD0000_02DF2000_RX.bin";

fn region() -> Option<PathBuf> {
    let path = std::env::var_os("VECTRE_REGION_FILE")
        .map_or_else(|| PathBuf::from(OWNER_REGION), PathBuf::from);
    test_input::present(&path).then_some(path)
}

#[test]
#[ignore = "measure: a real raw region (cargo xtask measure region_measure)"]
fn discover_functions_in_a_real_code_region() {
    let Some(path) = region() else { return };
    let mib = |b: u64| b as f64 / 1_048_576.0;
    let private = || vect_perf::governor::private_now().unwrap_or(0);
    let before = private();
    let t = Instant::now();
    let (db, img) = vect_db::open_path_with_sidecar(&path, &vect_image::Cancel::none())
        .expect("the region opens");
    let open = t.elapsed();
    let image = img.parsed(&db);
    let info = image.region().expect("a raw region").clone();
    let read_open = image.snapshot_bytes_read().unwrap_or(0);
    let first = image.bytes_at(image.base(), 3).map(|b| b.into_owned());
    let t = Instant::now();
    let found = vect_db::queries::functions(&db, img);
    let discovery = t.elapsed();
    let end = image.end();
    let sizes: Vec<u64> = found.windows(2).map(|w| w[1] - w[0]).collect();
    println!("region            {}", path.display());
    println!(
        "base / bits       {:#x} / {} ({:?}, {})",
        info.params.base,
        info.params.bits,
        info.bits_from,
        if info.params.code { "code" } else { "data" }
    );
    println!("mapped            {:.1} MiB of {:.1} MiB file", mib(info.mapped), mib(info.file_len));
    println!("first bytes       {first:02X?}");
    println!("open              {:.3} s", open.as_secs_f64());
    println!("functions         {}", found.len());
    println!("discovery         {:.3} s", discovery.as_secs_f64());
    if let (Some(lo), Some(hi)) = (found.first(), found.last()) {
        println!("span              {lo:#x}..{hi:#x} (region ends {end:#x})");
    }
    if !sizes.is_empty() {
        let covered: u64 = sizes.iter().sum();
        println!(
            "start-to-start    {:.1} MiB of the region between the first and last start",
            mib(covered)
        );
    }
    println!("read at open      {:.1} MiB", mib(read_open));
    println!("read after all    {:.1} MiB", mib(image.snapshot_bytes_read().unwrap_or(0)));
    println!("private           +{:.1} MiB", mib(private().saturating_sub(before)));
    for line in image.diagnostics().iter().filter(|l| l.starts_with("RGN")) {
        println!("diag              {line}");
    }
    assert!(found.contains(&image.base()), "discovery starts at the region's first byte");
}
