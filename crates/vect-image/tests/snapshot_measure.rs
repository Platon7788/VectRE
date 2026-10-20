//! RGN-1, замер на настоящей папке дампа (без порогов, `cargo xtask
//! measure snapshot_measure`): открытие, память, счёт модулей и регионов,
//! ключ папки. Папка — `VECTRE_DUMP_FOLDER`, иначе папка владельца
//! `D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25` (только чтение);
//! нет папки — пропуск (`test_input::missing`).

use std::path::PathBuf;
use std::time::Instant;

use vect_image::{Cancel, Image, snapshot_keys, test_input};

const OWNER_FOLDER: &str = r"D:\Dll_DUMP\AdenLand\L2.bin_dump_11-10-2026_19_41_25";

fn folder() -> Option<PathBuf> {
    let dir = std::env::var_os("VECTRE_DUMP_FOLDER")
        .map_or_else(|| PathBuf::from(OWNER_FOLDER), PathBuf::from);
    if dir.join(vect_image::MANIFEST_NAME).is_file() {
        return Some(dir);
    }
    test_input::missing(format_args!("dump folder {}", dir.display()));
    None
}

#[test]
#[ignore = "measure: a real dump folder (cargo xtask measure snapshot_measure)"]
fn open_a_real_dump_folder() {
    let Some(dir) = folder() else { return };
    let mib = |b: u64| b as f64 / 1048576.0;
    let private = || vect_perf::governor::private_now().unwrap_or(0);
    let before = private();
    let t = Instant::now();
    let image = Image::open_path_with(&dir, &Cancel::none()).expect("the folder opens");
    let open = t.elapsed();
    let info = image.dump_meta().and_then(|m| m.snapshot.as_deref()).expect("passport");
    let read_at_open = image.snapshot_bytes_read().unwrap_or(0);
    let mapped: u64 = info.regions.iter().map(|r| r.mapped).sum::<u64>()
        + info.modules.iter().map(|m| m.mapped).sum::<u64>();
    println!("folder            {}", dir.display());
    println!("open              {:.3} s", open.as_secs_f64());
    println!("bits / schema     {} / {}", info.bitness, info.schema_version);
    println!("modules mapped    {} (skipped {})", info.modules.len(), info.skipped_modules.len());
    println!(
        "regions           {} listed, {} mapped",
        info.regions.len(),
        info.regions.iter().filter(|r| r.mapped > 0).count()
    );
    println!("sections          {}", image.sections().len());
    println!("exports / imports {} / {}", image.exports_slice().len(), image.imports_slice().len());
    println!("bytes mapped      {:.1} MiB", mapped as f64 / 1048576.0);
    println!("read at open      {:.1} MiB", mib(read_at_open));
    println!("private at open   +{:.1} MiB", mib(private().saturating_sub(before)));
    for line in
        image.diagnostics().iter().filter(|l| l.starts_with("RGN") || l.starts_with("PE028"))
    {
        println!("diag              {line}");
    }
    // F22: строки модулей по директориям — что rdex отказал читать (страница
    // не захвачена, дескриптор без имени, машина) и сколько.
    for what in [
        "export directory of ",
        "import directory of ",
        "delay-load import directory of ",
        "exception directory of ",
        "relocation directory of ",
    ] {
        let lines: Vec<&String> =
            image.diagnostics().iter().filter(|l| l.starts_with(what)).collect();
        let named = |part: &str| lines.iter().filter(|l| l.contains(part)).count();
        println!(
            "diag {what:<31}{} (uncaptured {}, no library name {}, machine {}, not rebuilt {})",
            lines.len(),
            named("does not hold") + named("not in the memory") + named("Unreadable"),
            named("names no library"),
            named(vect_image::NOT_THIS_MACHINE),
            named("not rebuilt by address")
        );
        for l in lines.iter().take(3) {
            println!("     e.g. {}", l.chars().take(240).collect::<String>());
        }
    }
    // Скан всех байт (как строки или указатели позже): сколько окон
    // прочитано и сколько это стоит.
    let t = Instant::now();
    let mut held = 0u64;
    for s in image.sections() {
        held += image
            .stretches(s.start, s.end - s.start)
            .iter()
            .map(|x| x.bytes.len() as u64)
            .sum::<u64>();
    }
    println!(
        "scan all          {:.3} s, {:.1} MiB held ({:.1} MiB read at open)",
        t.elapsed().as_secs_f64(),
        held as f64 / 1048576.0,
        image.snapshot_bytes_read().unwrap_or(0) as f64 / 1048576.0
    );
    println!("private after     +{:.1} MiB", mib(private().saturating_sub(before)));
    let t = Instant::now();
    let keys = snapshot_keys(&dir).expect("key");
    println!("key               {:.3} s, {}", t.elapsed().as_secs_f64(), hex(&keys.key));
    println!("key before F24    {}", keys.legacy.map_or_else(|| "-".to_owned(), |k| hex(&k)));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
