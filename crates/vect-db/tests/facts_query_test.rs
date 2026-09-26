//! R7 P7.1: `function_map` — карта rdex как запрос, только чтение.

use std::path::Path;
use std::sync::Arc;

use rdex::facts::FunctionMap;
use vect_db::{function_map, open, patch};

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::read(&p)
        .map_err(|_| vect_image::test_input::missing(format_args!("{}: not present", p.display())))
        .ok()
}

/// Запрос отдаёт ту же карту, что `FunctionMap::of` над тем же файлом;
/// второй вызов — тот же `Arc` из кэша; патч байта кода (страницы) карту
/// не трогает: она о файле, как и `Image`.
#[test]
fn the_function_map_query_is_the_files_map_and_survives_a_patch() {
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (mut db, img) = open(&file).unwrap();
    let pe = rdex::facts::PeImage::load(&file).unwrap();
    let direct = FunctionMap::of(&pe, None);
    let first = function_map(&db, img).clone().expect("a PE has a map");
    assert_eq!(*first, direct);
    assert!(!first.functions().is_empty());
    assert!(Arc::ptr_eq(&first, function_map(&db, img).as_ref().unwrap()), "served from cache");

    let entry = img.parsed(&db).entry_point().unwrap();
    let byte = img.parsed(&db).bytes_at(entry, 1).unwrap()[0];
    patch(&mut db, entry, &[byte ^ 1]).unwrap();
    let after = function_map(&db, img).clone().unwrap();
    assert!(Arc::ptr_eq(&first, &after), "a code patch must not rebuild the map");
}

/// Карта из директорий, которые `open_pe` уже прочитал (`Image::parsed` →
/// `FunctionMap::of_parsed`), — та же, что rdex строит сам по файлу
/// (`FunctionMap::of`): те же факты и тот же отпечаток; контекст ничего не
/// отбросил. Корпус (x64 и x86) и System32/SysWOW64.
#[test]
fn the_map_from_the_images_own_directories_is_the_files_map() {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for name in ["calls-x64-Od.exe", "lua-x64-O2.exe", "lua-x86-O2.exe", "traps-x64-Od.exe"] {
        if let Some(file) = corpus(name) {
            files.push((name.to_owned(), file));
        }
    }
    for path in [
        r"C:\Windows\System32\kernelbase.dll",
        r"C:\Windows\System32\ntdll.dll",
        r"C:\Windows\System32\shell32.dll",
        r"C:\Windows\System32\user32.dll",
        r"C:\Windows\SysWOW64\user32.dll",
    ] {
        match std::fs::read(path) {
            Ok(file) => files.push((path.to_owned(), file)),
            Err(_) => vect_image::test_input::missing(format_args!("{path}: not present")),
        }
    }
    assert!(!files.is_empty(), "nothing to check on this host");
    for (name, file) in files {
        let image = vect_image::Image::open(&file).unwrap();
        let parsed = image.parsed().expect("a PE has its directories");
        let shared = FunctionMap::of_parsed(&parsed, None);
        assert!(parsed.discarded().is_empty(), "{name}: {:?}", parsed.discarded());
        let direct = FunctionMap::of(image.pe().unwrap(), None);
        assert_eq!(shared.fingerprint(), direct.fingerprint(), "{name}");
        assert!(shared == direct, "{name}: the same facts");
        let (db, img) = open(&file).unwrap();
        assert_eq!(function_map(&db, img).as_deref(), Some(&direct), "{name}: the query");
    }
}

/// R7 расхождение 1: точки возобновления (`GuardEHContinuationTable`,
/// `GuardLongJumpTargetTable`) — не начала функций, и `functions()` их не
/// сеет. И как семена обхода они не нужны: тот же обход, засеянный ими
/// дополнительно, находит **ровно** эти адреса сверх сегодняшнего — ни
/// одной функции, до которой можно дойти только из кода возобновления.
#[test]
fn resume_points_are_not_seeded_and_hide_no_code() {
    use std::collections::BTreeSet;
    use vect_analysis::discover_functions_checked;
    use vect_db::PageSource;
    use vect_db::queries::{disassembler, function_bounds, functions};
    use vect_image::SeedKind;
    let mut checked_images = 0;
    let mut without_table = Vec::new();
    for path in [r"C:\Windows\System32\user32.dll", r"C:\Windows\System32\kernelbase.dll"] {
        let Ok(file) = std::fs::read(path) else {
            vect_image::test_input::missing(format_args!("{path}: not present"));
            continue;
        };
        let (db, img) = open(&file).unwrap();
        let image = img.parsed(&db);
        let resume: BTreeSet<u64> = image
            .seed_entries()
            .iter()
            .filter(|s| {
                matches!(s.kind, SeedKind::GuardEhContinuation | SeedKind::GuardLongJumpTarget)
            })
            .map(|s| s.addr)
            .collect();
        if resume.is_empty() {
            without_table.push(path);
            continue;
        }
        assert!(resume.iter().all(|s| {
            !image.seed_entries().iter().any(|e| e.addr == *s && e.kind.starts_a_function())
        }));
        let today: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        // Семена сегодняшнего обхода — сами найденные функции (обход от них
        // идемпотентен), плюс точки возобновления.
        let mut seeds: Vec<u64> = today.iter().copied().collect();
        seeds.extend(&resume);
        let with_resume: BTreeSet<u64> = discover_functions_checked(
            &PageSource::new(&db, img),
            &disassembler(image.bits()),
            &seeds,
            &[],
            function_bounds(&db, img),
        )
        .into_iter()
        .collect();
        let extra: BTreeSet<u64> = with_resume.difference(&today).copied().collect();
        let expected: BTreeSet<u64> = resume.difference(&today).copied().collect();
        assert!(!expected.is_empty(), "{path}: resume points were function starts before");
        assert_eq!(extra, expected, "{path}: code reachable only from a resume point");
        checked_images += 1;
    }
    eprintln!("{checked_images} images checked; without a resume-point table: {without_table:?}");
    // Образы есть, а таблицы ни в одном — тест ничего не проверил: не
    // зелёный молча (RV-F1), а пропуск входа — в строгом режиме падение.
    if checked_images == 0 && !without_table.is_empty() {
        vect_image::test_input::missing(format_args!(
            "none of {without_table:?} has a resume-point table (GuardEHContinuation/LongJump)"
        ));
    }
}

/// P7.2: имена карты rdex только **добавляются** — адрес, у которого
/// overlay/экспорт/PDB давали имя, печатается как прежде; меняется лишь
/// `sub_…`. Корпус с PDB и DLL без PDB (здесь экспортов и thunk-ов много).
#[test]
fn rdex_names_only_replace_sub_names() {
    use std::collections::BTreeMap;
    use vect_db::{export_names, fold_names, folded_function_name, pdb_names, queries::functions};
    let mut images: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for name in ["calls-x64-Od.exe", "lua-x64-O2.exe", "lua-x86-O2.exe"] {
        if let Some(file) = corpus(name) {
            let pdb = corpus(&name.replace(".exe", ".pdb"));
            images.push((name.to_owned(), file, pdb));
        }
    }
    for path in [r"C:\Windows\System32\user32.dll", r"C:\Windows\System32\kernelbase.dll"] {
        if let Ok(file) = std::fs::read(path) {
            images.push((path.to_owned(), file, None));
        }
    }
    assert!(!images.is_empty(), "nothing to check on this host");
    for (name, file, pdb) in images {
        let (db, img) = match pdb {
            Some(pdb) => vect_db::open_with_pdb(&file, Some(&pdb)).unwrap(),
            None => open(&file).unwrap(),
        };
        let found = functions(&db, img).clone();
        let folded = fold_names(&db, img, &found, &BTreeMap::new());
        let (exports, pdbn) = (export_names(&db, img), pdb_names(&db, img));
        let mut added = 0;
        let mut sample: Vec<String> = Vec::new();
        for &addr in &found {
            let before = folded_function_name(
                addr,
                None,
                exports.get(&addr).map(String::as_str),
                pdbn.get(&addr).map(String::as_str),
                None,
            );
            let now = &folded[&addr];
            if before.starts_with("sub_") {
                if *now != before {
                    added += 1;
                    if sample.len() < 4 {
                        sample.push(format!("{addr:#x} {now}"));
                    }
                }
            } else {
                assert_eq!(*now, before, "{name}: {addr:#x} renamed by rdex");
            }
        }
        eprintln!(
            "{name}: {} functions, {added} sub_ names replaced by rdex names, e.g. {sample:?}",
            found.len()
        );
    }
}

/// Главное имя экспорта при нескольких на один адрес: у rdex — старший
/// ординал; `export_names` собирает по возрастанию ординала, последний
/// выигрывает — то же правило (договор зеркала опирается на него).
#[test]
fn export_names_pick_the_highest_ordinal_like_the_function_map() {
    use rdex::facts::{Name, NameSource};
    let path = r"C:\Windows\System32\ntdll.dll";
    let Ok(file) = std::fs::read(path) else {
        vect_image::test_input::missing(format_args!("{path}: not present"));
        return;
    };
    let (db, img) = open(&file).unwrap();
    let map = function_map(&db, img).clone().unwrap();
    let ours = vect_db::export_names(&db, img);
    let base = img.parsed(&db).base();
    let mut aliased = 0;
    for f in map.functions() {
        if f.source != NameSource::ExportTable {
            continue;
        }
        let Name::Exported(name) = &f.name else { continue };
        let va = base + u64::from(f.start);
        assert_eq!(ours.get(&va), Some(name), "{va:#x}");
        aliased += usize::from(f.aliases.iter().any(|(_, s)| *s == NameSource::ExportTable));
    }
    assert!(aliased > 0, "ntdll has aliased exports (NtClose/ZwClose)");
    eprintln!("{aliased} aliased export addresses agree");
}
