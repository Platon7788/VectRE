//! R7 P7.1: `function_map` — карта rdex как запрос, только чтение.

use std::path::Path;
use std::sync::Arc;

use rdex::facts::FunctionMap;
use vect_db::{LayoutItems, LayoutKind, function_map, open, patch};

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
            vect_db::queries::function_chunks(&db, img),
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
        // MG-1: без overlay свёртка — ровно имена без overlay (GUI берёт их).
        assert_eq!(folded, vect_db::plain_function_names(&db, img, &found), "{name}");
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

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

/// Раскладка по карте rdex с восстановлением типов — прежний путь
/// `module_layout` до R17.2, здесь только эталон: `(начало, конец, символ)`
/// каждой структуры карты кроме слотов IAT, по адресу, первая по символу.
fn layout_of_the_map_with_types(map: &FunctionMap) -> Vec<(u64, Option<u64>, String)> {
    let at = |rva: u32| map.base() + u64::from(rva);
    let mut out: Vec<(u64, Option<u64>, String)> = map
        .data()
        .iter()
        .filter(|d| d.kind != rdex::facts::DataKind::IatSlot)
        .map(|d| {
            let end = d.extent.as_ref().map(|r| at(r.end)).filter(|&e| e > at(d.start));
            (at(d.start), end, d.name.clone())
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    out.dedup_by_key(|x| x.0);
    out
}

/// Новая раскладка против эталона: те же структуры (начало и символ), те же
/// концы — кроме vftable, который модуль экспортирует как данные (msvcp140):
/// карта rdex сводит две записи одного адреса и имени в первую — экспорт без
/// конца, вид `Other`, — а типы дают vftable с концом слотов. Ответ — число
/// таких vftable.
fn same_layout(what: &str, got: &LayoutItems, want: &[(u64, Option<u64>, String)]) -> usize {
    let got = got.all();
    let g: Vec<(u64, &str)> = got.iter().map(|x| (x.start, x.symbol.as_str())).collect();
    let w: Vec<(u64, &str)> = want.iter().map(|x| (x.0, x.2.as_str())).collect();
    assert_eq!(g, w, "{what}: the same structures");
    let mut exported_vftables = 0;
    for (g, w) in got.iter().zip(want) {
        if g.end == w.1 {
            continue;
        }
        assert!(
            w.1.is_none() && g.kind == LayoutKind::VTable && g.end.is_some(),
            "{what}: {:#x} {}: {:?} against {:?}",
            g.start,
            g.symbol,
            g.end,
            w.1
        );
        exported_vftables += 1;
    }
    exported_vftables
}

/// R17.2: `module_layout` берёт RTTI из `recover_types_*` без карты функций,
/// прочие структуры — из общей карты (PE) или карты модуля дампа с готовыми
/// типами — и отвечает то же, что прежняя карта с восстановлением типов
/// (`FunctionMap::of_with_type_recovery_with`): у PE System32 с RTTI MSVC и
/// у того же образа модулем дампа (страницы — копия отображённого файла).
#[test]
fn module_layout_equals_the_map_with_type_recovery() {
    let mut checked = 0;
    for name in ["msvcp140.dll", "concrt140.dll", "combase.dll"] {
        let path = Path::new(r"C:\Windows\System32").join(name);
        if !vect_image::test_input::present(&path) {
            continue;
        }
        let file = std::fs::read(&path).unwrap();
        let pe = rdex::facts::PeImage::load(&file).unwrap();
        let options = rdex::facts::FunctionMapOptions::new();
        let want = layout_of_the_map_with_types(
            &FunctionMap::of_with_type_recovery_with(&pe, &options).unwrap(),
        );
        assert!(want.iter().any(|x| x.2.starts_with("??_7")), "{name}: has MSVC vftables");

        let (db, img) = open(&file).unwrap();
        let base = img.parsed(&db).base();
        let got = vect_db::layout_near(&db, img, base).expect("the image is a module");
        let exported = same_layout(&format!("{name} file"), got, &want);
        eprintln!("{name}: {} structures, {exported} exported vftables with slots", want.len());

        // Тот же образ модулем дампа: один диапазон — отображённый файл.
        let mapped = pe.image().to_flat();
        let size = u32::try_from(mapped.len()).unwrap();
        let dump = minidump::DumpFile::write(&minidump::minidump_with_ranges(
            &[(base, &mapped)],
            base,
            size,
            &format!(r"C:\nowhere\{name}"),
        ));
        let (db, img) = vect_db::open_path(&dump.0).unwrap();
        let got = vect_db::layout_near(&db, img, base).expect("the dump module");
        let from_memory = rdex::facts::PeImage::from_mapped_memory(&pe.as_memory(), base).unwrap();
        let want = layout_of_the_map_with_types(
            &FunctionMap::of_with_type_recovery_with(&from_memory, &options).unwrap(),
        );
        assert_eq!(same_layout(&format!("{name} dump"), got, &want), exported);
        checked += 1;
    }
    eprintln!("checked {checked} images");
}

/// RV-H H3 (5): overlay keys are `VA − base` mod 2^64 — an address below the
/// base (code under a dump's first module) has a key of its own that folds
/// back to that address, not to `u64::MAX` (old `saturating_add`).
#[test]
fn overlay_keys_below_the_base_fold_back_to_their_address() {
    use std::collections::BTreeMap;
    use vect_db::{fold_names, queries::functions};
    let Some(file) = corpus("calls-x64-Od.exe") else { return };
    let (db, img) = open(&file).unwrap();
    let base = img.parsed(&db).base();
    let found = functions(&db, img).clone();
    let first = *found.first().expect("functions");
    let low = base - 0x1000;
    let overlay: BTreeMap<u64, String> =
        [(low.wrapping_sub(base), "below_base".to_owned()), (first - base, "first".to_owned())]
            .into();
    let folded = fold_names(&db, img, &found, &overlay);
    assert_eq!(folded.get(&low).map(String::as_str), Some("below_base"));
    assert_eq!(folded.get(&first).map(String::as_str), Some("first"));
    assert!(!folded.contains_key(&u64::MAX), "no name parked at the saturated address");
}
