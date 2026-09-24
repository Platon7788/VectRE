//! R7 P7.1: `function_map` — карта rdex как запрос, только чтение.

use std::path::Path;
use std::sync::Arc;

use rdex::facts::FunctionMap;
use vect_db::{function_map, open, patch};

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::read(&p).map_err(|_| eprintln!("skipping {}: not present", p.display())).ok()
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
        eprintln!("skipping {path}: not present");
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
