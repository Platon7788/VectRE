//! MG-1 (спек MG §11): имя функции в строках Функций GUI — то же, что у
//! `vectre functions` / MCP (`vect_db::fold_names`), с overlay проекта и без,
//! с именами rdex (`start`, `TlsCallback_N`, thunk импорта) включительно.
//! Строки берутся настоящим путём воркера (`Job::LoadFunctions` → discovery →
//! именование) и путём сохранённого индекса ([`cached_rows`]); эталон
//! считается на той же базе слота — без второго discovery.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::discovery::cached_rows;
use super::*;
use crate::view::rva_of;

/// Образы корпуса: каждый `.exe` с PDB рядом, и два — копией без PDB (там
/// имена rdex не перекрыты PDB: `start`, thunk-и).
fn images() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let Ok(read) = std::fs::read_dir(&dir) else {
        vect_image::test_input::missing(format_args!("{}: not present", dir.display()));
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = read
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "exe"))
        .collect();
    out.sort();
    let tmp = std::env::temp_dir().join(format!("vect-ui-names-parity-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("temp dir");
    for name in ["calls-x64-Od.exe", "calls-x86-O2.exe"] {
        let src = dir.join(name);
        if src.is_file() {
            let dst = tmp.join(format!("nopdb-{name}"));
            std::fs::copy(&src, &dst).expect("copy without the PDB");
            out.push(dst);
        }
    }
    out
}

/// Overlay образа: каждая седьмая функция переименована, одна — пустым
/// именем (пустое overlay-имя — как его отсутствие, у обеих свёрток).
fn overlay_of(found: &[u64], base: u64) -> BTreeMap<u64, String> {
    let mut overlay: BTreeMap<u64, String> = found
        .iter()
        .step_by(7)
        .map(|&a| (rva_of(a, base), format!("user_{:x}", rva_of(a, base))))
        .collect();
    if let Some(&a) = found.get(3) {
        overlay.insert(rva_of(a, base), String::new());
    }
    overlay
}

fn check(what: &str, rows: &[FunctionRow], found: &[u64], expected: &BTreeMap<u64, String>) {
    let addrs: Vec<u64> = rows.iter().map(|r| r.addr).collect();
    assert_eq!(addrs, found, "{what}: rows are not the functions found");
    for r in rows {
        assert_eq!(Some(&r.name), expected.get(&r.addr), "{what}: {:#x}", r.addr);
    }
}

#[test]
fn names_parity_test() {
    let images = images();
    if images.is_empty() {
        return;
    }
    let worker = Worker::spawn(|| {});
    // Первый проход — без overlay (обнаружение), чтобы знать адреса для
    // overlay второго прохода; второй — тот же образ с overlay.
    let mut rdex_named = 0usize;
    let mut sample: Vec<String> = Vec::new();
    for (i, path) in images.iter().enumerate() {
        let id = (i as u64 + 1) * 2;
        let what = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let load = |id: u64, overlay: BTreeMap<u64, String>| {
            worker.send(Job::LoadFunctions {
                image_id: id,
                path: path.clone(),
                pdb: None,
                overlay,
                project: None,
                sha: None,
                identity: None,
            });
            let deadline = Instant::now() + Duration::from_secs(600);
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match worker.recv_tagged_within(left) {
                    Some((_, Msg::Functions { image_id, rows, .. })) if image_id == id => {
                        return rows;
                    }
                    Some((_, Msg::Failed { image_id, err, .. })) if image_id == id => {
                        panic!("{what}: {err}")
                    }
                    Some(_) => {}
                    None => panic!("{what}: no function list"),
                }
            }
        };
        let rows = load(id, BTreeMap::new());
        let slot = worker.opened.get(id).expect("the slot stays open");
        let base = slot.img.parsed(&slot.db).base();
        let found = functions_of(&slot.db, slot.img).clone();
        let plain = vect_db::fold_names(&slot.db, slot.img, &found, &BTreeMap::new());
        check(&format!("{what} (no overlay)"), &rows, &found, &plain);
        assert!(rows.iter().all(|r| r.unnamed.is_none()), "{what}: no overlay, no unnamed");

        let overlay = overlay_of(&found, base);
        let expected = vect_db::fold_names(&slot.db, slot.img, &found, &overlay);
        let rows = load(id + 1, overlay.clone());
        check(&format!("{what} (overlay)"), &rows, &found, &expected);
        for r in &rows {
            let own = overlay.get(&r.rva).is_some_and(|n| !n.is_empty());
            let want = own.then(|| plain[&r.addr].clone());
            assert_eq!(r.unnamed, want, "{what}: {:#x} name under the overlay", r.addr);
        }

        // Путь сохранённого индекса — те же имена.
        let index = vect_project::FunctionIndex {
            bits: slot.bits,
            base,
            entry: None,
            rows: found
                .iter()
                .map(|&addr| vect_project::FunctionIndexRow {
                    rva: rva_of(addr, base),
                    addr,
                    name: "stale".into(),
                })
                .collect(),
            facts: String::new(),
        };
        check(&format!("{what} (index)"), &cached_rows(&slot, &index, &overlay), &found, &expected);

        let rdex = vect_db::rdex_names(&slot.db, slot.img);
        for r in rows.iter().filter(|r| r.unnamed.is_none()) {
            if rdex.derived.get(&r.addr) == Some(&r.name) {
                rdex_named += 1;
                if sample.len() < 6 {
                    sample.push(format!("{what} {:#x} {}", r.addr, r.name));
                }
            }
        }
        // Без PDB вход назван только картой rdex — если overlay теста (каждая
        // седьмая функция) не переименовал его сам: какая функция седьмая,
        // зависит от числа найденных (F24 `hole_prologue` их добавляет).
        let entry = slot.img.parsed(&slot.db).entry_point();
        let renamed = entry.is_some_and(|e| overlay.contains_key(&rva_of(e, base)));
        if what.starts_with("nopdb-") && !renamed {
            assert!(rows.iter().any(|r| r.name == "start"), "{what}: no `start` row");
        }
        drop(slot);
        worker.send(Job::CloseImage { image_id: id });
        worker.send(Job::CloseImage { image_id: id + 1 });
    }
    eprintln!("{} images, {rdex_named} rows named by rdex, e.g. {sample:?}", images.len());
    assert!(rdex_named > 0, "no row got an rdex name — the GUI fold lost the rdex slot");
}
