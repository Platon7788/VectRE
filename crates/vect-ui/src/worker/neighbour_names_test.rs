//! G1 task 11: a neighbour module's export (N3) and a stub landing on one
//! (N4) are named in every GUI view as `FoldedNames` names them for the CLI
//! and MCP — the listing and cross-references (`Shown`), the graph
//! (`Merged`) and the C text (`MergedC`) — from one map,
//! `vect_db::neighbour_names`. The image's own names stay first.

#[path = "../../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use vect_db::NameDisplay;

use super::name_views::{View, name_view};
use super::*;

const MAIN: u64 = 0x0040_0000;
const DLL: u64 = 0x1000_0000;
const F: u64 = DLL + 0x1000;
const STUBS: u64 = 0x0090_0000;

/// The file in memory layout, its section table saying so — as a dumper
/// writes a module (`vect-db/tests/neighbours_test.rs`).
fn memory_layout(file: &[u8]) -> Vec<u8> {
    let image = vect_image::Image::open(file).unwrap();
    let mut b = image
        .pe()
        .unwrap()
        .image()
        .get(0..pe_fixture::SIZE_OF_IMAGE as usize)
        .unwrap()
        .into_owned();
    let u16_at = |b: &[u8], at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
    let (count, opt_size) = (u16_at(&b, pe + 6), u16_at(&b, pe + 20));
    for i in 0..count {
        let sh = pe + 24 + opt_size + 40 * i;
        let rva: [u8; 4] = b[sh + 12..sh + 16].try_into().unwrap();
        b[sh + 20..sh + 24].copy_from_slice(&rva);
    }
    b
}

/// A dump folder: `app.exe` whose `caller` calls `SetEvent` of `lib.dll`
/// directly and through a captured stub page outside every module.
fn folder() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-ui-nb-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rel = |next: u64, to: u64| (to.wrapping_sub(next) as u32).to_le_bytes();
    // push 7; call STUB; push 7; call F; ret
    let mut t = vec![0x6A, 0x07, 0xE8];
    t.extend(rel(MAIN + 0x1007, STUBS + 0x20));
    t.extend([0x6A, 0x07, 0xE8]);
    t.extend(rel(MAIN + 0x100E, F));
    t.push(0xC3);
    let app = pe_fixture::x86()
        .with_base(MAIN)
        .with_text(t)
        .with_exports(vec![pe_fixture::Export::code("caller", 0x1000)])
        .build();
    std::fs::write(dir.join("app.exe"), memory_layout(&app)).unwrap();
    let lib = pe_fixture::x86()
        .with_base(DLL)
        .with_text(vec![0xC2, 0x04, 0x00])
        .with_exports(vec![pe_fixture::Export::code("SetEvent", 0x1000)])
        .build();
    std::fs::write(dir.join("lib.dll"), memory_layout(&lib)).unwrap();
    let mut page = vec![0xCCu8; 0x1000];
    page[0x20..0x22].copy_from_slice(&[0xFF, 0x25]);
    page[0x22..0x26].copy_from_slice(&((STUBS + 0x40) as u32).to_le_bytes());
    page[0x40..0x44].copy_from_slice(&(F as u32).to_le_bytes());
    let file = format!("region_{STUBS:016X}_00001000_RX.bin");
    std::fs::write(dir.join(&file), &page).unwrap();
    let size = pe_fixture::SIZE_OF_IMAGE;
    let entry = |name: &str, base: u64| {
        json!({"name": name, "base": format!("{base:#x}"), "size": size, "file": name,
               "layout": "memory", "status": "ok", "warnings": []})
    };
    let manifest = json!({
        "schema_version": 2, "dump_status": "ok",
        "process": {"pid": 9, "name": "app.exe", "bitness": 32},
        "image_base_main": format!("{MAIN:#x}"),
        "modules": [entry("app.exe", MAIN), entry("lib.dll", DLL)],
        "regions": [{
            "base": format!("{STUBS:#x}"), "size": 4096,
            "allocation_base": format!("{STUBS:#x}"), "protect": "0x20", "protection": "RX",
            "state": "commit", "type": "private", "file": file, "file_size": 4096,
            "status": "ok"
        }]
    });
    std::fs::write(dir.join("dump_manifest.json"), manifest.to_string()).unwrap();
    dir
}

fn load(worker: &Worker, id: u64, path: &Path) -> Vec<FunctionRow> {
    worker.send(Job::LoadFunctions {
        image_id: id,
        path: path.to_path_buf(),
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match worker.recv_tagged_within(left) {
            Some((_, Msg::Functions { image_id, rows, .. })) if image_id == id => return rows,
            Some((_, Msg::Failed { image_id, err, .. })) if image_id == id => panic!("{err}"),
            Some(_) => {}
            None => panic!("no function list"),
        }
    }
}

#[test]
fn every_view_names_a_neighbour_export_and_its_stub() {
    let dir = folder();
    let worker = Worker::spawn(|| {});
    let rows = load(&worker, 1, &dir.join("app.exe"));
    let names: Arc<BTreeMap<u64, String>> =
        Arc::new(rows.iter().map(|r| (r.addr, r.name.clone())).collect());
    assert_eq!(names.get(&(MAIN + 0x1000)).map(String::as_str), Some("caller"));
    let slot = worker.opened.get(1).expect("the slot stays open");
    for mode in NameDisplay::ALL {
        for view in [View::Shown, View::Merged, View::MergedC] {
            let shown = name_view(&slot, &names, view, mode);
            for at in [F, STUBS + 0x20] {
                assert_eq!(
                    shown.get(&at).map(String::as_str),
                    Some("SetEvent"),
                    "{view:?} {mode:?} {at:#x}"
                );
            }
            assert_eq!(shown.get(&(MAIN + 0x1000)).map(String::as_str), Some("caller"));
        }
    }
    drop(slot);
    worker.send(Job::CloseImage { image_id: 1 });
    let _ = std::fs::remove_dir_all(&dir);
}
