//! A PDB that is not next to the image is found in a local symbol store
//! (rdex `find_pdb`, FACTS 55), only while module files from disk are on,
//! and its absence is named in the image diagnostics.
//!
//! `_NT_SYMBOL_PATH` is read once per process and the workspace forbids
//! `unsafe` (`set_var`), so the outer test runs the inner one in a child
//! process of this test binary with the variable set there.
mod common;
use std::path::{Path, PathBuf};
use std::process::Command;

const STORE_ENV: &str = "VECTRE_TEST_PDB_STORE";
const EXE_ENV: &str = "VECTRE_TEST_PDB_EXE";

fn corpus(name: &str) -> PathBuf {
    common::corpus::corpus_dir().join("build").join(name)
}

/// `<GUID><age>` as symbol stores name the folder: Data1-3 little-endian,
/// the rest in order, upper-case hex; the age in hex without padding.
fn store_key(exe: &[u8]) -> String {
    let at = exe.windows(4).position(|w| w == b"RSDS").expect("a CodeView record") + 4;
    let g = &exe[at..at + 16];
    let age = u32::from_le_bytes(exe[at + 16..at + 20].try_into().unwrap());
    let d1 = u32::from_le_bytes(g[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(g[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(g[6..8].try_into().unwrap());
    let rest: String = g[8..].iter().map(|b| format!("{b:02X}")).collect();
    format!("{d1:08X}{d2:04X}{d3:04X}{rest}{age:X}")
}

fn scratch(tag: &str) -> PathBuf {
    let stamp =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("vectre-pdb-{tag}-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(exe: &Path) -> (vect_db::Database, vect_db::ImageInput) {
    vect_db::open_path_with_sidecar(exe, &vect_image::Cancel::none()).unwrap()
}

#[test]
fn a_pdb_in_a_local_symbol_store_is_attached_only_while_module_files_are_on() {
    let root = scratch("store");
    let exe = root.join("app").join("cond-x64-Od.exe");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    let bytes = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    std::fs::write(&exe, &bytes).unwrap();
    let store = root.join("symbols");
    std::fs::create_dir_all(&store).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["store_child", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env("_NT_SYMBOL_PATH", &store)
        .env(STORE_ENV, &store)
        .env(EXE_ENV, &exe)
        .status()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert!(status.success(), "the child run failed: {status}");
}

/// The child half of the test above; it needs the environment the parent
/// gives it and does nothing on its own.
#[test]
#[ignore = "run by a_pdb_in_a_local_symbol_store_is_attached_only_while_module_files_are_on"]
fn store_child() {
    let (Some(store), Some(exe)) = (std::env::var_os(STORE_ENV), std::env::var_os(EXE_ENV)) else {
        return;
    };
    let (store, exe) = (PathBuf::from(store), PathBuf::from(exe));
    let bytes = std::fs::read(&exe).unwrap();
    let pdb_notes = |db: &vect_db::Database, img| -> Vec<String> {
        vect_db::image_diagnostics(db, img)
            .iter()
            .filter(|d| d.starts_with("PDB search"))
            .cloned()
            .collect()
    };

    // The store is empty: no PDB, and no line about it (samples almost
    // never have one; a missing PDB is not news).
    let (db, img) = open(&exe);
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Absent);
    assert!(pdb_notes(&db, img).is_empty(), "{:?}", pdb_notes(&db, img));

    // In the store: attached, and its names are the image's.
    let folder = store.join("cond-x64-Od.pdb").join(store_key(&bytes));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::copy(corpus("cond-x64-Od.pdb"), folder.join("cond-x64-Od.pdb")).unwrap();
    let (db, img) = open(&exe);
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Accepted);
    assert!(vect_db::pdb_names(&db, img).values().any(|n| n == "sign"));
    assert!(pdb_notes(&db, img).is_empty(), "{:?}", pdb_notes(&db, img));

    // Offline: the store is not looked at, and nothing is said about it.
    vect_image::set_module_files(false);
    let (db, img) = open(&exe);
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Absent);
    assert!(pdb_notes(&db, img).is_empty(), "{:?}", pdb_notes(&db, img));
    vect_image::set_module_files(true);

    // Another build's PDB under this key is not taken.
    std::fs::copy(corpus("cond-x86-Od.pdb"), folder.join("cond-x64-Od.pdb")).unwrap();
    let (db, img) = open(&exe);
    assert!(vect_db::pdb_names(&db, img).is_empty(), "another build's PDB must not name it");
    let notes = pdb_notes(&db, img);
    assert!(notes.iter().any(|n| n.contains("PE0379")), "a passed-over PDB is said: {notes:?}");
}
