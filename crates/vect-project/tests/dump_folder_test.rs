//! RGN-1: папка дампа регионов — образец проекта: путь — каталог, вид
//! `snapshot`, sha256 — ключ папки; папка и её манифест — один образец;
//! отпечаток файла папки меняется с правкой файла в ней.

use std::path::PathBuf;

use vect_project::{FileMeta, ImageKind, Project, hash_file, prepare_image};

/// Папка без модулей: один регион.
fn folder(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vect-project-rgn-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let region = "region_0000000000900000_00001000_RW.bin";
    std::fs::write(dir.join(region), vec![0x11u8; 0x1000]).unwrap();
    let regions = serde_json::json!({"schema_version": 1, "bitness": 32, "regions": [
        {"base": "0x900000", "size": 4096, "protection": "RW", "file": region}
    ]});
    std::fs::write(dir.join("regions_manifest.json"), regions.to_string()).unwrap();
    let dump = serde_json::json!({"schema_version": 1, "process": {"bitness": 32},
        "sidecars": [], "loose_regions_manifest": "regions_manifest.json"});
    std::fs::write(dir.join("dump_manifest.json"), dump.to_string()).unwrap();
    dir
}

#[test]
fn a_dump_folder_is_one_snapshot_sample_by_folder_or_manifest() {
    let dir = folder("sample");
    let a = prepare_image(&dir, None).unwrap();
    let b = prepare_image(&dir.join("dump_manifest.json"), None).unwrap();
    assert_eq!(a.kind(), ImageKind::Snapshot);
    assert_eq!((a.path(), a.sha256()), (b.path(), b.sha256()), "one sample");
    assert_eq!(hash_file(&dir).unwrap(), a.sha256());
    assert_eq!(a.sha256(), vect_image::snapshot_identity(&dir).unwrap());

    let project = dir.with_extension("vectre");
    let _ = std::fs::remove_file(&project);
    let id = Project::create(&project).unwrap().add_prepared(&a).unwrap();
    let p = Project::open(&project).unwrap();
    let rec = p.images().unwrap().into_iter().find(|r| r.id == id).unwrap();
    assert_eq!(rec.kind, ImageKind::Snapshot, "the kind survives reopen");
    drop(p);
    let _ = std::fs::remove_file(&project);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_folder_fingerprint_follows_its_files() {
    let dir = folder("meta");
    let before = FileMeta::of(&dir).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let region = dir.join("region_0000000000900000_00001000_RW.bin");
    std::fs::write(&region, vec![0x22u8; 0x1001]).unwrap();
    let after = FileMeta::of(&dir).unwrap();
    assert!(!after.same_file_as(&before), "an edited region file changes the folder");
    let _ = std::fs::remove_dir_all(&dir);
}
