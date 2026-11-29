use std::path::Path;

use vect_project::Project;

use super::{Headless, record_is};

/// RV-D 18: база образа (разбор файла — секунды на большом дампе)
/// ищется, пока проект **не** открыт: писатель UI в это время свободно
/// открывает файл.
#[test]
fn the_image_base_is_looked_up_with_the_project_released() {
    let dir = std::env::temp_dir();
    let tag = format!("{}-{:?}", std::process::id(), std::thread::current().id());
    let vectre = dir.join(format!("vect-mcp-base-{tag}.vectre"));
    let img = dir.join(format!("vect-mcp-base-{tag}.dmp"));
    let _ = std::fs::remove_file(&vectre);
    std::fs::write(&img, b"MDMP\0\0").expect("sample");
    let id = {
        let project = Project::create(&vectre).expect("create");
        project.add_image(&img, None).expect("add")
    };
    let ws = Headless::new(vect_db::INTERACTIVE_WORKING_SET);
    ws.project_open(&vectre).expect("project_open");
    let rva = ws
        .rva_of_record_with(id, 0x1010, |_| {
            let ui = Project::open(&vectre);
            assert!(ui.is_ok(), "the project is held while the base is read");
            Ok(0x1000)
        })
        .expect("rva");
    assert_eq!(rva, 0x10);
    let _ = std::fs::remove_file(&vectre);
    let _ = std::fs::remove_file(&img);
}

#[test]
fn a_share_or_device_path_from_a_vectre_is_never_touched() {
    let key = Path::new(r"C:\x\a.exe");
    for bad in [r"\\attacker\share\a.exe", r"\\.\pipe\x", "CON", r"relative\a.exe"] {
        assert!(!record_is(Path::new(bad), key), "{bad}");
    }
    assert!(record_is(key, key));
}

/// Папка дампа без модулей: один регион страницы (RGN-1).
fn dump_folder(dir: &Path) -> std::path::PathBuf {
    use serde_json::json;
    let folder = dir.join("dump");
    std::fs::create_dir_all(&folder).expect("folder");
    let file = "region_0000000000900000_00001000_RW.bin";
    std::fs::write(folder.join(file), vec![0x11u8; 0x1000]).expect("region");
    let region = json!({"base": "0x900000", "size": 0x1000, "protection": "RW",
                        "category": "DataMemoryWritable", "file": file,
                        "non_resident_bytes": 0, "hints": []});
    let write = |name: &str, v: serde_json::Value| {
        std::fs::write(folder.join(name), serde_json::to_vec(&v).expect("json")).expect("write");
    };
    write(
        "regions_manifest.json",
        json!({"schema_version": 1, "bitness": 32, "regions": [region]}),
    );
    write(
        "dump_manifest.json",
        json!({"schema_version": 1, "process": {"name": "app.exe", "bitness": 32},
               "sidecars": [], "loose_regions_manifest": "regions_manifest.json"}),
    );
    vect_project::canonical_path(&folder).expect("canonical")
}

/// NOMIGR-R2: проект держит ту же папку дампа с другим ключом —
/// открытие её отказывает записать вторую запись: «remove it first».
#[test]
fn a_dump_folder_held_under_an_older_key_is_not_added_twice() {
    let dir = std::env::temp_dir().join(format!("vect-mcp-oldkey-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let folder = dump_folder(&dir);
    let vectre = dir.join("p.vectre");
    let old =
        vect_project::PreparedImage::known(&folder, vect_project::ImageKind::Snapshot, [7; 32])
            .expect("known");
    let id = Project::create(&vectre).expect("create").add_prepared(&old).expect("add");
    let ws = Headless::new(vect_db::INTERACTIVE_WORKING_SET);
    ws.project_open(&vectre).expect("project_open");
    let (_, _, warning) = ws.open_registered(&folder).expect("the folder opens");
    let warning = warning.expect("not registered");
    assert!(
        warning.contains(&format!(
            "already holds this dump folder path as #{id} with different contents or key; \
             remove it first"
        )),
        "{warning}"
    );
    ws.project_close();
    let records = Project::open_read(&vectre).expect("read").images().expect("images");
    assert_eq!(records.len(), 1, "no second record: {records:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
