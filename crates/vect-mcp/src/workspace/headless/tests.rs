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
