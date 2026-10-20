//! Тесты частей папки дампа, что остались за VectRE: строки кодов, вход по
//! имени манифеста. Папка целиком — `tests/snapshot_test`.

use super::diag::{Code, Diags};
use super::snapshot_folder;

#[test]
fn a_code_is_one_line_with_a_count_and_four_examples() {
    let mut d = Diags::default();
    for i in 0..6 {
        d.push(Code::MappedExecutable, format!("r{i}"));
    }
    d.push(Code::FileMissing, "x");
    let lines = d.lines();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("RGN0011: "));
    assert!(lines[1].starts_with("RGN0038: an executable mapped section"), "{}", lines[1]);
    assert!(lines[1].contains("(6): r0; r1; r2; r3; …and 2 more"), "{}", lines[1]);
}

#[test]
fn a_folder_is_named_by_its_directory_or_a_manifest_beside_the_main_one() {
    let dir = std::env::temp_dir().join(format!("vect-image-snapfolder-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(snapshot_folder(&dir), None, "no manifest yet");
    std::fs::write(dir.join("dump_manifest.json"), "{}").unwrap();
    std::fs::write(dir.join("regions_manifest.json"), "{}").unwrap();
    std::fs::write(dir.join("renamed.json"), "{}").unwrap();
    assert_eq!(snapshot_folder(&dir), Some(dir.clone()));
    assert_eq!(snapshot_folder(&dir.join("dump_manifest.json")), Some(dir.clone()));
    assert_eq!(snapshot_folder(&dir.join("REGIONS_MANIFEST.json")), Some(dir.clone()));
    assert_eq!(snapshot_folder(&dir.join("renamed.json")), None, "rdex reads manifests by name");
    let _ = std::fs::remove_dir_all(&dir);
}
