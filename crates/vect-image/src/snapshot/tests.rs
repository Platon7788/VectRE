//! Тесты частей папки дампа, что остались за VectRE: строки кодов, вход по
//! имени манифеста. Папка целиком — `tests/snapshot_test`.

use super::diag::{Code, Diags};
use super::{load, snapshot_folder};
use crate::cancel::Cancel;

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

/// Где файл модуля на диске, пишет манифест: папка дампа его не ищет.
#[test]
fn a_dump_folder_does_not_look_for_its_modules_files() {
    let exe =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
    if !crate::test_input::present(&exe) {
        return;
    }
    let exe = std::fs::canonicalize(exe).unwrap();
    let exe = exe.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
    let file = crate::Image::open_path(std::path::Path::new(&exe)).unwrap();
    let (base, size) = (file.base(), file.end() - file.base());
    let bytes = file.pe().unwrap().image().get(0..size as usize).unwrap().into_owned();
    let at = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize + 8;
    let stamp = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());

    let dir = std::env::temp_dir().join(format!("vect-image-search-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("app.exe"), &bytes).unwrap();
    let manifest = serde_json::json!({
        "schema_version": 2, "dump_status": "ok",
        "process": {"pid": 9, "name": "app.exe", "bitness": 64},
        "image_base_main": format!("{base:#x}"),
        "modules": [{"name": "app.exe", "base": format!("{base:#x}"), "size": size,
            "file": "app.exe", "layout": "memory", "status": "ok", "warnings": [],
            "disk_path": exe, "time_date_stamp": stamp}],
        "regions": []
    });
    std::fs::write(dir.join("dump_manifest.json"), manifest.to_string()).unwrap();
    let cancel = Cancel::none();
    let (snap, _) = load(&dir, &cancel).unwrap();
    let found = snap.module_file(base, &cancel.read_options()).unwrap().is_some();
    let outcome = snap.module_at(base).unwrap().file_outcome_if_searched();
    assert!(!found, "{outcome:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Точка соединения: права на неё не нужны.
#[cfg(windows)]
fn junction(link: &std::path::Path, to: &std::path::Path) {
    let mut cmd = std::process::Command::new("cmd");
    let made = cmd.args(["/c", "mklink", "/J"]).args([link, to]).output().unwrap();
    assert!(made.status.success(), "{made:?}");
}

/// Ссылка в папке дампа останавливает открытие: rdex прошёл бы по ней, чтобы
/// сверить, куда она ведёт. Папка, которую не прочитать, могла её спрятать.
#[cfg(windows)]
#[test]
fn a_dump_folder_with_a_link_or_an_unreadable_folder_is_not_opened() {
    let dir = std::env::temp_dir().join(format!("vect-image-links-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (dump, outside) = (dir.join("dump"), dir.join("outside"));
    let hidden = dump.join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let none = Cancel::none();
    let refused = || load(&dump, &none).map(drop).unwrap_err().to_string();
    let plain = refused();
    let link = hidden.join("out");
    junction(&link, &outside);
    let seen = refused();
    // Папка открыта без доступа для других: её список не прочитать. Запрет в
    // правах не годится: Git Bash даёт детям привилегию его обходить.
    let unseen = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let mut alone = std::fs::OpenOptions::new();
        let _held =
            alone.read(true).share_mode(0).custom_flags(BACKUP_SEMANTICS).open(&hidden).unwrap();
        refused()
    };
    std::fs::remove_dir(link).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(plain.contains("holds no"), "only the manifest is missing: {plain}");
    assert!(seen.contains("out is a link"), "{seen}");
    assert!(unseen.contains("hidden is a link or a folder that cannot be listed"), "{unseen}");
}

/// У папки `dump` без манифеста rdex ищет рядом готовый снимок `dump_*`: ссылка
/// под таким именем не проходится.
#[cfg(windows)]
#[test]
fn a_link_beside_a_folder_without_a_manifest_is_not_followed() {
    let dir = std::env::temp_dir().join(format!("vect-image-beside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (dump, outside) = (dir.join("dump"), dir.join("outside"));
    std::fs::create_dir_all(&dump).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    // Снимок, который rdex узнал бы: хозяин и поколение — его имя после `_`.
    std::fs::write(outside.join(".capture-owner"), "77").unwrap();
    let manifest = r#"{"schema_version": 2, "capture": {"generation_id": "77"}}"#;
    std::fs::write(outside.join(super::MANIFEST_NAME), manifest).unwrap();
    let beside = dir.join("dump_77");
    let refused = || {
        let opened = crate::Image::open_path(&dump);
        opened.map(drop).unwrap_err().to_string()
    };
    junction(&beside, &outside);
    let linked = refused();
    std::fs::remove_dir(&beside).unwrap();
    // Такая же настоящая папка — и rdex называет её.
    std::fs::rename(&outside, &beside).unwrap();
    let real = refused();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!linked.contains("dump_77") && linked.contains("PE0280"), "{linked}");
    assert!(real.contains("dump_77"), "rdex looks beside the folder: {real}");
}

#[cfg(windows)]
#[path = "../../../vect-perf/tests/common/odd_link.rs"]
mod odd_link;

/// Манифест — ссылка, которую правило не пропускает: это не папка дампа.
#[cfg(windows)]
#[test]
fn a_manifest_that_is_a_link_out_of_this_machine_is_not_followed() {
    let dir = std::env::temp_dir().join(format!("vect-image-manifest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dump = dir.join("dump");
    std::fs::create_dir_all(&dump).unwrap();
    std::fs::write(dir.join("real.json"), "{}").unwrap();
    let regions = dump.join("regions_manifest.json");
    if odd_link::odd_link(&dir.join("real.json"), &regions) {
        std::fs::write(dump.join("dump_manifest.json"), "{}").unwrap();
        assert_eq!(snapshot_folder(&regions), None);
        assert_eq!(snapshot_folder(&dump), Some(dump.clone()));
        std::fs::remove_file(dump.join("dump_manifest.json")).unwrap();
        assert!(odd_link::odd_link(&dir.join("real.json"), &dump.join("dump_manifest.json")));
        assert_eq!(snapshot_folder(&dump), None);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
