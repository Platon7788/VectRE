//! Тесты частей папки дампа: права, пути, адреса, строки кодов. Папка
//! целиком — `tests/snapshot_test`.

use std::path::Path;

use rdex::facts::Permission;
use serde_json::json;

use super::diag::{Code, Diags};
use super::manifest::{address, looks_like_dump_manifest, looks_like_regions_manifest};
use super::plan::{inside, protection};

#[test]
fn protections_of_the_dumper_map_to_permissions() {
    let bits = |s: &str| protection(s).map(|p| p.bits());
    let rw = Permission::READ | Permission::WRITE;
    assert_eq!(bits("R"), Some(Permission::READ.bits()));
    assert_eq!(bits("RW"), Some(rw.bits()));
    assert_eq!(bits("rx"), Some((Permission::READ | Permission::EXEC).bits()));
    assert_eq!(bits("RWX"), Some((rw | Permission::EXEC).bits()));
    assert_eq!(bits("WC"), Some(rw.bits()), "write-copy reads and writes");
    assert_eq!(bits("WCX"), Some((rw | Permission::EXEC).bits()));
    assert_eq!(bits("NA"), Some(Permission::NONE.bits()));
    assert_eq!(bits(""), None);
    assert_eq!(bits("RQ"), None);
}

#[test]
fn file_paths_stay_inside_the_folder() {
    let f = Path::new("D:/dump");
    assert_eq!(inside(f, "region_1.bin"), Some(f.join("region_1.bin")));
    assert_eq!(inside(f, "sub/x.bin"), Some(f.join("sub/x.bin")));
    for bad in
        ["", "../x.bin", "sub/../../x", "/etc/x", "C:\\Windows\\x.dll", "C:x.dll", "\\\\srv\\s\\x"]
    {
        assert_eq!(inside(f, bad), None, "{bad:?}");
    }
}

#[test]
fn addresses_are_hex_strings_or_numbers() {
    assert_eq!(address(Some(&json!("0x0000000000390000"))), Some(Ok(0x39_0000)));
    assert_eq!(address(Some(&json!("0X10"))), Some(Ok(16)));
    assert_eq!(address(Some(&json!("4096"))), Some(Ok(4096)));
    assert_eq!(address(Some(&json!(4096))), Some(Ok(4096)));
    assert_eq!(address(Some(&json!(null))), None);
    assert_eq!(address(None), None);
    assert!(matches!(address(Some(&json!("0xZZ"))), Some(Err(_))));
    assert!(matches!(address(Some(&json!(-1))), Some(Err(_))));
    assert!(matches!(address(Some(&json!("0x1FFFFFFFFFFFFFFFF"))), Some(Err(_))));
    assert!(matches!(address(Some(&json!([1]))), Some(Err(_))));
}

#[test]
fn manifests_are_told_apart_by_content() {
    let dump = json!({"schema_version": 1, "main": {}, "sidecars": []});
    let regions = json!({"schema_version": 1, "regions": []});
    assert!(looks_like_dump_manifest(&dump) && !looks_like_regions_manifest(&dump));
    assert!(looks_like_regions_manifest(&regions) && !looks_like_dump_manifest(&regions));
    assert!(!looks_like_dump_manifest(&json!({"main": {}})), "no schema_version");
    assert!(!looks_like_dump_manifest(&json!([1, 2])));
}

#[test]
fn a_code_is_one_line_with_a_count_and_four_examples() {
    let mut d = Diags::default();
    for i in 0..6 {
        d.push(Code::RegionOverlap, format!("r{i}"));
    }
    d.push(Code::NoManifest, "x");
    let lines = d.lines();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("RGN0001: "));
    assert!(lines[1].starts_with("RGN0022: regions overlap"), "{}", lines[1]);
    assert!(lines[1].contains("(6): r0; r1; r2; r3; …and 2 more"), "{}", lines[1]);
}
