use std::path::Path;
use std::time::{Duration, SystemTime};

use super::*;
use crate::app_dir::for_tests;

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn age(p: &Path, secs_ago: u64) {
    let t = SystemTime::now() - Duration::from_secs(secs_ago);
    std::fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

#[test]
fn everything_moves_once_and_the_old_dir_goes_away() {
    let root = for_tests();
    let (old, new) = (root.join("Local").join("VectRE"), root.join("exe"));
    write(&old.join("locations.txt"), "artifacts_dir = D:\\VectRE-scratch\n");
    write(&old.join("crumbs").join("123"), "exe=vect-ui.exe\n");
    write(&old.join("mcp").join("credentials.json"), "{\"keys\":[]}");
    write(&old.join("gui-host.json"), "{\"port\":1}");
    write(&new.join("VectRE.app"), "[application]\n");

    let m = migrate(&old, &new);
    assert_eq!(m.moved, 3, "{m:?}");
    assert!(m.kept_both.is_empty() && m.errors.is_empty() && m.artifacts_rebased.is_none());
    assert!(!old.exists(), "the emptied old app dir is removed");
    assert_eq!(read(&new.join("locations.txt")), "artifacts_dir = D:\\VectRE-scratch\n");
    assert_eq!(read(&new.join("crumbs").join("123")), "exe=vect-ui.exe\n");
    assert_eq!(read(&new.join("mcp").join("credentials.json")), "{\"keys\":[]}");
    assert!(!new.join("gui-host.json").exists(), "a running GUI's address is not carried over");
    assert!(!new.join(".migrate.lock").exists());
    assert!(m.lines()[0].contains("3 file(s)"), "{:?}", m.lines());

    let again = migrate(&old, &new);
    assert!(again.is_empty(), "nothing left to move: {again:?}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_conflict_keeps_the_newer_in_place_and_the_other_as_bak() {
    let root = for_tests();
    let (old, new) = (root.join("old"), root.join("new"));
    // Старый новее: он занимает имя, прежний новый — `.bak`.
    write(&old.join("locations.txt"), "artifacts_dir = E:\\newer\n");
    write(&new.join("locations.txt"), "artifacts_dir = E:\\older\n");
    age(&new.join("locations.txt"), 3600);
    // Новый новее: он остаётся, старый — `.bak`; `.bak` уже занят — `.bak2`.
    write(&old.join("mcp").join("credentials.json"), "old");
    age(&old.join("mcp").join("credentials.json"), 3600);
    write(&new.join("mcp").join("credentials.json"), "new");
    write(&new.join("mcp").join("credentials.json.bak"), "earlier bak");
    // Одинаковые — одна копия, без `.bak`.
    write(&old.join("crumbs").join("7"), "same");
    write(&new.join("crumbs").join("7"), "same");

    let m = migrate(&old, &new);
    assert!(m.errors.is_empty(), "{m:?}");
    assert_eq!(m.moved, 3);
    assert_eq!(m.kept_both.len(), 2, "{m:?}");
    assert_eq!(read(&new.join("locations.txt")), "artifacts_dir = E:\\newer\n");
    assert_eq!(read(&new.join("locations.txt.bak")), "artifacts_dir = E:\\older\n");
    assert_eq!(read(&new.join("mcp").join("credentials.json")), "new");
    assert_eq!(read(&new.join("mcp").join("credentials.json.bak")), "earlier bak");
    assert_eq!(read(&new.join("mcp").join("credentials.json.bak2")), "old");
    assert_eq!(read(&new.join("crumbs").join("7")), "same");
    assert!(!new.join("crumbs").join("7.bak").exists());
    assert!(!old.exists());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_default_artifacts_dir_under_the_old_app_dir_moves_with_it() {
    let root = for_tests();
    let (old, new) = (root.join("old"), root.join("new"));
    let store = old.join("scratch").join("samples").join("ab").join("ab12.vectre");
    write(&store, "redb");
    let configured = old.join("scratch");
    write(&old.join("locations.txt"), &format!("artifacts_dir = {}\n", configured.display()));

    let m = migrate(&old, &new);
    assert!(m.errors.is_empty(), "{m:?}");
    assert_eq!(read(&new.join("scratch").join("samples").join("ab").join("ab12.vectre")), "redb");
    let (was, now) = m.artifacts_rebased.clone().expect("rebased");
    assert_eq!(was, configured);
    assert_eq!(now, new.join("scratch"));
    assert!(read(&new.join("locations.txt")).contains(&new.join("scratch").display().to_string()));
    assert!(m.lines().iter().any(|l| l.contains("artifacts dir")), "{:?}", m.lines());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_missing_old_dir_is_nothing_to_do() {
    let root = for_tests();
    let m = migrate(&root.join("absent"), &root.join("new"));
    assert!(m.is_empty(), "{m:?}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_cargo_test_binary_dir_never_takes_the_users_data() {
    assert!(is_test_harness_dir(Path::new(r"D:\VectRE\target\debug\deps")));
    assert!(!is_test_harness_dir(Path::new(r"D:\Новая папка")));
    assert!(!is_test_harness_dir(Path::new(r"D:\VectRE\target\release")));
}
