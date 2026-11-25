//! Таблицы знаний (SCR-1: `encoding_policy`, `class_names`,
//! `region_policy`) и их каскад при удалении образа.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use vect_project::Project;

fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-knowledge-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

struct Guard(Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

const REGION_POLICY: TableDefinition<(u64, u64), &str> = TableDefinition::new("region_policy");

#[test]
fn knowledge_tables_round_trip_and_go_with_their_image() {
    let path = tmp("k.vectre");
    let img = tmp("k.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    assert!(project.set_encoding_policy(id, Some("windows-1251")).unwrap());
    assert!(!project.set_encoding_policy(id, Some("windows-1251")).unwrap());
    assert_eq!(project.encoding_policy(id).unwrap().as_deref(), Some("windows-1251"));
    assert!(project.set_class_name(id, "00ab", "CActor").unwrap());
    assert!(project.set_class_name(id, "00ac", "CPawn").unwrap());
    assert_eq!(project.class_names_of_image(id).unwrap().len(), 2);
    assert!(project.set_class_name(id, "00ac", " ").unwrap(), "empty name clears");
    assert_eq!(project.class_names_of_image(id).unwrap().len(), 1);
    project.set_region_policy(id, 0x1000, "exclude").unwrap();
    assert!(project.set_encoding_policy(99, Some("utf-8")).is_err(), "unknown image refused");

    project.remove_image(id).unwrap();
    let again = project.add_image(&img, None).unwrap();
    assert!(project.encoding_policy(again).unwrap().is_none());
    assert!(project.class_names_of_image(again).unwrap().is_empty());
    assert!(project.region_policies_of_image(again).unwrap().is_empty());
    drop(project);
    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    assert!(txn.open_table(REGION_POLICY).unwrap().get((id, 0x1000)).unwrap().is_none());
}
