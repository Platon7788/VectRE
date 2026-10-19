//! Schema 5 (SCR-1): миграция 4 → 5 (копия `.v4.bak`, знания целы, сироты
//! `region_policy` и индексы функций со штампом без версии — прочь),
//! таблицы знаний (`encoding_policy`, `class_names`) и их каскад при
//! удалении образа.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, TableDefinition, TableHandle};
use vect_project::Project;

fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-v5-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

struct Guard(Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(vect_project::backup_path(p, 4));
        }
    }
}

type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
type OpRow = (&'static str, u64, u64, Option<&'static str>, &'static str);
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
const OVERLAY: TableDefinition<(u64, u64), &str> = TableDefinition::new("overlay");
const COMMENTS: TableDefinition<(u64, u64), &str> = TableDefinition::new("comments");
const OPS: TableDefinition<u64, OpRow> = TableDefinition::new("ops");
const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
const REGION_POLICY: TableDefinition<(u64, u64), &str> = TableDefinition::new("region_policy");

/// Файл схемы 4, как его оставляет сборка до SCR-1: образ 1, имя и
/// комментарий с журналом, решение об области у живого образа и у
/// удалённого (2), индекс функций со штампом версии 2.
fn write_v4(path: &Path, img: &Path) {
    let db = Database::create(path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut meta = txn.open_table(META).unwrap();
        meta.insert("schema_version", 4u64).unwrap();
        meta.insert("created", 0u64).unwrap();
        meta.insert("next_image_id", 3u64).unwrap();
        let mut images = txn.open_table(IMAGES).unwrap();
        let sha = [7u8; 32];
        images.insert(1, (img.to_str().unwrap(), "minidump", None, sha.as_slice())).unwrap();
        let mut overlay = txn.open_table(OVERLAY).unwrap();
        overlay.insert((1, 0x10), "kept_name").unwrap();
        let mut comments = txn.open_table(COMMENTS).unwrap();
        comments.insert((1, 0x20), "kept comment").unwrap();
        let mut ops = txn.open_table(OPS).unwrap();
        ops.insert(1, ("rename", 1, 0x10, None, "kept_name")).unwrap();
        ops.insert(2, ("comment", 1, 0x20, None, "kept comment")).unwrap();
        let mut regions = txn.open_table(REGION_POLICY).unwrap();
        regions.insert((1, 0x1000), "exclude").unwrap();
        regions.insert((2, 0x1000), "include").unwrap();
        let mut index = txn.open_table(FUNCTION_INDEX).unwrap();
        index.insert(1, r#"{"stamp":{"v":2},"index":{}}"#).unwrap();
    }
    txn.commit().unwrap();
}

fn schema_on_disk(path: &Path) -> u64 {
    let db = redb::ReadOnlyDatabase::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    txn.open_table(META).unwrap().get("schema_version").unwrap().unwrap().value()
}

#[test]
fn schema4_migrates_to_5_keeping_knowledge_and_dropping_stale_rows() {
    let path = tmp("m.vectre");
    let img = tmp("m.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    write_v4(&path, &img);
    let before = std::fs::read(&path).unwrap();

    let project = Project::open(&path).unwrap();
    let migration = project.migration().expect("migrated").clone();
    assert_eq!(migration.from, 4);
    assert_eq!(std::fs::read(&migration.backup).unwrap(), before, "backup = the v4 file");
    assert_eq!(project.name_of(1, 0x10).unwrap().as_deref(), Some("kept_name"));
    assert_eq!(
        project.comments_of_image(1).unwrap().get(&0x20).map(String::as_str),
        Some("kept comment")
    );
    assert_eq!(
        project.region_policies_of_image(1).unwrap().get(&0x1000).map(String::as_str),
        Some("exclude")
    );
    assert!(project.encoding_policy(1).unwrap().is_none());
    // Журнал цел: undo снимает комментарий, потом имя.
    project.undo().unwrap();
    assert!(project.comments_of_image(1).unwrap().is_empty());
    drop(project);

    assert_eq!(schema_on_disk(&path), 5);
    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    let regions = txn.open_table(REGION_POLICY).unwrap();
    assert!(regions.get((2, 0x1000)).unwrap().is_none(), "orphan region policy dropped");
    let index = txn.open_table(FUNCTION_INDEX).unwrap();
    assert!(index.get(1).unwrap().is_none(), "unversioned index stamp dropped");
    for table in ["encoding_policy", "class_names", "op_origins", "owners"] {
        assert!(
            txn.list_tables().unwrap().any(|t| t.name() == table),
            "{table} created by the migration"
        );
    }
}

#[test]
fn a_read_only_open_of_schema4_does_not_migrate() {
    let path = tmp("ro.vectre");
    let img = tmp("ro.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    write_v4(&path, &img);
    let before = std::fs::read(&path).unwrap();
    let project = Project::open_read(&path).unwrap();
    assert_eq!(project.name_of(1, 0x10).unwrap().as_deref(), Some("kept_name"));
    assert!(project.encoding_policy(1).unwrap().is_none());
    assert!(project.class_names_of_image(1).unwrap().is_empty());
    drop(project);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!vect_project::backup_path(&path, 4).exists());
}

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

/// SCR-2b: хранилище образца старой схемы, мигрированное по-настоящему
/// (открытие на запись), оставляет копию `<файл>.v4.bak`; «Очистить
/// сохранённый анализ» (`samples::remove`) убирает и файл, и эту копию —
/// имя копии берётся из миграции, не из догадки.
#[test]
fn removing_a_migrated_sample_store_removes_its_real_backup() {
    let dir = tmp("store-dir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("s.dmp");
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let store = vect_project::samples::store_path(&dir, &[7u8; 32]);
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    write_v4(&store, &img);

    let project = Project::open(&store).unwrap();
    let backup = project.migration().expect("migrated").backup.clone();
    project.check_sample(&[7u8; 32]).unwrap();
    assert_eq!(
        project.sample_knowledge().unwrap().names.get(&0x10).map(String::as_str),
        Some("kept_name")
    );
    drop(project);
    assert_eq!(backup, vect_project::backup_path(&store, 4));
    assert!(backup.is_file(), "the migration left its copy");

    assert!(vect_project::samples::remove(&store).unwrap());
    assert!(!store.exists() && !backup.exists(), "the store and its migration copy are gone");
    let _ = std::fs::remove_dir_all(&dir);
}
