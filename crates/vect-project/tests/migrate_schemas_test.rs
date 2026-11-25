//! REDB5: файлы старых схем (1–6, кодировка redb 4) мигрируют прямо в
//! схему 7 с правилами прежних пошаговых миграций: overlay схемы 1 — на
//! единственный образ, сироты удалённых образов и вкладок без проекта —
//! прочь во всех таблицах, индекс функций без штампа версии — прочь,
//! счётчик id — не ниже последнего.

mod common;

use common::*;
use redb::{ReadOnlyDatabase, ReadableDatabase, ReadableTable, TableHandle};
use vect_project::{Error, ItemKind, Project, SCHEMA_VERSION};

#[test]
fn schema1_one_image_migrates_overlay_onto_that_id() {
    let path = tmp("v1-one.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 1, |txn| {
        old_image(txn, 7, r"C:\solo.exe", "pe", None);
        txn.open_table(OLD_OVERLAY_V1).unwrap().insert(0x1000, "parse_header").unwrap();
        let mut ops = txn.open_table(OLD_OPS_V1).unwrap();
        ops.insert(1, ("rename", 0x1000, None, "parse_header")).unwrap();
    });
    let project = Project::open(&path).unwrap();
    assert_eq!(project.migration().map(|m| m.from), Some(1));
    assert_eq!(project.name_of(7, 0x1000).unwrap().as_deref(), Some("parse_header"));
    assert_eq!(project.name_of(1, 0x1000).unwrap(), None);
    project.undo().unwrap();
    assert_eq!(project.name_of(7, 0x1000).unwrap(), None);
    // Счётчик id — после единственного образа (в схеме 1 его не было).
    let img = tmp("v1-one.dmp");
    let _gi = Guard(vec![img.clone()]);
    write_mdmp(&img);
    assert_eq!(project.add_image(&img, None).unwrap(), 8);
    drop(project);
    assert_eq!(schema_on_disk(&path), SCHEMA_VERSION);
}

#[test]
fn schema1_two_images_does_not_guess_overlay() {
    let path = tmp("v1-two.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 1, |txn| {
        old_image(txn, 1, r"C:\a.exe", "pe", None);
        old_image(txn, 2, r"C:\b.exe", "pe", None);
        txn.open_table(OLD_OVERLAY_V1).unwrap().insert(0x1000, "parse_header").unwrap();
    });
    let before = std::fs::read(&path).unwrap();
    for read_only in [true, false] {
        let got = if read_only { Project::open_read(&path) } else { Project::open(&path) };
        let text = got.err().expect("schema 1 overlay with two images must not open").to_string();
        assert!(text.contains("2 images, need exactly one"), "{text}");
        assert!(text.contains("the file is unchanged"), "{text}");
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn schema1_two_images_empty_overlay_opens() {
    let path = tmp("v1-two-empty.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 1, |txn| {
        old_image(txn, 1, r"C:\a.exe", "pe", None);
        old_image(txn, 2, r"C:\b.exe", "pe", Some(r"C:\b.pdb"));
        txn.open_table(OLD_OVERLAY_V1).unwrap();
    });
    let project = Project::open(&path).unwrap();
    let images = project.images().unwrap();
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].pdb, None);
    assert_eq!(images[1].pdb.as_deref(), Some(std::path::Path::new(r"C:\b.pdb")));
    assert!(project.names().unwrap().is_empty());
}

/// Схема 3: `remove_image` снимал только `images` и overlay — комментарии,
/// seed'ы, журнал и индекс удалённого образа 2 остались; счётчика id нет;
/// индекс функций без штампа.
#[test]
fn schema3_migrates_purging_orphans_and_seeding_the_id_counter() {
    let path = tmp("v3.vectre");
    let img = tmp("v3.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    write_old(&path, 3, |txn| {
        old_image(txn, 1, img.to_str().unwrap(), "minidump", None);
        let mut comments = txn.open_table(COMMENTS).unwrap();
        comments.insert((1, 0x10), "live").unwrap();
        comments.insert((2, 0x10), "orphan").unwrap();
        let mut seeds = txn.open_table(USER_FUNCTIONS).unwrap();
        seeds.insert((2, 0x20), 1u8).unwrap();
        let mut overlay = txn.open_table(OVERLAY).unwrap();
        overlay.insert((1, 0x10), "live_name").unwrap();
        let mut ops = txn.open_table(OLD_OPS).unwrap();
        ops.insert(1, ("comment", 1, 0x10, None, "live")).unwrap();
        ops.insert(2, ("comment", 2, 0x10, None, "orphan")).unwrap();
        let mut index = txn.open_table(FUNCTION_INDEX).unwrap();
        index.insert(1, r#"{"bits":64,"base":0,"entry":null,"rows":[]}"#).unwrap();
        index.insert(2, r#"{"bits":64,"base":0,"entry":null,"rows":[]}"#).unwrap();
    });
    let project = Project::open(&path).unwrap();
    assert_eq!(project.migration().map(|m| m.from), Some(3));
    assert_eq!(project.comments().unwrap().len(), 1);
    assert!(project.user_functions().unwrap().is_empty());
    assert_eq!(project.names_of_image(1).unwrap().len(), 1);
    assert!(!project.has_function_index(1).unwrap(), "an unstamped index is not carried over");
    let id = project.add_image(&img, None).unwrap();
    assert_eq!(id, 2, "the counter starts after the last live image");
    assert!(project.comments_of_image(id).unwrap().is_empty(), "no orphan reaches the new id");
    // Only the live op is left in the journal.
    project.undo().unwrap();
    assert!(matches!(project.undo(), Err(Error::NothingToUndo)));
}

/// Схема 4: знания живого образа целы, решение об области удалённого
/// образа и индекс со штампом без версии обнаружения — прочь, таблицы
/// знаний, происхождения и маркеров заведены.
#[test]
fn schema4_keeps_knowledge_and_drops_stale_rows() {
    let path = tmp("v4.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 4, |txn| {
        txn.open_table(META).unwrap().insert("next_image_id", 3u64).unwrap();
        old_image(txn, 1, r"C:\m.dmp", "minidump", None);
        txn.open_table(OVERLAY).unwrap().insert((1, 0x10), "kept_name").unwrap();
        txn.open_table(COMMENTS).unwrap().insert((1, 0x20), "kept comment").unwrap();
        let mut ops = txn.open_table(OLD_OPS).unwrap();
        ops.insert(1, ("rename", 1, 0x10, None, "kept_name")).unwrap();
        ops.insert(2, ("comment", 1, 0x20, None, "kept comment")).unwrap();
        let mut regions = txn.open_table(REGION_POLICY).unwrap();
        regions.insert((1, 0x1000), "exclude").unwrap();
        regions.insert((2, 0x1000), "include").unwrap();
        let mut index = txn.open_table(FUNCTION_INDEX).unwrap();
        index.insert(1, r#"{"stamp":{"v":2},"index":{}}"#).unwrap();
    });
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(1, 0x10).unwrap().as_deref(), Some("kept_name"));
    assert_eq!(
        project.region_policies_of_image(1).unwrap().get(&0x1000).map(String::as_str),
        Some("exclude")
    );
    assert!(project.encoding_policy(1).unwrap().is_none());
    assert!(!project.has_function_index(1).unwrap());
    project.undo().unwrap();
    assert!(project.comments_of_image(1).unwrap().is_empty());
    drop(project);
    let db = ReadOnlyDatabase::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    let regions = txn.open_table(REGION_POLICY).unwrap();
    assert!(regions.get((2, 0x1000)).unwrap().is_none(), "orphan region policy dropped");
    let meta = txn.open_table(META).unwrap();
    assert_eq!(meta.get("next_image_id").unwrap().unwrap().value(), 3, "the stored counter");
    let tables: Vec<String> = txn.list_tables().unwrap().map(|t| t.name().to_owned()).collect();
    for t in ["encoding_policy", "class_names", "op_origins", "owners", "listing_marks"] {
        assert!(tables.iter().any(|n| n == t), "{t} created by the migration: {tables:?}");
    }
}

/// Схема 5: таблиц маркеров ещё нет; после миграции маркеры пишутся.
#[test]
fn schema5_takes_marks_after_migration() {
    let path = tmp("v5.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 5, |txn| {
        txn.open_table(META).unwrap().insert("next_image_id", 2u64).unwrap();
        old_image(txn, 1, r"C:\v5.dmp", "minidump", None);
        txn.open_table(COMMENTS).unwrap().insert((1, 0x20), "kept").unwrap();
        txn.open_table(FUNCTION_INDEX).unwrap().insert(1, r#"{"stamp":{"v":3}}"#).unwrap();
    });
    let p = Project::open(&path).unwrap();
    assert_eq!(p.migration().map(|m| m.from), Some(5));
    assert_eq!(p.comments_of_image(1).unwrap().get(&0x20).map(String::as_str), Some("kept"));
    assert!(p.has_function_index(1).unwrap(), "a stamped index (schema 5+) is carried over");
    let mark = vect_project::ListingMark { rgba: [1, 2, 3, 4], label: "after".into() };
    p.set_listing_marks(1, &[0x20], Some(&mark)).unwrap();
    assert_eq!(p.listing_marks_of_image(1).unwrap().marks[&0x20], mark);
}

/// RV-H H3 (8): схема 6 до H3 принимала аннотации под любым id — вкладка
/// без проекта (id с битом 63) писала в открытый проект. Миграция не
/// переносит сирот ни в одной таблице — и их журнал с происхождением; живое
/// цело, отмена идёт по нему.
#[test]
fn schema6_orphans_of_a_scratch_id_are_dropped_from_every_table() {
    let path = tmp("v6-orphans.vectre");
    let _g = Guard(vec![path.clone()]);
    let scratch = (1u64 << 63) | 0xabc;
    write_old(&path, 6, |txn| {
        txn.open_table(META).unwrap().insert("next_image_id", 2u64).unwrap();
        old_image(txn, 1, r"C:\live.exe", "pe", None);
        let mut overlay = txn.open_table(OVERLAY).unwrap();
        overlay.insert((1, 0x10), "live").unwrap();
        overlay.insert((scratch, 0x10), "orphan").unwrap();
        txn.open_table(COMMENTS).unwrap().insert((scratch, 0x10), "orphan").unwrap();
        txn.open_table(USER_FUNCTIONS).unwrap().insert((scratch, 0x10), 1u8).unwrap();
        let mut ops = txn.open_table(OLD_OPS).unwrap();
        ops.insert(1, ("rename", 1, 0x10, None, "live")).unwrap();
        ops.insert(100, ("rename", scratch, 0x10, None, "orphan")).unwrap();
        let mut origins = txn.open_table(OLD_OP_ORIGINS).unwrap();
        origins.insert(1, ("human", 10, None, 0)).unwrap();
        origins.insert(100, ("agent:x", 20, Some("human"), 10)).unwrap();
        let mut owners = txn.open_table(OWNERS).unwrap();
        owners.insert((1, 1, 0x10), ("human", 10)).unwrap();
        owners.insert((1, scratch, 0x10), ("agent:x", 20)).unwrap();
        txn.open_table(ENCODING_POLICY).unwrap().insert(scratch, "utf-8").unwrap();
        txn.open_table(CLASS_NAMES).unwrap().insert((scratch, "00ab"), "C").unwrap();
        txn.open_table(REGION_POLICY).unwrap().insert((scratch, 0), "include").unwrap();
        txn.open_table(FUNCTION_INDEX).unwrap().insert(scratch, "{}").unwrap();
        txn.open_table(LISTING_MARKS).unwrap().insert((scratch, 0), (0, "m")).unwrap();
        txn.open_table(LISTING_BOOKMARKS).unwrap().insert((scratch, 0), (None, "b")).unwrap();
    });
    let project = Project::open(&path).unwrap();
    let names = project.names().unwrap();
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(project.comments().unwrap().is_empty());
    assert!(project.user_functions().unwrap().is_empty());
    assert_eq!(project.owners().unwrap().len(), 1);
    assert_eq!(project.owner_of(ItemKind::Name, 1, 0x10).unwrap().unwrap().origin, "human");
    let origins: Vec<(String, usize)> = project.origins().unwrap().into_iter().collect();
    assert_eq!(origins, vec![("human".to_owned(), 1)]);
    project.undo().unwrap();
    assert_eq!(project.name_of(1, 0x10).unwrap(), None, "the live rename was undone");
    assert!(matches!(project.undo(), Err(Error::NothingToUndo)));
    drop(project);
    let db = ReadOnlyDatabase::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    use redb::ReadableTableMetadata as _;
    assert_eq!(txn.open_table(ENCODING_POLICY).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(CLASS_NAMES).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(REGION_POLICY).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(FUNCTION_INDEX).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(LISTING_MARKS).unwrap().len().unwrap(), 0);
    assert_eq!(txn.open_table(LISTING_BOOKMARKS).unwrap().len().unwrap(), 0);
    // Происхождение правки сироты ушло вместе с ней (живое снял undo).
    type OpOriginRow = (&'static str, u64, Option<&'static str>, u64);
    let origins = redb::TableDefinition::<u64, OpOriginRow>::new("op_origins");
    assert_eq!(txn.open_table(origins).unwrap().len().unwrap(), 0);
}

/// SCR-2b: хранилище образца старой схемы мигрирует с копией `<файл>.bak`;
/// «Очистить сохранённый анализ» (`samples::remove`) убирает и файл, и
/// эту копию, и копии прежних пошаговых миграций (`.v<N>.bak`).
#[test]
fn removing_a_migrated_sample_store_removes_its_backups() {
    let dir = tmp("store-dir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = vect_project::samples::store_path(&dir, &[7u8; 32]);
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    write_old(&store, 6, |txn| {
        txn.open_table(META).unwrap().insert("sample_store", 1u64).unwrap();
        let sha = [7u8; 32];
        txn.open_table(OLD_IMAGES)
            .unwrap()
            .insert(1, (r"C:\s.dmp", "minidump", None, sha.as_slice()))
            .unwrap();
        txn.open_table(OVERLAY).unwrap().insert((1, 0x10), "kept_name").unwrap();
    });
    let older =
        store.with_file_name(format!("{}.v4.bak", store.file_name().unwrap().to_string_lossy()));
    std::fs::write(&older, b"an older step's copy").unwrap();
    let project = Project::open(&store).unwrap();
    let backup = project.migration().expect("migrated").backup.clone();
    project.check_sample(&[7u8; 32]).unwrap();
    assert!(project.is_sample_store().unwrap());
    assert_eq!(
        project.sample_knowledge().unwrap().names.get(&0x10).map(String::as_str),
        Some("kept_name")
    );
    drop(project);
    assert_eq!(backup, vect_project::backup_path(&store));
    assert!(backup.is_file(), "the migration left its copy");

    assert!(vect_project::samples::remove(&store).unwrap());
    assert!(!store.exists() && !backup.exists() && !older.exists(), "the store and its copies");
    let _ = std::fs::remove_dir_all(&dir);
}
