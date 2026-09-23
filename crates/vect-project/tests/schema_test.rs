//! Schema 4: каскад удаления образа, монотонные id, миграция 3 → 4 с
//! чисткой сирот, `Locked` вместо «битого файла», неизвестная запись
//! журнала не клинит undo.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, TableDefinition};
use vect_project::{Error, Project};

fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-schema-{}-{n}-{tag}", std::process::id()));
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

fn write_mdmp(path: &Path) {
    std::fs::write(path, b"MDMP\x00\x00").unwrap();
}

type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
type OpRow = (&'static str, u64, u64, Option<&'static str>, &'static str);
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
const OVERLAY: TableDefinition<(u64, u64), &str> = TableDefinition::new("overlay");
const COMMENTS: TableDefinition<(u64, u64), &str> = TableDefinition::new("comments");
const USER_FUNCTIONS: TableDefinition<(u64, u64), u8> = TableDefinition::new("user_functions");
const OPS: TableDefinition<u64, OpRow> = TableDefinition::new("ops");
const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");

#[test]
fn removing_an_image_cascades_and_its_id_is_never_reused() {
    let path = tmp("cascade.vectre");
    let a = tmp("a.dmp");
    let b = tmp("b.dmp");
    let _g = Guard(vec![path.clone(), a.clone(), b.clone()]);
    write_mdmp(&a);
    write_mdmp(&b);
    let project = Project::create(&path).unwrap();
    let keep = project.add_image(&a, None).unwrap();
    let gone = project.add_image(&b, None).unwrap();
    for id in [keep, gone] {
        project.rename_function(id, 0x10, "f").unwrap();
        project.set_comment(id, 0x10, "c").unwrap();
        project.add_user_function(id, 0x20).unwrap();
    }
    project.remove_image(gone).unwrap();

    assert!(project.names_of_image(gone).unwrap().is_empty());
    assert!(project.comments_of_image(gone).unwrap().is_empty());
    assert!(project.user_functions_of_image(gone).unwrap().is_empty());
    assert_eq!(project.names_of_image(keep).unwrap().len(), 1);
    assert_eq!(project.comments_of_image(keep).unwrap().len(), 1);
    assert_eq!(project.user_functions_of_image(keep).unwrap(), vec![0x20]);

    // The highest id was removed: `last + 1` would hand it out again.
    let fresh = project.add_image(&b, None).unwrap();
    assert!(fresh > gone, "fresh id {fresh} must be above removed {gone}");
    assert!(project.names_of_image(fresh).unwrap().is_empty());
    assert!(project.comments_of_image(fresh).unwrap().is_empty());
    assert!(project.user_functions_of_image(fresh).unwrap().is_empty());
    drop(project);

    // Счётчик переживает reopen.
    let project = Project::open(&path).unwrap();
    project.remove_image(fresh).unwrap();
    let later = project.add_image(&b, None).unwrap();
    assert!(later > fresh);

    // Undo идёт только по живым образам: записи удалённых ушли с ними.
    let mut undone = 0;
    while project.undo().is_ok() {
        undone += 1;
    }
    assert_eq!(undone, 3, "only the kept image's three ops remain");
    assert!(project.names_of_image(keep).unwrap().is_empty());
}

#[test]
fn a_second_open_reports_locked_not_a_broken_file() {
    let path = tmp("locked.vectre");
    let _g = Guard(vec![path.clone()]);
    let first = Project::create(&path).unwrap();
    let err = match Project::open(&path) {
        Ok(_) => panic!("second open of a held .vectre succeeded"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::Locked(_)), "{err:?}");
    assert!(err.is_locked());
    drop(first);
    Project::open(&path).unwrap();
}

#[test]
fn a_missing_vectre_is_an_io_error() {
    let path = tmp("missing.vectre");
    let err = match Project::open(&path) {
        Ok(_) => panic!("opened a missing file"),
        Err(e) => e,
    };
    assert!(matches!(err, Error::Io(_)), "{err:?}");
}

#[test]
fn schema3_migrates_purging_orphans_and_seeding_the_id_counter() {
    let path = tmp("v3.vectre");
    let img = tmp("v3.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut meta = txn.open_table(META).unwrap();
            meta.insert("schema_version", 3u64).unwrap();
            meta.insert("created", 0u64).unwrap();
            let mut images = txn.open_table(IMAGES).unwrap();
            let sha = [0u8; 32];
            images.insert(1, (img.to_str().unwrap(), "minidump", None, sha.as_slice())).unwrap();
            // Id 2 удалён schema-3 `remove_image`: overlay снят, остальное — сироты.
            let mut comments = txn.open_table(COMMENTS).unwrap();
            comments.insert((1, 0x10), "live").unwrap();
            comments.insert((2, 0x10), "orphan").unwrap();
            let mut seeds = txn.open_table(USER_FUNCTIONS).unwrap();
            seeds.insert((2, 0x20), 1u8).unwrap();
            let mut overlay = txn.open_table(OVERLAY).unwrap();
            overlay.insert((1, 0x10), "live_name").unwrap();
            let mut ops = txn.open_table(OPS).unwrap();
            ops.insert(1, ("comment", 1, 0x10, None, "live")).unwrap();
            ops.insert(2, ("comment", 2, 0x10, None, "orphan")).unwrap();
            let mut index = txn.open_table(FUNCTION_INDEX).unwrap();
            index.insert(1, r#"{"bits":64,"base":0,"entry":null,"rows":[]}"#).unwrap();
            index.insert(2, r#"{"bits":64,"base":0,"entry":null,"rows":[]}"#).unwrap();
        }
        txn.commit().unwrap();
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.comments().unwrap().len(), 1);
    assert!(project.user_functions().unwrap().is_empty());
    assert_eq!(project.names_of_image(1).unwrap().len(), 1);
    // Unstamped schema-3 index is not trusted.
    assert!(project.function_index(1).unwrap().is_none());
    let id = project.add_image(&img, None).unwrap();
    assert_eq!(id, 2);
    assert!(project.comments_of_image(id).unwrap().is_empty());
    // Only the live op is left in the journal.
    project.undo().unwrap();
    assert!(matches!(project.undo(), Err(Error::NothingToUndo)));
    drop(project);

    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    let meta = txn.open_table(META).unwrap();
    assert_eq!(meta.get("schema_version").unwrap().unwrap().value(), 4);
}

#[test]
fn an_unknown_journal_entry_is_dropped_with_a_clear_error() {
    let path = tmp("unknown-op.vectre");
    let img = tmp("unknown-op.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    {
        let project = Project::create(&path).unwrap();
        let id = project.add_image(&img, None).unwrap();
        project.rename_function(id, 0x10, "named").unwrap();
    }
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut ops = txn.open_table(OPS).unwrap();
            ops.insert(99, ("from_the_future", 1, 0, None, "x")).unwrap();
        }
        txn.commit().unwrap();
    }
    let project = Project::open(&path).unwrap();
    let err = project.undo().unwrap_err();
    assert!(matches!(&err, Error::UnknownOp { seq: 99, kind } if kind == "from_the_future"));
    assert!(err.to_string().contains("from_the_future"), "{err}");
    // Не застряли: следующий undo откатывает rename.
    project.undo().unwrap();
    assert_eq!(project.name_of(1, 0x10).unwrap(), None);
}

#[test]
fn renaming_to_an_empty_name_removes_the_overlay_and_undo_restores_it() {
    let path = tmp("rename-empty.vectre");
    let img = tmp("rename-empty.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.rename_function(id, 0x10, "named").unwrap();
    project.rename_function(id, 0x10, "  ").unwrap();
    assert_eq!(project.name_of(id, 0x10).unwrap(), None);
    project.undo().unwrap();
    assert_eq!(project.name_of(id, 0x10).unwrap().as_deref(), Some("named"));
}

#[test]
fn stored_paths_are_canonical_and_relative_ones_resolve_next_to_the_vectre() {
    let path = tmp("rel.vectre");
    let img = tmp("rel.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    let project = Project::create(&path).unwrap();
    // `dir/./name` → canonical `dir/name`.
    let dotted = img.parent().unwrap().join(".").join(img.file_name().unwrap());
    let id = project.add_image(&dotted, None).unwrap();
    let rec = project.image(id).unwrap().unwrap();
    assert!(!rec.path.to_string_lossy().contains(r"\.\"), "{}", rec.path.display());
    assert!(!rec.path.to_string_lossy().starts_with(r"\\?\"), "{}", rec.path.display());
    assert!(rec.path.is_file());
    drop(project);

    // Ручная правка: относительный путь — от каталога `.vectre`.
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut images = txn.open_table(IMAGES).unwrap();
            let name = img.file_name().unwrap().to_str().unwrap();
            let sha = rec.sha256;
            images.insert(id, (name, "minidump", None, sha.as_slice())).unwrap();
        }
        txn.commit().unwrap();
    }
    let project = Project::open(&path).unwrap();
    let rec = project.image(id).unwrap().unwrap();
    assert!(rec.path.is_absolute(), "{}", rec.path.display());
    assert!(rec.path.is_file(), "{}", rec.path.display());
}
