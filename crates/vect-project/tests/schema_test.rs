//! Schema 4–5: каскад удаления образа, монотонные id, миграция 3 → 5 с
//! чисткой сирот, `Locked` вместо «битого файла», неизвестная запись
//! журнала не клинит undo.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, TableDefinition};
use vect_project::{Error, Project};

/// Версия обнаружения в штампе индекса (F10).
const A: &str = "discovery-test";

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
            // Миграция копирует файл старой схемы в `<файл>.v<N>.bak`:
            // без этого каждый прогон оставлял копии во временном каталоге.
            for v in 1..=4 {
                let _ = std::fs::remove_file(vect_project::backup_path(p, v));
            }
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
    assert!(project.function_index(1, A).unwrap().is_none());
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
    assert_eq!(meta.get("schema_version").unwrap().unwrap().value(), 6);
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

/// Файл schema 3 с живым образом 1 и сиротами образа 2 (как оставлял
/// `remove_image` schema 3).
fn write_v3(path: &Path, img: &Path) {
    let db = Database::create(path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut meta = txn.open_table(META).unwrap();
        meta.insert("schema_version", 3u64).unwrap();
        meta.insert("created", 0u64).unwrap();
        let mut images = txn.open_table(IMAGES).unwrap();
        let sha = [0u8; 32];
        images.insert(1, (img.to_str().unwrap(), "minidump", None, sha.as_slice())).unwrap();
        let mut comments = txn.open_table(COMMENTS).unwrap();
        comments.insert((1, 0x10), "live").unwrap();
        comments.insert((2, 0x10), "orphan").unwrap();
        let mut seeds = txn.open_table(USER_FUNCTIONS).unwrap();
        seeds.insert((1, 0x30), 1u8).unwrap();
        seeds.insert((2, 0x20), 1u8).unwrap();
        let mut overlay = txn.open_table(OVERLAY).unwrap();
        overlay.insert((1, 0x10), "live_name").unwrap();
        overlay.insert((2, 0x10), "orphan_name").unwrap();
        let mut ops = txn.open_table(OPS).unwrap();
        ops.insert(1, ("comment", 1, 0x10, None, "live")).unwrap();
        let mut index = txn.open_table(FUNCTION_INDEX).unwrap();
        index.insert(1, r#"{"bits":64,"base":0,"entry":null,"rows":[]}"#).unwrap();
    }
    txn.commit().unwrap();
}

fn schema_on_disk(path: &Path) -> u64 {
    let db = redb::ReadOnlyDatabase::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    txn.open_table(META).unwrap().get("schema_version").unwrap().unwrap().value()
}

/// RV-D 13: просмотр (хаб, MCP) старого файла его не мигрирует: байты те
/// же, `function_index` цел, старая сборка откроет его как прежде. Сироты
/// не видны и без миграции, запись отказывает.
#[test]
fn a_read_only_open_of_schema3_leaves_the_file_untouched() {
    let path = tmp("v3-ro.vectre");
    let img = tmp("v3-ro.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    write_v3(&path, &img);
    let before = std::fs::read(&path).unwrap();
    {
        let project = Project::open_read(&path).unwrap();
        assert!(project.is_read_only());
        assert_eq!(project.images().unwrap().len(), 1);
        assert_eq!(project.comments().unwrap().len(), 1, "orphans are hidden");
        assert_eq!(project.names().unwrap().len(), 1);
        assert_eq!(project.user_functions().unwrap().len(), 1);
        assert!(project.comments_of_image(2).unwrap().is_empty());
        assert!(project.names_of_image(2).unwrap().is_empty());
        assert_eq!(project.name_of(2, 0x10).unwrap(), None);
        assert_eq!(project.name_of(1, 0x10).unwrap().as_deref(), Some("live_name"));
        assert!(project.function_index(1, A).unwrap().is_none(), "unstamped");
        // Второй читатель рядом — общий замок.
        let peer = Project::open_read(&path).unwrap();
        assert_eq!(peer.images().unwrap().len(), 1);
        assert!(matches!(project.rename_function(1, 0x10, "x"), Err(Error::ReadOnly)));
        assert!(matches!(project.undo(), Err(Error::ReadOnly)));
    }
    assert_eq!(std::fs::read(&path).unwrap(), before, "a peek does not change a byte");
    assert_eq!(schema_on_disk(&path), 3);
    assert!(!vect_project::backup_path(&path, 3).exists());
}

/// RV-D 13: открытие на запись мигрирует — но сначала кладёт копию
/// `.v3.bak` байт в байт; старая сборка открывает её.
#[test]
fn a_write_open_backs_up_schema3_before_migrating() {
    let path = tmp("v3-bak.vectre");
    let img = tmp("v3-bak.dmp");
    let bak = vect_project::backup_path(&path, 3);
    let _g = Guard(vec![path.clone(), img.clone(), bak.clone()]);
    write_mdmp(&img);
    write_v3(&path, &img);
    let before = std::fs::read(&path).unwrap();
    let project = Project::open(&path).unwrap();
    let migration = project.migration().expect("migrated").clone();
    assert_eq!(migration.from, 3);
    assert_eq!(migration.backup, bak);
    assert_eq!(std::fs::read(&bak).unwrap(), before, "the backup is the file before migration");
    drop(project);
    assert_eq!(schema_on_disk(&path), 6);
    assert_eq!(schema_on_disk(&bak), 3);
    // Второе открытие — уже без миграции и без новой копии.
    let project = Project::open(&path).unwrap();
    assert!(project.migration().is_none());
    // Старые данные в копии целы.
    let old = Project::open_read(&bak).unwrap();
    assert_eq!(old.comments_of_image(1).unwrap().get(&0x10).map(String::as_str), Some("live"));
}

/// Ревизия содержимого растёт с каждой записью; чтение её не трогает.
#[test]
fn every_write_bumps_the_revision() {
    let path = tmp("rev.vectre");
    let img = tmp("rev.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    let project = Project::create(&path).unwrap();
    let r0 = project.revision().unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.rename_function(id, 1, "a").unwrap();
    project.set_comment(id, 1, "c").unwrap();
    assert_eq!(project.revision().unwrap(), r0 + 3);
    let _ = project.names().unwrap();
    assert_eq!(project.revision().unwrap(), r0 + 3);
    drop(project);
    assert_eq!(Project::open_read(&path).unwrap().revision().unwrap(), r0 + 3);
}

/// Schema 1 (`addr → name` одного образа) читается без миграции.
#[test]
fn schema1_names_read_without_migrating() {
    const OVERLAY_V1: TableDefinition<u64, &str> = TableDefinition::new("overlay");
    let path = tmp("v1-ro.vectre");
    let img = tmp("v1-ro.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    {
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut meta = txn.open_table(META).unwrap();
            meta.insert("schema_version", 1u64).unwrap();
            let mut images = txn.open_table(IMAGES).unwrap();
            let sha = [0u8; 32];
            images.insert(5, (img.to_str().unwrap(), "minidump", None, sha.as_slice())).unwrap();
            txn.open_table(OVERLAY_V1).unwrap().insert(0x40, "old").unwrap();
        }
        txn.commit().unwrap();
    }
    let project = Project::open_read(&path).unwrap();
    assert_eq!(project.names_of_image(5).unwrap().get(&0x40).map(String::as_str), Some("old"));
    assert_eq!(project.name_of(5, 0x40).unwrap().as_deref(), Some("old"));
    assert!(project.names_of_image(6).unwrap().is_empty());
    drop(project);
    assert_eq!(schema_on_disk(&path), 1);
}

/// RV-D 14: образ переносится в другой проект со всеми аннотациями одной
/// транзакцией; в исходном его больше нет.
#[test]
fn an_exported_image_imports_with_its_annotations() {
    let a = tmp("move-a.vectre");
    let b = tmp("move-b.vectre");
    let img = tmp("move.dmp");
    let _g = Guard(vec![a.clone(), b.clone(), img.clone()]);
    write_mdmp(&img);
    let src = Project::create(&a).unwrap();
    let id = src.add_image(&img, None).unwrap();
    src.rename_function(id, 0x10, "named").unwrap();
    src.set_comment(id, 0x20, "note").unwrap();
    src.add_user_function(id, 0x30).unwrap();
    let bundle = src.export_image(id).unwrap();
    let dst = Project::create(&b).unwrap();
    // У цели уже есть свои образы — новый id, чужие строки не задеты.
    let other = dst.add_image(&img, None).unwrap();
    dst.rename_function(other, 0x10, "theirs").unwrap();
    let moved = dst.import_image(&bundle).unwrap();
    assert_ne!(moved, other);
    src.remove_image(id).unwrap();
    assert_eq!(dst.name_of(moved, 0x10).unwrap().as_deref(), Some("named"));
    assert_eq!(dst.comments_of_image(moved).unwrap().get(&0x20).map(String::as_str), Some("note"));
    assert_eq!(dst.user_functions_of_image(moved).unwrap(), vec![0x30]);
    assert_eq!(dst.name_of(other, 0x10).unwrap().as_deref(), Some("theirs"));
    assert_eq!(dst.image(moved).unwrap().unwrap().sha256, bundle.sha256());
    assert!(src.images().unwrap().is_empty());
}

/// RV-H H3 (8): schema 4 before H3 took annotations under any id — a scratch
/// tab (id with bit 63) wrote names, comments and seeds into the open
/// project. Such orphan rows stay in the file but nobody sees them, and undo
/// drops their journal entries instead of spending itself on them.
#[test]
fn orphan_rows_of_a_scratch_id_are_hidden_and_skipped_by_undo() {
    let path = tmp("orphans.vectre");
    let a = tmp("orph.dmp");
    let _g = Guard(vec![path.clone(), a.clone()]);
    write_mdmp(&a);
    let id = {
        let project = Project::create(&path).unwrap();
        let id = project.add_image(&a, None).unwrap();
        project.rename_function(id, 0x10, "live").unwrap();
        id
    };
    let scratch = (1u64 << 63) | 0xabc;
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            txn.open_table(OVERLAY).unwrap().insert((scratch, 0x10), "orphan").unwrap();
            txn.open_table(COMMENTS).unwrap().insert((scratch, 0x10), "orphan").unwrap();
            txn.open_table(USER_FUNCTIONS).unwrap().insert((scratch, 0x10), 1u8).unwrap();
            let mut ops = txn.open_table(OPS).unwrap();
            ops.insert(100, ("rename", scratch, 0x10, None, "orphan")).unwrap();
        }
        txn.commit().unwrap();
    }
    for read_only in [true, false] {
        let project = if read_only {
            Project::open_read(&path).unwrap()
        } else {
            Project::open(&path).unwrap()
        };
        let names = project.names().unwrap();
        assert_eq!(names.len(), 1, "{names:?}");
        assert_eq!(names.get(&(id, 0x10)).map(String::as_str), Some("live"));
        assert_eq!(project.name_of(scratch, 0x10).unwrap(), None);
        assert!(project.names_of_image(scratch).unwrap().is_empty());
        assert!(project.comments().unwrap().is_empty());
        assert!(project.comments_of_image(scratch).unwrap().is_empty());
        assert!(project.user_functions().unwrap().is_empty());
        assert!(project.user_functions_of_image(scratch).unwrap().is_empty());
    }
    let project = Project::open(&path).unwrap();
    project.undo().unwrap();
    assert_eq!(project.name_of(id, 0x10).unwrap(), None, "the live rename was undone");
    assert!(matches!(project.undo(), Err(Error::NothingToUndo)));
}
