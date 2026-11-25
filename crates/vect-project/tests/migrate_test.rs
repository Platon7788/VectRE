//! REDB5: старый `.vectre` (redb 4) один раз мигрирует при открытии —
//! копия `<файл>.bak` байт в байт, каждая строка цела (`None` и `Some`
//! строк различимы), второе открытие ничего не делает, файл схемы 7 не
//! трогается, файл новее и чужой файл — отказ без записи.
//!
//! `fixtures/schema6-redb4.vectre` — синтетический проект схемы 6,
//! записанный настоящим redb 4.6 (одноразовая утилита на redb `=4.6.0`,
//! таблицы и порядок их создания — как у `Project::create` схемы 6), с
//! содержимым ниже ([`fixture_rows`]).

mod common;

use common::*;
use redb::{
    Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, TableDefinition, TableError,
    TableHandle,
};
use vect_project::{Error, ItemKind, Project, SCHEMA_VERSION, backup_path};

const FIXTURE: &[u8] = include_bytes!("fixtures/schema6-redb4.vectre");

type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);
type OpRow = (&'static str, u64, u64, Option<&'static str>, &'static str);
type OpOriginRow = (&'static str, u64, Option<&'static str>, u64);
/// Живые (redb 5) определения строк с `Option<&str>`.
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
const OPS: TableDefinition<u64, OpRow> = TableDefinition::new("ops");
const OP_ORIGINS: TableDefinition<u64, OpOriginRow> = TableDefinition::new("op_origins");

fn fixture(tag: &str) -> std::path::PathBuf {
    let p = tmp(tag);
    std::fs::write(&p, FIXTURE).unwrap();
    p
}

/// Все строки всех таблиц файла живыми типами — текстом, по таблицам.
fn dump(path: &std::path::Path) -> Vec<String> {
    let db = ReadOnlyDatabase::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let mut out = Vec::new();
    macro_rules! rows {
        ($def:expr) => {
            for e in txn.open_table($def).unwrap().iter().unwrap() {
                let (k, v) = e.unwrap();
                out.push(format!("{} {:?} = {:?}", $def.name(), k.value(), v.value()));
            }
        };
    }
    rows!(META);
    rows!(IMAGES);
    rows!(OVERLAY);
    rows!(COMMENTS);
    rows!(USER_FUNCTIONS);
    rows!(OPS);
    rows!(FUNCTION_INDEX);
    rows!(ENCODING_POLICY);
    rows!(CLASS_NAMES);
    rows!(REGION_POLICY);
    rows!(OP_ORIGINS);
    rows!(OWNERS);
    rows!(LISTING_MARKS);
    rows!(LISTING_BOOKMARKS);
    out
}

/// Содержимое фикстуры после миграции: всё как записано, кроме схемы (7)
/// и ревизии (+1).
fn fixture_rows() -> Vec<String> {
    let sha = |b: u8| format!("{:?}", [b; 32].as_slice());
    let index = r#"{"stamp":{"v":3,"analyzer":"fixture"},"index":{"bits":64,"base":5368709120,"entry":null,"rows":[]}}"#;
    [
        r#"meta "created" = 1764000000"#.to_owned(),
        r#"meta "next_image_id" = 5"#.to_owned(),
        r#"meta "revision" = 18"#.to_owned(),
        format!(r#"meta "schema_version" = {SCHEMA_VERSION}"#),
        format!(
            r#"images 1 = ("C:\\fixture\\app.exe", "pe", Some("C:\\fixture\\app.pdb"), {})"#,
            sha(0x11)
        ),
        format!(r#"images 2 = ("C:\\fixture\\dump.dmp", "minidump", None, {})"#, sha(0x22)),
        format!(r#"images 4 = ("C:\\fixture\\dump_folder", "snapshot", Some(""), {})"#, sha(0x44)),
        r#"overlay (1, 4096) = "parse_header""#.to_owned(),
        r#"overlay (2, 8192) = "имя_юникод""#.to_owned(),
        r#"comments (1, 4112) = "comment one""#.to_owned(),
        r#"comments (4, 16) = """#.to_owned(),
        "user_functions (1, 12288) = 1".to_owned(),
        r#"ops 1 = ("rename", 1, 4096, None, "old_name")"#.to_owned(),
        r#"ops 2 = ("rename", 1, 4096, Some("old_name"), "parse_header")"#.to_owned(),
        r#"ops 3 = ("comment", 1, 4112, None, "comment one")"#.to_owned(),
        r#"ops 4 = ("user_func", 1, 12288, None, "1")"#.to_owned(),
        r#"ops 5 = ("rename", 2, 8192, None, "имя_юникод")"#.to_owned(),
        r#"ops 6 = ("comment", 1, 4128, None, "temp")"#.to_owned(),
        r#"ops 7 = ("comment", 1, 4128, Some("temp"), "")"#.to_owned(),
        r#"ops 8 = ("comment", 1, 4144, Some(""), "x")"#.to_owned(),
        r#"ops 9 = ("comment", 1, 4144, Some("x"), "")"#.to_owned(),
        format!("function_index 1 = {index:?}"),
        r#"encoding_policy 2 = "windows-1251""#.to_owned(),
        r#"class_names (1, "00ab") = "CActor""#.to_owned(),
        r#"class_names (4, "") = "Unnamed""#.to_owned(),
        r#"region_policy (1, 20480) = "exclude""#.to_owned(),
        r#"op_origins 1 = ("human", 1000, None, 0)"#.to_owned(),
        r#"op_origins 2 = ("agent:claude", 2000, Some("human"), 1000)"#.to_owned(),
        r#"op_origins 5 = ("agent:codex", 3000, None, 0)"#.to_owned(),
        r#"op_origins 7 = ("human", 4000, Some("human"), 3500)"#.to_owned(),
        r#"op_origins 8 = ("import:sample:0123456789abcdef", 5000, Some(""), 0)"#.to_owned(),
        r#"owners (1, 1, 4096) = ("agent:claude", 2000)"#.to_owned(),
        r#"owners (1, 2, 8192) = ("agent:codex", 3000)"#.to_owned(),
        r#"owners (3, 1, 12288) = ("human", 900)"#.to_owned(),
        r#"listing_marks (1, 4096) = (3595851007, "check")"#.to_owned(),
        r#"listing_marks (2, 8192) = (0, "")"#.to_owned(),
        r#"listing_bookmarks (1, 4096) = (Some(3), "mov eax, 1")"#.to_owned(),
        r#"listing_bookmarks (1, 4112) = (None, "no slot")"#.to_owned(),
    ]
    .into()
}

#[test]
fn the_redb4_fixture_migrates_keeping_every_row_and_a_byte_exact_backup() {
    let path = fixture("fixture.vectre");
    let _g = Guard(vec![path.clone()]);
    let project = Project::open(&path).unwrap();
    let m = project.migration().cloned().expect("an old file migrates");
    assert_eq!(m.from, 6);
    assert_eq!(m.backup, backup_path(&path));
    assert_eq!(std::fs::read(&m.backup).unwrap(), FIXTURE, "the backup is the original");
    drop(project);
    assert_eq!(dump(&path), fixture_rows());
    // Живые строки — родные типы redb 5: старым (Legacy) видом не открываются.
    let db = ReadOnlyDatabase::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    assert!(matches!(txn.open_table(OLD_IMAGES), Err(TableError::TableTypeMismatch(_))));
    assert!(matches!(txn.open_table(OLD_OPS), Err(TableError::TableTypeMismatch(_))));
    assert!(matches!(txn.open_table(OLD_OP_ORIGINS), Err(TableError::TableTypeMismatch(_))));
    let mut tables: Vec<String> = txn.list_tables().unwrap().map(|t| t.name().to_owned()).collect();
    tables.sort();
    assert_eq!(tables.len(), 14, "every table of the schema: {tables:?}");
    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&*path.file_name().unwrap().to_string_lossy()))
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temporary file is left: {leftovers:?}");
}

/// Чтение тоже мигрирует (старые таблицы читает только миграция), и после
/// неё API видит то же, что записала старая сборка.
#[test]
fn a_read_only_open_migrates_and_reads_the_old_knowledge() {
    let path = fixture("read.vectre");
    let _g = Guard(vec![path.clone()]);
    let p = Project::open_read(&path).unwrap();
    assert_eq!(p.migration().map(|m| m.from), Some(6));
    assert!(p.is_read_only());
    let images = p.images().unwrap();
    assert_eq!(images.iter().map(|i| i.id).collect::<Vec<_>>(), vec![1, 2, 4]);
    assert_eq!(images[0].pdb.as_deref(), Some(std::path::Path::new(r"C:\fixture\app.pdb")));
    assert_eq!(images[1].pdb, None);
    assert_eq!(p.name_of(2, 0x2000).unwrap().as_deref(), Some("имя_юникод"));
    assert_eq!(
        p.comments_of_image(1).unwrap().get(&0x1010).map(String::as_str),
        Some("comment one")
    );
    assert_eq!(p.user_functions_of_image(1).unwrap(), vec![0x3000]);
    assert_eq!(p.encoding_policy(2).unwrap().as_deref(), Some("windows-1251"));
    assert_eq!(p.class_names_of_image(1).unwrap().get("00ab").map(String::as_str), Some("CActor"));
    let marks = p.listing_marks_of_image(1).unwrap();
    assert_eq!(marks.bookmarks[&0x1000].slot, Some(3));
    assert_eq!(marks.bookmarks[&0x1010].slot, None);
    let owner = p.owner_of(ItemKind::Name, 1, 0x1000).unwrap().unwrap();
    assert_eq!((owner.origin.as_str(), owner.at_ms), ("agent:claude", 2000));
    let origins = p.origins().unwrap();
    assert_eq!(origins.get("human"), Some(&6), "ops without an origin row are the human's");
    assert_eq!(origins.get("agent:codex"), Some(&1));
    drop(p);
    // Журнал цел: отмена последней правки агента codex возвращает прежнее.
    let p = Project::open(&path).unwrap();
    assert!(p.migration().is_none(), "already migrated");
    let report = p.undo_origin("agent:claude").unwrap();
    assert_eq!(report.reverted, 1);
    assert_eq!(p.name_of(1, 0x1000).unwrap().as_deref(), Some("old_name"));
    let owner = p.owner_of(ItemKind::Name, 1, 0x1000).unwrap().unwrap();
    assert_eq!((owner.origin.as_str(), owner.at_ms), ("human", 1000), "the previous owner");
}

#[test]
fn a_second_open_does_no_migration() {
    let path = fixture("twice.vectre");
    let _g = Guard(vec![path.clone()]);
    drop(Project::open(&path).unwrap());
    let migrated = std::fs::read(&path).unwrap();
    let p = Project::open_read(&path).unwrap();
    assert!(p.migration().is_none());
    drop(p);
    assert_eq!(std::fs::read(&path).unwrap(), migrated, "a read changes no byte");
    assert!(Project::open(&path).unwrap().migration().is_none());
    let mut second = path.file_name().unwrap().to_os_string();
    second.push(".bak2");
    assert!(!path.with_file_name(second).exists(), "no second backup");
}

#[test]
fn a_modern_file_is_left_untouched() {
    let path = tmp("modern.vectre");
    let img = tmp("modern.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img);
    {
        let p = Project::create(&path).unwrap();
        let id = p.add_image(&img, None).unwrap();
        p.rename_function(id, 0x10, "f").unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let p = Project::open_read(&path).unwrap();
    assert!(p.migration().is_none());
    assert_eq!(p.name_of(1, 0x10).unwrap().as_deref(), Some("f"));
    drop(p);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(Project::open(&path).unwrap().migration().is_none());
    assert!(!backup_path(&path).exists());
    assert_eq!(schema_on_disk(&path), SCHEMA_VERSION);
}

#[test]
fn a_newer_schema_is_refused_and_not_migrated() {
    let path = tmp("newer.vectre");
    let _g = Guard(vec![path.clone()]);
    drop(Project::create(&path).unwrap());
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(META).unwrap().insert("schema_version", SCHEMA_VERSION + 1).unwrap();
        txn.commit().unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    for read_only in [true, false] {
        let got = if read_only { Project::open_read(&path) } else { Project::open(&path) };
        let err = got.err().expect("a newer file is refused");
        assert!(matches!(err, Error::NotAVectre(_)), "{err:?}");
        assert!(err.to_string().contains("newer than this VectRE"), "{err}");
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!backup_path(&path).exists(), "nothing to back up: nothing was migrated");
}

/// Чужая копия `.bak` не перезаписывается — миграция берёт `.bak2`; та же
/// копия (оборванная прежде миграция) берётся снова, без второй.
#[test]
fn an_existing_backup_is_never_overwritten() {
    let path = fixture("bak.vectre");
    let bak = backup_path(&path);
    let _g = Guard(vec![path.clone()]);
    std::fs::write(&bak, b"someone else's copy").unwrap();
    let m = Project::open(&path).unwrap().migration().cloned().unwrap();
    let mut bak2 = path.file_name().unwrap().to_os_string();
    bak2.push(".bak2");
    assert_eq!(m.backup, path.with_file_name(bak2));
    assert_eq!(std::fs::read(&m.backup).unwrap(), FIXTURE);
    assert_eq!(std::fs::read(&bak).unwrap(), b"someone else's copy");

    let again = fixture("bak-same.vectre");
    let _g2 = Guard(vec![again.clone()]);
    std::fs::write(backup_path(&again), FIXTURE).unwrap();
    let m = Project::open(&again).unwrap().migration().cloned().unwrap();
    assert_eq!(m.backup, backup_path(&again), "the same copy is taken again");
}

/// Таблица, которой эта сборка не знает, — отказ: её строки потерялись бы.
#[test]
fn an_unknown_table_is_refused_and_the_file_kept() {
    let path = fixture("unknown.vectre");
    let _g = Guard(vec![path.clone()]);
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(TableDefinition::<u64, u64>::new("from_the_future"))
            .unwrap()
            .insert(1, 2)
            .unwrap();
        txn.commit().unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let err = Project::open(&path).err().expect("refused");
    let text = err.to_string();
    assert!(text.contains("from_the_future") && text.contains("unchanged"), "{text}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// Таблица старой схемы не того вида (не redb 4 VectRE) — отказ с её
/// именем, файл цел.
#[test]
fn a_table_in_an_unexpected_form_is_refused() {
    let path = tmp("hybrid.vectre");
    let _g = Guard(vec![path.clone()]);
    write_old(&path, 6, |txn| {
        // Кодировка redb 5 в файле «схемы 6» — такого файла VectRE не писал.
        let sha = [0u8; 32];
        txn.open_table(IMAGES).unwrap().insert(1, ("x", "pe", None, sha.as_slice())).unwrap();
    });
    let before = std::fs::read(&path).unwrap();
    let text = Project::open(&path).err().expect("refused").to_string();
    assert!(text.contains("`images`") && text.contains("schema 6"), "{text}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// В схеме 7 все таблицы есть всегда: нет таблицы — битый файл, а не
/// «пусто» (чтение старых схем ушло в миграцию).
#[test]
fn a_missing_table_of_a_modern_file_is_an_error() {
    let path = tmp("missing-table.vectre");
    let _g = Guard(vec![path.clone()]);
    drop(Project::create(&path).unwrap());
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.delete_table(COMMENTS).unwrap();
        txn.commit().unwrap();
    }
    let p = Project::open_read(&path).unwrap();
    assert!(matches!(p.comments(), Err(Error::NotAVectre(_))));
}
