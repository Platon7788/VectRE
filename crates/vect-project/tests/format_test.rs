//! Файл другой схемы (решение владельца 2026-11-26: миграции нет): старый
//! и новый — отказ с понятным текстом, файл байт в байт тот же (и его
//! mtime), рядом ничего не остаётся. Файл, не закрытый чисто (убитый
//! писатель), redb сначала восстанавливает на месте — таблицы те же, — и
//! файл другой схемы после этого — тот же отказ. Списки хранилищ видят
//! такой файл как «другой формат», а не падают; хранилище говорит словами
//! хранилища («clear the saved analysis»), не «recreate the project».

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::{Error, Project, SCHEMA_VERSION, check_format, samples};

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("vect-format-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Файл схемы 7, затем `meta.schema_version = schema` — так выглядит файл
/// другой сборки; `unclean` — и не закрытый чисто (убитый писатель).
fn set_schema(path: &Path, schema: u64, unclean: bool) {
    vect_project::set_schema_for_tests(path, schema, unclean).unwrap();
    let ro = redb::ReadOnlyDatabase::open(path);
    assert_eq!(
        matches!(ro, Err(redb::DatabaseError::RepairAborted)),
        unclean,
        "redb sees the file as left unclean: {unclean}"
    );
}

/// Проект с образом и именем, затем схема `schema`; второе — его таблицы,
/// какими их должен найти любой, кто прочтёт файл ([`tables`]).
fn project_with_schema(dir: &Path, schema: u64, unclean: bool) -> (PathBuf, Tables) {
    let path = dir.join("p.vectre");
    let img = dir.join("a.dmp");
    std::fs::write(&img, b"MDMP\x00\x00").unwrap();
    let p = Project::create(&path).unwrap();
    let id = p.add_image(&img, None).unwrap();
    p.rename_function(id, 0x1000, "kept").unwrap();
    drop(p);
    let then = with_schema(tables(&path), schema);
    set_schema(&path, schema, unclean);
    (path, then)
}

/// Таблицы файла: имя и число строк каждой, всё `meta` и каждая строка
/// (ключ и значение) образов, имён и журнала — значения, которые
/// восстановление redb обязано сохранить.
type Tables = (Vec<(String, u64)>, BTreeMap<String, u64>, Vec<String>);

/// `tables`, какими их оставит запись `meta.schema_version = schema`.
fn with_schema(mut tables: Tables, schema: u64) -> Tables {
    tables.1.insert("schema_version".into(), schema);
    tables
}

/// Строки таблицы `name` с ключом `K` и значением `V` — текстом `Debug`.
fn rows<K: redb::Key + 'static, V: redb::Value + 'static>(
    txn: &redb::ReadTransaction,
    name: &str,
) -> Vec<String>
where
    for<'a> K::SelfType<'a>: std::fmt::Debug,
    for<'a> V::SelfType<'a>: std::fmt::Debug,
{
    use redb::ReadableTable as _;
    let def: redb::TableDefinition<K, V> = redb::TableDefinition::new(name);
    let table = txn.open_table(def).unwrap();
    table
        .iter()
        .unwrap()
        .map(|e| {
            let (k, v) = e.unwrap();
            format!("{name}: {:?} = {:?}", k.value(), v.value())
        })
        .collect()
}

fn tables(path: &Path) -> Tables {
    use redb::TableHandle as _;
    use redb::{ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _};
    let db = redb::ReadOnlyDatabase::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    let mut list: Vec<(String, u64)> = txn
        .list_tables()
        .unwrap()
        .map(|h| {
            let name = h.name().to_owned();
            (name, txn.open_untyped_table(h).unwrap().len().unwrap())
        })
        .collect();
    list.sort();
    let def: redb::TableDefinition<&str, u64> = redb::TableDefinition::new("meta");
    let meta = txn
        .open_table(def)
        .unwrap()
        .iter()
        .unwrap()
        .map(|e| {
            let (k, v) = e.unwrap();
            (k.value().to_owned(), v.value())
        })
        .collect();
    let mut values = rows::<u64, (&str, &str, Option<&str>, &[u8])>(&txn, "images");
    values.extend(rows::<(u64, u64), &str>(&txn, "overlay"));
    values.extend(rows::<u64, (&str, u64, u64, Option<&str>, &str)>(&txn, "ops"));
    (list, meta, values)
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn mtime(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path).unwrap().modified().unwrap()
}

/// Каждое открытие — отказ `want`, каталог после — как до. Каждое
/// открытие — у своего файла (той же копии байт): одно не должно прятать
/// другое. `expect` — `None`: файл чистый, его байты и mtime — те же;
/// `Some` — не закрытый чисто: redb его восстановил, таблицы и значения —
/// `expect` (записанные до убийства писателя), и следующее открытие — тот
/// же отказ.
fn refused(path: &Path, expect: Option<&Tables>, want: impl Fn(&Error) -> bool) -> String {
    let dir = path.parent().unwrap();
    let opens: [fn(&Path) -> Option<Error>; 5] = [
        |p| check_format(p).err(),
        |p| Project::open(p).err(),
        |p| Project::open_read(p).err(),
        |p| vect_project::open_patiently(p, true, vect_project::PEER_WAIT).err(),
        |p| vect_project::open_patiently(p, false, vect_project::PEER_WAIT).err(),
    ];
    let original = std::fs::read(path).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let mut text = String::new();
    for (n, open) in opens.iter().enumerate() {
        let own = if n == 0 { path.to_path_buf() } else { dir.join(format!("{n}-{name}")) };
        if n > 0 {
            std::fs::write(&own, &original).unwrap();
        }
        let (bytes, at, names) = (std::fs::read(&own).unwrap(), mtime(&own), names_in(dir));
        let e = open(&own).expect("refused");
        assert!(want(&e), "{e:?}");
        match expect {
            None => {
                assert_eq!(std::fs::read(&own).unwrap(), bytes, "byte-identical ({n})");
                assert_eq!(mtime(&own), at, "its mtime is the same ({n})");
            }
            Some(then) => {
                assert_eq!(&tables(&own), then, "repaired, values unchanged ({n})");
                let again = open(&own).expect("still refused once repaired");
                assert_eq!(again.to_string(), e.to_string(), "({n})");
            }
        }
        assert_eq!(names_in(dir), names, "nothing is left next to it ({n})");
        if n == 0 {
            text = e.to_string();
        } else {
            std::fs::remove_file(&own).unwrap();
        }
    }
    text
}

#[test]
fn an_older_schema_is_refused_with_a_recreate_message_and_left_untouched() {
    let dir = tmp_dir("old");
    let _g = Guard(dir.clone());
    let (path, _) = project_with_schema(&dir, SCHEMA_VERSION - 1, false);
    let text = refused(&path, None, |e| matches!(e, Error::OldFormat { store: false, .. }));
    assert_eq!(
        text,
        format!(
            "{}: project file uses an older format (schema 6); this VectRE needs schema 7 — \
             recreate the project",
            path.display()
        )
    );
    assert_eq!(check_format(&path).unwrap_err().format_note(), Some("old format — recreate"));
}

#[test]
fn a_newer_schema_is_refused_and_left_untouched() {
    let dir = tmp_dir("new");
    let _g = Guard(dir.clone());
    let (path, _) = project_with_schema(&dir, SCHEMA_VERSION + 1, false);
    let text = refused(&path, None, |e| matches!(e, Error::NewerFormat { schema: 8, .. }));
    assert!(text.contains("newer than this VectRE understands (schema 8"), "{text}");
    assert!(check_format(&path).unwrap_err().format_note().is_some_and(|n| n.contains("newer")));
}

#[test]
fn the_current_schema_opens() {
    let dir = tmp_dir("current");
    let _g = Guard(dir.clone());
    let (path, _) = project_with_schema(&dir, SCHEMA_VERSION, false);
    check_format(&path).unwrap();
    assert_eq!(Project::open_read(&path).unwrap().images().unwrap().len(), 1);
    assert_eq!(Project::open(&path).unwrap().images().unwrap().len(), 1);
}

/// Убитый писатель оставил файл другой схемы не закрытым чисто: redb
/// восстанавливает его на месте (таблицы те же), затем — отказ по схеме;
/// рядом ничего не остаётся.
#[test]
fn an_unclean_file_of_another_schema_is_repaired_then_refused() {
    for (schema, tag) in [(SCHEMA_VERSION - 1, "unclean-old"), (SCHEMA_VERSION + 1, "unclean-new")]
    {
        let dir = tmp_dir(tag);
        let _g = Guard(dir.clone());
        let (path, then) = project_with_schema(&dir, schema, true);
        let text = refused(&path, Some(&then), |e| e.format_note().is_some());
        assert!(text.contains(&format!("schema {schema}")), "{text}");
        assert!(text.contains("project file"), "{text}");
    }
}

/// Открытие проекта на чтение или на запись.
type Opener = fn(&Path) -> Result<Project, Error>;

/// Не закрытый чисто файл текущей схемы восстанавливается на месте и
/// открывается — первым же открытием любого вида.
#[test]
fn an_unclean_file_of_the_current_schema_is_repaired_and_opens() {
    let opens: [Opener; 3] = [Project::open_read, Project::open, |p| {
        check_format(p)?;
        Project::open_read(p)
    }];
    for (n, open) in opens.into_iter().enumerate() {
        let dir = tmp_dir(&format!("unclean-current-{n}"));
        let _g = Guard(dir.clone());
        let (path, then) = project_with_schema(&dir, SCHEMA_VERSION, true);
        let names = names_in(&dir);
        let p = open(&path).unwrap();
        assert_eq!(p.images().unwrap().len(), 1);
        assert_eq!(p.names().unwrap().len(), 1, "the name is kept");
        drop(p);
        assert_eq!(names_in(&dir), names, "nothing next to it");
        assert_eq!(tables(&path), then, "repaired in place, values unchanged");
    }
}

#[test]
fn an_old_sample_store_is_listed_and_noted_not_a_failure_and_removable() {
    let dir = tmp_dir("store");
    let _g = Guard(dir.clone());
    let img = dir.join("s.dmp");
    std::fs::write(&img, b"MDMP\x01\x02").unwrap();
    let image = vect_project::prepare_image(&img, None).unwrap();
    let samples_dir = dir.join("samples");
    let store = samples::store_path(&samples_dir, &image.sha256());
    for unclean in [false, true] {
        let p = samples::ensure(&store, &image).unwrap();
        p.rename_function(p.sample_image_id().unwrap(), 0x1000, "kept").unwrap();
        drop(p);
        let then = with_schema(tables(&store), 6);
        set_schema(&store, 6, unclean);
        // Чистый файл не меняется ни на байт; не закрытый чисто redb
        // восстанавливает первым же чтением (значения — те, что записаны до
        // убийства писателя) — дальше и он не меняется ни на байт.
        let clean = (!unclean).then(|| (std::fs::read(&store).unwrap(), mtime(&store)));
        assert_eq!(samples::list(&samples_dir), std::slice::from_ref(&store));
        let e = samples::summary(&store).unwrap_err();
        assert_eq!(e.format_note(), Some("old format — clear the saved analysis"), "{e}");
        assert_eq!(tables(&store), then, "the values are those written before");
        let first = (std::fs::read(&store).unwrap(), mtime(&store));
        let e = samples::ensure(&store, &image).err().expect("not rewritten for the new image");
        assert!(matches!(e, Error::OldFormat { store: true, .. }), "{e:?}");
        let text = e.to_string();
        assert!(text.contains("the sample's saved analysis uses an older format"), "{text}");
        assert!(text.contains("clear the saved analysis"), "{text}");
        assert!(!text.contains("recreate the project"), "a store is not a project: {text}");
        if let Some((bytes, at)) = &clean {
            assert_eq!(&std::fs::read(&store).unwrap(), bytes);
            assert_eq!(&mtime(&store), at);
        }
        assert_eq!(std::fs::read(&store).unwrap(), first.0, "later reads change no byte");
        assert_eq!(mtime(&store), first.1, "later reads leave its mtime");
        assert_eq!(tables(&store), then, "still the same values, schema 6");
        // «Очистить сохранённый анализ» убирает его, не открывая.
        assert!(samples::remove(&store).unwrap());
        assert!(samples::list(&samples_dir).is_empty());
    }
}

/// Хранилище новее этой сборки — тоже словами хранилища.
#[test]
fn a_newer_sample_store_speaks_of_the_saved_analysis() {
    let dir = tmp_dir("new-store");
    let _g = Guard(dir.clone());
    let img = dir.join("s.dmp");
    std::fs::write(&img, b"MDMP\x01\x03").unwrap();
    let image = vect_project::prepare_image(&img, None).unwrap();
    let store = samples::store_path(&dir.join("samples"), &image.sha256());
    drop(samples::ensure(&store, &image).unwrap());
    set_schema(&store, SCHEMA_VERSION + 1, false);
    let e = Project::open(&store).err().expect("refused");
    assert!(matches!(e, Error::NewerFormat { store: true, .. }), "{e:?}");
    let text = e.to_string();
    assert!(text.contains("saved analysis is newer") && text.contains("clear the saved"), "{text}");
    assert_eq!(e.format_note(), Some("newer format — needs a newer VectRE"));
}
