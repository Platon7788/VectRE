//! Файл другой схемы (решение владельца 2026-11-26: миграции нет): старый
//! и новый — отказ с понятным текстом, файл байт в байт тот же, рядом
//! ничего не появляется; списки хранилищ видят такой файл как «старый
//! формат», а не падают.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, TableDefinition};
use vect_project::{Error, Project, SCHEMA_VERSION, check_format, samples};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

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

/// Файл схемы 7, затем `meta.schema_version = schema` (redb 5, чисто
/// закрыт) — так выглядит файл другой сборки.
fn set_schema(path: &Path, schema: u64) {
    let db = Database::open(path).unwrap();
    let txn = db.begin_write().unwrap();
    txn.open_table(META).unwrap().insert("schema_version", schema).unwrap();
    txn.commit().unwrap();
}

fn project_with_schema(dir: &Path, schema: u64) -> PathBuf {
    let path = dir.join("p.vectre");
    let img = dir.join("a.dmp");
    std::fs::write(&img, b"MDMP\x00\x00").unwrap();
    let p = Project::create(&path).unwrap();
    p.add_image(&img, None).unwrap();
    drop(p);
    set_schema(&path, schema);
    path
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

/// Каждое открытие — отказ `want`; файл и каталог после — как до.
fn refused_untouched(path: &Path, want: impl Fn(&Error) -> bool) -> String {
    let dir = path.parent().unwrap();
    let (bytes, names) = (std::fs::read(path).unwrap(), names_in(dir));
    let mut text = String::new();
    for got in [
        check_format(path).err(),
        Project::open(path).err(),
        Project::open_read(path).err(),
        vect_project::open_patiently(path, true, vect_project::PEER_WAIT).err(),
        vect_project::open_patiently(path, false, vect_project::PEER_WAIT).err(),
    ] {
        let e = got.expect("refused");
        assert!(want(&e), "{e:?}");
        text = e.to_string();
    }
    assert_eq!(std::fs::read(path).unwrap(), bytes, "the file is byte-identical");
    assert_eq!(names_in(dir), names, "nothing appears next to it");
    text
}

#[test]
fn an_older_schema_is_refused_with_a_recreate_message_and_left_untouched() {
    let dir = tmp_dir("old");
    let _g = Guard(dir.clone());
    let path = project_with_schema(&dir, SCHEMA_VERSION - 1);
    let text = refused_untouched(&path, |e| matches!(e, Error::OldFormat { .. }));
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
    let path = project_with_schema(&dir, SCHEMA_VERSION + 1);
    let text = refused_untouched(&path, |e| matches!(e, Error::NewerFormat { schema: 8, .. }));
    assert!(text.contains("newer than this VectRE understands (schema 8"), "{text}");
    assert!(check_format(&path).unwrap_err().format_note().is_some_and(|n| n.contains("newer")));
}

#[test]
fn the_current_schema_opens() {
    let dir = tmp_dir("current");
    let _g = Guard(dir.clone());
    let path = project_with_schema(&dir, SCHEMA_VERSION);
    check_format(&path).unwrap();
    assert_eq!(Project::open_read(&path).unwrap().images().unwrap().len(), 1);
    assert_eq!(Project::open(&path).unwrap().images().unwrap().len(), 1);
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
    drop(samples::ensure(&store, &image).unwrap());
    set_schema(&store, 6);
    let bytes = std::fs::read(&store).unwrap();
    assert_eq!(samples::list(&samples_dir), std::slice::from_ref(&store));
    let e = samples::summary(&store).unwrap_err();
    assert_eq!(e.format_note(), Some("old format — recreate"), "{e}");
    assert!(samples::ensure(&store, &image).is_err(), "not rewritten for the new image");
    assert_eq!(std::fs::read(&store).unwrap(), bytes);
    // «Очистить сохранённый анализ» убирает его, не открывая.
    assert!(samples::remove(&store).unwrap());
    assert!(samples::list(&samples_dir).is_empty());
}
