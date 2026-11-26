//! Файл другой схемы (решение владельца 2026-11-26: миграции нет): старый
//! и новый — отказ с понятным текстом, файл байт в байт тот же (и его
//! mtime), рядом и под `TMP` ничего не остаётся; так же — файл, не
//! закрытый чисто (убитый писатель): его схема читается из копии, сам он не
//! восстанавливается. Списки хранилищ видят такой файл как «другой
//! формат», а не падают; хранилище говорит словами хранилища («clear the
//! saved analysis»), не «recreate the project».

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

fn project_with_schema(dir: &Path, schema: u64, unclean: bool) -> PathBuf {
    let path = dir.join("p.vectre");
    let img = dir.join("a.dmp");
    std::fs::write(&img, b"MDMP\x00\x00").unwrap();
    let p = Project::create(&path).unwrap();
    p.add_image(&img, None).unwrap();
    drop(p);
    set_schema(&path, schema, unclean);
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

/// Копии-пробы этого процесса под `TMP` (`<файл>.probe-<pid>-…`).
fn probes_in_tmp() -> Vec<String> {
    let mark = format!(".probe-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(&mark))
        .collect()
}

fn mtime(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path).unwrap().modified().unwrap()
}

/// Каждое открытие — отказ `want`; файл (байты и mtime) и каталог после —
/// как до, проб под `TMP` не осталось. Каждое открытие — у своего файла
/// (той же копии байт): ответ пробы помнится по файлу, и одно открытие не
/// должно прятать другое.
fn refused_untouched(path: &Path, want: impl Fn(&Error) -> bool) -> String {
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
        assert_eq!(std::fs::read(&own).unwrap(), bytes, "the file is byte-identical ({n})");
        assert_eq!(mtime(&own), at, "its mtime is the same ({n})");
        assert_eq!(names_in(dir), names, "nothing is left next to it ({n})");
        if n == 0 {
            text = e.to_string();
        } else {
            std::fs::remove_file(&own).unwrap();
        }
    }
    assert!(probes_in_tmp().is_empty(), "no probe copy left under TMP: {:?}", probes_in_tmp());
    text
}

#[test]
fn an_older_schema_is_refused_with_a_recreate_message_and_left_untouched() {
    let dir = tmp_dir("old");
    let _g = Guard(dir.clone());
    let path = project_with_schema(&dir, SCHEMA_VERSION - 1, false);
    let text = refused_untouched(&path, |e| matches!(e, Error::OldFormat { store: false, .. }));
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
    let path = project_with_schema(&dir, SCHEMA_VERSION + 1, false);
    let text = refused_untouched(&path, |e| matches!(e, Error::NewerFormat { schema: 8, .. }));
    assert!(text.contains("newer than this VectRE understands (schema 8"), "{text}");
    assert!(check_format(&path).unwrap_err().format_note().is_some_and(|n| n.contains("newer")));
}

#[test]
fn the_current_schema_opens() {
    let dir = tmp_dir("current");
    let _g = Guard(dir.clone());
    let path = project_with_schema(&dir, SCHEMA_VERSION, false);
    check_format(&path).unwrap();
    assert_eq!(Project::open_read(&path).unwrap().images().unwrap().len(), 1);
    assert_eq!(Project::open(&path).unwrap().images().unwrap().len(), 1);
}

/// Убитый писатель оставил файл другой схемы не закрытым чисто: схема —
/// из копии, файл не восстанавливается (ни байта, ни mtime), копий нет ни
/// рядом, ни под `TMP`.
#[test]
fn an_unclean_file_of_another_schema_is_refused_without_a_repair() {
    for (schema, tag) in [(SCHEMA_VERSION - 1, "unclean-old"), (SCHEMA_VERSION + 1, "unclean-new")]
    {
        let dir = tmp_dir(tag);
        let _g = Guard(dir.clone());
        let path = project_with_schema(&dir, schema, true);
        let text = refused_untouched(&path, |e| e.format_note().is_some());
        assert!(text.contains(&format!("schema {schema}")), "{text}");
        assert!(text.contains("project file"), "{text}");
        assert!(
            matches!(redb::ReadOnlyDatabase::open(&path), Err(redb::DatabaseError::RepairAborted)),
            "still unclean: not repaired"
        );
    }
}

/// Открытие проекта на чтение или на запись.
type Opener = fn(&Path) -> Result<Project, Error>;

/// Не закрытый чисто файл текущей схемы восстанавливается и открывается,
/// как прежде; копия пробы не остаётся.
#[test]
fn an_unclean_file_of_the_current_schema_is_repaired_and_opens() {
    let opens: [Opener; 2] = [Project::open_read, Project::open];
    for (n, open) in opens.into_iter().enumerate() {
        let dir = tmp_dir(&format!("unclean-current-{n}"));
        let _g = Guard(dir.clone());
        let path = project_with_schema(&dir, SCHEMA_VERSION, true);
        let names = names_in(&dir);
        check_format(&path).unwrap();
        assert_eq!(open(&path).unwrap().images().unwrap().len(), 1);
        assert_eq!(names_in(&dir), names, "no probe copy next to it");
        assert!(redb::ReadOnlyDatabase::open(&path).is_ok(), "repaired in place");
        assert!(probes_in_tmp().is_empty());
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
        drop(samples::ensure(&store, &image).unwrap());
        set_schema(&store, 6, unclean);
        let (bytes, at) = (std::fs::read(&store).unwrap(), mtime(&store));
        assert_eq!(samples::list(&samples_dir), std::slice::from_ref(&store));
        let e = samples::summary(&store).unwrap_err();
        assert_eq!(e.format_note(), Some("old format — clear the saved analysis"), "{e}");
        let e = samples::ensure(&store, &image).err().expect("not rewritten for the new image");
        assert!(matches!(e, Error::OldFormat { store: true, .. }), "{e:?}");
        let text = e.to_string();
        assert!(text.contains("the sample's saved analysis uses an older format"), "{text}");
        assert!(text.contains("clear the saved analysis"), "{text}");
        assert!(!text.contains("recreate the project"), "a store is not a project: {text}");
        assert_eq!(std::fs::read(&store).unwrap(), bytes);
        assert_eq!(mtime(&store), at);
        // «Очистить сохранённый анализ» убирает его, не открывая.
        assert!(samples::remove(&store).unwrap());
        assert!(samples::list(&samples_dir).is_empty());
    }
    assert!(probes_in_tmp().is_empty());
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
