//! `function_index` отдаётся только тому образу, из которого посчитан:
//! тот же sha256, тот же файл на диске, те же seed'ы пользователя.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::{FunctionIndex, FunctionIndexRow, IndexSource, Project};

/// Версия обнаружения в штампе индекса (F10).
const A: &str = "discovery-test";

fn tmp(name: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("vectre-fn-index-{name}-{}-{n}", std::process::id()));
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

fn write_mdmp(path: &Path, tail: &[u8]) {
    let mut bytes = b"MDMP".to_vec();
    bytes.extend_from_slice(tail);
    std::fs::write(path, bytes).unwrap();
}

fn sample_index() -> FunctionIndex {
    FunctionIndex {
        bits: 64,
        base: 0x140000000,
        entry: Some(0x140001000),
        rows: vec![
            FunctionIndexRow { rva: 0x1000, addr: 0x140001000, name: "entry".into() },
            FunctionIndexRow { rva: 0x2000, addr: 0x140002000, name: "foo::bar".into() },
        ],
        facts: "discovery-facts/1:test".into(),
    }
}

#[test]
fn function_index_round_trips() {
    let path = tmp("round.vectre");
    let img = tmp("round.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    let index = sample_index();
    project.set_function_index(id, &index, &source(&img, &[])).unwrap();
    drop(project);

    let project = Project::open(&path).unwrap();
    let got = project.function_index(id, A).unwrap().expect("cached");
    assert_eq!(got, index);
    assert!(project.function_index(99, A).unwrap().is_none());
}

#[test]
fn empty_project_has_no_function_index() {
    let path = tmp("empty.vectre");
    let _g = Guard(vec![path.clone()]);
    let project = Project::create(&path).unwrap();
    assert!(project.function_index(1, A).unwrap().is_none());
}

#[test]
fn setting_an_index_for_an_unknown_image_is_an_error() {
    let path = tmp("unknown.vectre");
    let _g = Guard(vec![path.clone()]);
    let project = Project::create(&path).unwrap();
    assert!(project.set_function_index(7, &sample_index(), &source(&path, &[])).is_err());
}

#[test]
fn a_user_seed_invalidates_the_index_and_undo_does_not_resurrect_it() {
    let path = tmp("seeds.vectre");
    let img = tmp("seeds.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
    assert!(project.function_index(id, A).unwrap().is_some());

    project.add_user_function(id, 0x3000).unwrap();
    assert!(project.function_index(id, A).unwrap().is_none(), "seed added → stale");

    // Индекс, посчитанный уже с seed'ом, живёт, пока seed'ы те же.
    project.set_function_index(id, &sample_index(), &source(&img, &[0x3000])).unwrap();
    assert!(project.function_index(id, A).unwrap().is_some());
    project.undo().unwrap();
    assert!(project.function_index(id, A).unwrap().is_none(), "undo removed the seed → stale");
}

#[test]
fn a_changed_file_on_disk_invalidates_the_index() {
    let path = tmp("changed.vectre");
    let img = tmp("changed.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();

    // Другие байты и другой размер.
    write_mdmp(&img, b"\x01\x02\x03");
    assert!(project.function_index(id, A).unwrap().is_none());
}

#[test]
fn same_bytes_with_a_new_mtime_keep_the_index() {
    let path = tmp("touch.vectre");
    let img = tmp("touch.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &verified(&img)).unwrap();

    std::thread::sleep(std::time::Duration::from_millis(20));
    write_mdmp(&img, b"\0\0");
    assert_eq!(project.function_index(id, A).unwrap(), Some(sample_index()));
}

#[test]
fn a_removed_image_takes_its_index_along() {
    let path = tmp("removed.vectre");
    let img = tmp("removed.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
    project.remove_image(id).unwrap();
    let again = project.add_image(&img, None).unwrap();
    assert_ne!(again, id, "ids are never reused");
    assert!(project.function_index(id, A).unwrap().is_none());
    assert!(project.function_index(again, A).unwrap().is_none());
}

/// Отпечаток файла «при анализе», без проверки содержимого.
fn source(path: &Path, seeds: &[u64]) -> IndexSource {
    IndexSource::capture(path, seeds, A).unwrap()
}

/// Отпечаток, чьё содержимое проверено хешем (как делает UI после сверки
/// контрольной суммы образа).
fn verified(path: &Path) -> IndexSource {
    source(path, &[]).with_content(vect_project::hash_file(path).unwrap())
}

/// RV-D 16: штамп — момент анализа. Файл пересобран, пока вкладка была
/// открыта (после анализа, до сохранения): сохранённый индекс не должен
/// отдаваться для новых байтов.
#[test]
fn a_sample_rebuilt_after_analysis_does_not_serve_the_old_index() {
    let path = tmp("rebuilt.vectre");
    let img = tmp("rebuilt.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    let at_analysis = source(&img, &[]);
    // Пересборка: другие байты, тот же путь.
    std::thread::sleep(std::time::Duration::from_millis(20));
    write_mdmp(&img, b"\x01\x02\x03");
    project.set_function_index(id, &sample_index(), &at_analysis).unwrap();
    assert!(project.function_index(id, A).unwrap().is_none(), "rebuilt sample → stale index");
}

/// Размер/mtime сдвинулись, а содержимое анализа не проверено: файл мог
/// быть пересобран до анализа и возвращён после — только полный пересчёт.
#[test]
fn a_moved_mtime_without_verified_content_is_stale() {
    let path = tmp("unverified.vectre");
    let img = tmp("unverified.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
    assert!(project.function_index(id, A).unwrap().is_some());
    std::thread::sleep(std::time::Duration::from_millis(20));
    write_mdmp(&img, b"\0\0");
    assert!(project.function_index(id, A).unwrap().is_none());
}

/// RV-D 15: хеш файла — без открытого проекта. Кандидат берётся под
/// замком, файл сверяется после его освобождения (другой владелец может
/// открыть проект в это время), подтверждение — снова под замком.
#[test]
fn the_file_is_checked_with_the_project_released() {
    let path = tmp("split.vectre");
    let img = tmp("split.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let id = {
        let project = Project::create(&path).unwrap();
        let id = project.add_image(&img, None).unwrap();
        project.set_function_index(id, &sample_index(), &verified(&img)).unwrap();
        id
    };
    std::thread::sleep(std::time::Duration::from_millis(20));
    write_mdmp(&img, b"\0\0"); // тот же байт в байт, новый mtime — нужен хеш
    let candidate = Project::open_read(&path).unwrap().function_index_candidate(id, A).unwrap();
    let candidate = candidate.expect("stamp matches the record and seeds");
    // Проект отпущен: другой писатель открывает его, пока идёт хеш.
    let other = Project::open(&path).expect("the project is not held during the hash");
    let checked = candidate.check_file(&img).expect("same bytes");
    drop(other);
    let project = Project::open(&path).unwrap();
    assert_eq!(project.confirm_function_index(checked.clone()).unwrap(), Some(sample_index()));

    // Seed появился между шагами — подтверждение отказывает.
    project.add_user_function(id, 0x10).unwrap();
    assert_eq!(project.confirm_function_index(checked).unwrap(), None);
}

/// Индекс, сохранённый со штампом прежней версии (время сохранения, до
/// RV-D), не доверяется: он мог быть снят с пересобранного файла.
#[test]
fn an_index_stamped_at_save_time_by_an_older_build_is_stale() {
    use redb::{Database, TableDefinition};
    const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
    let path = tmp("v1stamp.vectre");
    let img = tmp("v1stamp.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let id = {
        let project = Project::create(&path).unwrap();
        project.add_image(&img, None).unwrap()
    };
    let rec_sha = Project::open_read(&path).unwrap().image(id).unwrap().unwrap().sha256;
    let meta = std::fs::metadata(&img).unwrap();
    let mtime = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
    let sha: String = rec_sha.iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        r#"{{"stamp":{{"sha256":"{sha}","file_len":{},"file_mtime_ns":{},"seeds":"{}"}},"index":{{"bits":64,"base":0,"entry":null,"rows":[]}}}}"#,
        meta.len(),
        mtime.as_nanos(),
        "e3b0c44298fc1c14"
    );
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(FUNCTION_INDEX).unwrap().insert(id, json.as_str()).unwrap();
        txn.commit().unwrap();
    }
    assert!(Project::open(&path).unwrap().function_index(id, A).unwrap().is_none());
}

/// Файл `with` того же размера ставится на место `img` переименованием, и
/// его mtime выставлен тем же: размер и mtime отпечатка совпадают.
fn replace_keeping_size_and_mtime(img: &Path, with: &Path, bytes: &[u8]) {
    let mtime = std::fs::metadata(img).unwrap().modified().unwrap();
    write_mdmp(with, bytes);
    std::fs::File::options().write(true).open(with).unwrap().set_modified(mtime).unwrap();
    std::fs::rename(with, img).unwrap();
    let now = std::fs::metadata(img).unwrap();
    assert_eq!(now.modified().unwrap(), mtime, "the replacement keeps the mtime");
}

/// HASH-1: замена файла переименованием другим файлом того же размера и
/// mtime (распаковка архива, копия с сохранением времени) — другой файл.
/// По размеру и mtime её не видно; видно по идентичности файла на томе.
#[test]
fn a_replacement_by_rename_with_the_same_size_and_mtime_is_stale() {
    let path = tmp("renamed.vectre");
    let img = tmp("renamed.dmp");
    let other = tmp("renamed.new");
    let _g = Guard(vec![path.clone(), img.clone(), other.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
    assert!(project.function_index(id, A).unwrap().is_some());

    replace_keeping_size_and_mtime(&img, &other, b"\x01\x02");
    assert!(project.function_index(id, A).unwrap().is_none(), "another file → stale index");
}

/// Замена теми же байтами при проверенном содержимом: файл другой, хеш тот
/// же — индекс годен (как после копии с новым mtime).
#[test]
fn a_replacement_with_the_same_verified_bytes_keeps_the_index() {
    let path = tmp("samebytes.vectre");
    let img = tmp("samebytes.dmp");
    let other = tmp("samebytes.new");
    let _g = Guard(vec![path.clone(), img.clone(), other.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &verified(&img)).unwrap();

    replace_keeping_size_and_mtime(&img, &other, b"\0\0");
    assert_eq!(project.function_index(id, A).unwrap(), Some(sample_index()));
}

/// Штамп версии 2 без идентичности файла (записан до HASH-1): тот же файл
/// с тем же размером и mtime — индекс годен, пересчитывать не надо.
#[test]
fn a_stamp_without_a_file_id_still_serves_the_same_file() {
    use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
    const FUNCTION_INDEX: TableDefinition<u64, &str> = TableDefinition::new("function_index");
    let path = tmp("noid.vectre");
    let img = tmp("noid.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let id = {
        let project = Project::create(&path).unwrap();
        let id = project.add_image(&img, None).unwrap();
        project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
        id
    };
    // Та же запись, но без поля `file_id` — как её писала сборка до HASH-1.
    let raw = {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_read().unwrap();
        let table = txn.open_table(FUNCTION_INDEX).unwrap();
        table.get(id).unwrap().unwrap().value().to_owned()
    };
    let mut json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let stamp = json["stamp"].as_object_mut().unwrap();
    assert!(stamp.remove("file_id").is_some_and(|v| !v.is_null()), "the new stamp has an id");
    let old = json.to_string();
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(FUNCTION_INDEX).unwrap().insert(id, old.as_str()).unwrap();
        txn.commit().unwrap();
    }
    assert_eq!(Project::open(&path).unwrap().function_index(id, A).unwrap(), Some(sample_index()));
}

/// F10: индекс, посчитанный другой версией обнаружения при тех же байтах и
/// seed'ах, устарел — иначе смена алгоритма discovery принимала бы старый
/// список функций.
#[test]
fn an_index_of_another_analyzer_is_stale() {
    let path = tmp("analyzer.vectre");
    let img = tmp("analyzer.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    write_mdmp(&img, b"\0\0");
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    project.set_function_index(id, &sample_index(), &source(&img, &[])).unwrap();
    assert!(project.function_index(id, A).unwrap().is_some());
    assert!(project.function_index(id, "discovery-next").unwrap().is_none());
    assert!(project.function_index_candidate(id, "").unwrap().is_none());
}
