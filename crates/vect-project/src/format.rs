//! Формат файла `.vectre`: эта сборка открывает только схему
//! [`SCHEMA_VERSION`]. Файл другой схемы — старше (прежние сборки) или
//! новее (будущие) — не открывается и не меняется: из него читается только
//! `meta` под общим замком redb, ни байта записи. Старый проект пересоздают,
//! старое хранилище образца очищают (решение владельца 2026-11-26: миграции
//! нет).
//!
//! **Файл, не закрытый чисто** (сбой или убийство писателя — любой сборки)
//! без восстановления redb не читается, а восстановление — запись. Его схема
//! читается из копии: копия рядом с файлом (тот же диск; не вышло — под
//! `TMP`), redb восстанавливает её, из неё читается `meta`, копия
//! удаляется. Сам файл восстанавливается только в схеме [`SCHEMA_VERSION`]
//! ([`Project::open`], [`Project::open_read`]); файл другой схемы остаётся
//! байт в байт тем же. Ответ копии помнится по штампу файла
//! ([`FileMeta`]): списки, что перечитывают его снова, не копируют его
//! каждый раз.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use super::*;

/// Файл `path` — в схеме [`SCHEMA_VERSION`]; старше —
/// [`Error::OldFormat`], новее — [`Error::NewerFormat`]. Файл не меняется:
/// чистый читается под общим замком redb, не закрытый чисто — через
/// восстановленную копию (см. модуль).
///
/// # Errors
/// Другая схема, нет `meta` / `schema_version`, ввод-вывод, замок.
pub fn check_format(path: &Path) -> Result<(), Error> {
    match ReadOnlyDatabase::open(path) {
        Ok(ro) => check_schema(&ro, path),
        Err(DatabaseError::RepairAborted) => check_unclean(path),
        Err(e) => Err(open_error(path, e)),
    }
}

/// Схема файла `path`, не закрытого чисто (redb: `RepairAborted`), — из
/// восстановленной копии; сам файл не меняется (см. модуль).
pub(crate) fn check_unclean(path: &Path) -> Result<(), Error> {
    static REFUSED: Mutex<Option<HashMap<PathBuf, (FileMeta, Format)>>> = Mutex::new(None);
    let stamp = FileMeta::of(path).ok();
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    {
        let seen = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
        if let (Some(stamp), Some((was, format))) = (stamp, seen.as_ref().and_then(|m| m.get(&key)))
            && *was == stamp
        {
            return judge(*format, path);
        }
    }
    let format = probe_copy(path)?;
    let verdict = judge(format, path);
    // Помнится только отказ: файл текущей схемы сейчас восстановят, и его
    // штамп сменится.
    if verdict.is_err()
        && let Some(stamp) = stamp
    {
        let mut seen = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
        let map = seen.get_or_insert_with(HashMap::new);
        if map.len() >= 64 {
            map.clear();
        }
        map.insert(key, (stamp, format));
    }
    verdict
}

/// Копия файла, удаляемая с концом значения.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `meta` файла `path` из его копии, восстановленной redb.
fn probe_copy(path: &Path) -> Result<Format, Error> {
    let copy = scratch_copy(path)?;
    let db = Database::open(&copy.0).map_err(|e| open_error(path, e))?;
    let format = read_format(&db, path);
    drop(db);
    drop(copy);
    format
}

/// Копия `path` под своим именем: рядом с ним (тот же диск), не вышло
/// (каталог только на чтение) — под `TMP`. Копия пишется потоком в новый
/// файл: атрибут «только чтение» исходного файла на неё не переходит.
fn scratch_copy(path: &Path) -> Result<Scratch, Error> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".probe-{}-{n}.tmp", std::process::id()));
    let mut source = std::fs::File::open(path).map_err(Error::Io)?;
    let mut last = None;
    for dir in [path.parent().map(Path::to_path_buf), Some(std::env::temp_dir())] {
        let Some(dir) = dir else { continue };
        let at = dir.join(&name);
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&at) {
            Ok(f) => f,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        let scratch = Scratch(at);
        std::io::Seek::rewind(&mut source).map_err(Error::Io)?;
        std::io::copy(&mut source, &mut file).map_err(Error::Io)?;
        file.sync_all().map_err(Error::Io)?;
        return Ok(scratch);
    }
    Err(Error::Io(last.unwrap_or_else(|| std::io::Error::other("no place for a probe copy"))))
}

/// Ошибка открытия redb: файл прежнего формата самого redb — тоже
/// [`Error::OldFormat`] (хранилище ли это — по пути, `meta` не прочитать).
pub(crate) fn open_error(path: &Path, err: DatabaseError) -> Error {
    match err {
        DatabaseError::UpgradeRequired(v) => Error::OldFormat {
            path: path.display().to_string(),
            found: format!("redb file format {v}"),
            store: samples::is_store_path(path),
        },
        other => Error::from_redb(other).locked_at(path),
    }
}

/// Что сказал `meta` файла: схема и хранилище ли это образца.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Format {
    schema: u64,
    store: bool,
}

fn read_format(db: &impl ReadableDatabase, path: &Path) -> Result<Format, Error> {
    let txn = db.begin_read().map_err(Error::from_redb)?;
    let meta = match txn.open_table(META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => {
            return Err(Error::NotAVectre(format!("{}: missing meta table", path.display())));
        }
        Err(e) => return Err(Error::from_redb(e)),
    };
    let schema = meta
        .get(KEY_SCHEMA)
        .map_err(Error::from_redb)?
        .ok_or_else(|| Error::NotAVectre(format!("{}: missing schema_version", path.display())))?
        .value();
    let flagged =
        meta.get(KEY_SAMPLE_STORE).map_err(Error::from_redb)?.is_some_and(|v| v.value() == 1);
    Ok(Format { schema, store: flagged || samples::is_store_path(path) })
}

fn judge(format: Format, path: &Path) -> Result<(), Error> {
    let Format { schema, store } = format;
    let path = path.display().to_string();
    match schema.cmp(&SCHEMA_VERSION) {
        Ordering::Equal => Ok(()),
        Ordering::Less => Err(Error::OldFormat { path, found: format!("schema {schema}"), store }),
        Ordering::Greater => Err(Error::NewerFormat { path, schema, store }),
    }
}

/// `meta.schema_version` открытой базы — [`SCHEMA_VERSION`] (см.
/// [`check_format`]).
pub(crate) fn check_schema(db: &impl ReadableDatabase, path: &Path) -> Result<(), Error> {
    judge(read_format(db, path)?, path)
}

/// Текст [`Error::OldFormat`]: проект пересоздают, хранилище образца
/// очищают.
pub(crate) fn old_text(path: &str, found: &str, store: bool) -> String {
    if store {
        format!(
            "{path}: the sample's saved analysis uses an older format ({found}); this VectRE \
             needs schema {SCHEMA_VERSION} — clear the saved analysis (hub: the sample → «Clear \
             the saved analysis…») or delete {path}"
        )
    } else {
        format!(
            "{path}: project file uses an older format ({found}); this VectRE needs schema \
             {SCHEMA_VERSION} — recreate the project"
        )
    }
}

/// Текст [`Error::NewerFormat`].
pub(crate) fn newer_text(path: &str, schema: u64, store: bool) -> String {
    if store {
        format!(
            "{path}: the sample's saved analysis is newer than this VectRE understands (schema \
             {schema}; this VectRE needs schema {SCHEMA_VERSION}) — open it with a newer \
             VectRE, or clear the saved analysis (hub: the sample → «Clear the saved analysis…»)"
        )
    } else {
        format!(
            "{path}: project file is newer than this VectRE understands (schema {schema}; this \
             VectRE needs schema {SCHEMA_VERSION}) — open it with a newer VectRE"
        )
    }
}
