//! Формат файла `.vectre`: эта сборка открывает только схему
//! [`SCHEMA_VERSION`]. Файл другой схемы — старше (прежние сборки) или
//! новее (будущие) — не открывается и не меняется: из чистого файла
//! читается только `meta` под общим замком redb, ни байта записи (не
//! закрытый чисто — ниже). Старый проект пересоздают,
//! старое хранилище образца очищают (решение владельца 2026-11-26: миграции
//! нет).
//!
//! **Файл, не закрытый чисто** (сбой или убийство писателя — любой сборки)
//! без восстановления redb не читается (`RepairAborted`). redb
//! восстанавливает его на месте — открытием на запись, ни содержимого, ни
//! таблиц не меняя, — и только потом читается его схема: файл другой схемы
//! после этого — тот же отказ. Так — на каждом пути (открытие на запись и на
//! чтение, списки, удаление в хабе). Другой процесс восстанавливает тот же
//! файл в это же время — [`Error::Locked`]: [`open_patiently`] подождёт.
//!
//! [`open_patiently`]: crate::open_patiently

use std::cmp::Ordering;

use super::*;

/// Файл `path` — в схеме [`SCHEMA_VERSION`]; старше —
/// [`Error::OldFormat`], новее — [`Error::NewerFormat`]. Чистый файл
/// читается под общим замком redb и не меняется; не закрытый чисто сначала
/// восстанавливает redb (см. модуль).
///
/// # Errors
/// Другая схема, нет `meta` / `schema_version`, ввод-вывод, замок.
pub fn check_format(path: &Path) -> Result<(), Error> {
    match ReadOnlyDatabase::open(path) {
        Ok(ro) => check_schema(&ro, path),
        Err(DatabaseError::RepairAborted) => check_schema(&repaired(path)?, path),
        Err(e) => Err(open_error(path, e)),
    }
}

/// Файл `path`, не закрытый чисто: redb восстанавливает его на месте
/// (открытие на запись; таблицы не меняются), затем он открывается на
/// чтение. Его держит другой — [`Error::Locked`].
pub(crate) fn repaired(path: &Path) -> Result<ReadOnlyDatabase, Error> {
    drop(Database::open(path).map_err(|e| open_error(path, e))?);
    ReadOnlyDatabase::open(path).map_err(|e| open_error(path, e))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Другой открыл файл на запись, пока этот восстанавливал бы его
    /// (`RepairAborted` у обоих): [`Error::Locked`] — [`crate::open_patiently`]
    /// ждёт, а не отказывает.
    #[test]
    fn a_repair_under_another_opener_is_locked() {
        let dir = std::env::temp_dir().join(format!("vect-format-locked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("held.vectre");
        drop(Project::create(&path).unwrap());
        let held = Project::open(&path).unwrap();
        let e = repaired(&path).err().expect("held by the other opener");
        assert!(e.is_locked(), "{e:?}");
        drop(held);
        assert!(repaired(&path).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
