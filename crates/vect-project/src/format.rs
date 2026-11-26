//! Формат файла `.vectre`: эта сборка открывает только схему
//! [`SCHEMA_VERSION`]. Файл другой схемы — старше (прежние сборки) или
//! новее (будущие) — не открывается и не меняется: из него читается только
//! `meta.schema_version` под общим замком redb, ни байта записи. Старый
//! проект пересоздают (решение владельца 2026-11-26: миграции нет).

use std::cmp::Ordering;

use super::*;

/// Файл `path` — в схеме [`SCHEMA_VERSION`]; старше —
/// [`Error::OldFormat`], новее — [`Error::NewerFormat`]. Только чтение
/// (общий замок redb): файл не меняется.
///
/// Файл, не закрытый чисто (сбой писателя), без восстановления не
/// читается — `Ok(())`: его схему проверит открытие, которое его
/// восстанавливает ([`Project::open`], [`Project::open_read`]).
///
/// # Errors
/// Другая схема, нет `meta` / `schema_version`, ввод-вывод, замок.
pub fn check_format(path: &Path) -> Result<(), Error> {
    let ro = match ReadOnlyDatabase::open(path) {
        Ok(db) => db,
        Err(DatabaseError::RepairAborted) => return Ok(()),
        Err(e) => return Err(open_error(path, e)),
    };
    check_schema(&ro, path)
}

/// Ошибка открытия redb: файл прежнего формата самого redb — тоже
/// [`Error::OldFormat`].
pub(crate) fn open_error(path: &Path, err: DatabaseError) -> Error {
    match err {
        DatabaseError::UpgradeRequired(v) => Error::OldFormat {
            path: path.display().to_string(),
            found: format!("redb file format {v}"),
        },
        other => Error::from_redb(other).locked_at(path),
    }
}

/// `meta.schema_version` открытой базы — [`SCHEMA_VERSION`] (см.
/// [`check_format`]).
pub(crate) fn check_schema(db: &impl ReadableDatabase, path: &Path) -> Result<(), Error> {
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
    let path = path.display().to_string();
    match schema.cmp(&SCHEMA_VERSION) {
        Ordering::Equal => Ok(()),
        Ordering::Less => Err(Error::OldFormat { path, found: format!("schema {schema}") }),
        Ordering::Greater => Err(Error::NewerFormat { path, schema }),
    }
}
