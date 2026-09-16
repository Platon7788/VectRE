//! Проект VectRE — файл `*.vectre` на redb, только входы.
//!
//! Salsa сюда не пишется: CFG/SSA пересчитываются из байтов. Здесь —
//! [`Project::create`] / [`Project::open`] пустого проекта. Образы, overlay
//! имён и undo — следующие задачи стадии D.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Database, ReadableDatabase, TableDefinition};

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const SCHEMA_VERSION: u64 = 1;
const KEY_SCHEMA: &str = "schema_version";
const KEY_CREATED: &str = "created";

/// Почему `.vectre` не открылся или не создался.
///
/// Один вариант: вызывающему нужно знать, что файл не проект, а подробность
/// живёт в тексте. Битый или усечённый файл — ошибка, не паника.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a usable .vectre: {0}")]
    NotAVectre(String),
}

impl Error {
    fn from_redb(err: impl std::fmt::Display) -> Self {
        Self::NotAVectre(err.to_string())
    }
}

/// Открытый проект: exclusive lock на файл, пока значение живо.
pub struct Project {
    /// Держим БД, чтобы файл оставался залоченным до drop; читают задачи 2–4.
    #[allow(dead_code)]
    db: Database,
}

impl Project {
    /// Создать пустой `.vectre` по `path`. Файл уже есть — ошибка, не overwrite.
    pub fn create(path: &Path) -> Result<Self, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| Error::NotAVectre(format!("{}: {e}", path.display())))?;
        match Self::init_empty(file) {
            Ok(project) => Ok(project),
            Err(e) => {
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// Открыть существующий `.vectre`. Усечённый или чужой файл — ошибка.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let db = Database::open(path).map_err(Error::from_redb)?;
        Self::require_schema(db)
    }

    fn init_empty(file: std::fs::File) -> Result<Self, Error> {
        let db = Database::builder().create_file(file).map_err(Error::from_redb)?;
        let created =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let txn = db.begin_write().map_err(Error::from_redb)?;
        {
            let mut meta = txn.open_table(META).map_err(Error::from_redb)?;
            meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(Error::from_redb)?;
            meta.insert(KEY_CREATED, created).map_err(Error::from_redb)?;
        }
        txn.commit().map_err(Error::from_redb)?;
        Ok(Self { db })
    }

    fn require_schema(db: Database) -> Result<Self, Error> {
        {
            let txn = db.begin_read().map_err(Error::from_redb)?;
            let meta = txn.open_table(META).map_err(Error::from_redb)?;
            let version = meta
                .get(KEY_SCHEMA)
                .map_err(Error::from_redb)?
                .ok_or_else(|| Error::NotAVectre("missing schema_version".into()))?
                .value();
            if version != SCHEMA_VERSION {
                return Err(Error::NotAVectre(format!(
                    "schema_version {version}, expected {SCHEMA_VERSION}"
                )));
            }
        }
        Ok(Self { db })
    }
}
