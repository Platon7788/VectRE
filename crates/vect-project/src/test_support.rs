//! Тесты (этого крейта и хостов): файл `.vectre` другой сборки — другой
//! схемы и, если надо, не закрытый чисто (убитый писатель). В работе
//! VectRE не зовётся.

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::sync::{Mutex, PoisonError};

use redb::{BackendError, StorageBackend};

use super::*;

/// Файл без байтовых замков redb: пока база открыта, его байты можно
/// снять (снимок — то, что нашёл бы на диске следующий процесс после
/// убийства писателя). Без замков redb работает только в
/// `ExclusiveWriter` — по умолчанию.
#[derive(Debug)]
struct Unlocked(Mutex<std::fs::File>);

impl Unlocked {
    fn file(&self) -> std::sync::MutexGuard<'_, std::fs::File> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StorageBackend for Unlocked {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(self.file().metadata()?.len())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let mut file = self.file();
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(out)?;
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        Ok(self.file().set_len(len)?)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(self.file().sync_data()?)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        let mut file = self.file();
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        Ok(())
    }
}

/// Записать `meta.schema_version = schema` в файл `path` — так выглядит
/// файл другой сборки. `unclean` — файл остаётся таким, каким его оставил
/// бы писатель, убитый сразу после этой записи (байты сняты, пока база
/// открыта): redb без восстановления его не читает (`RepairAborted`).
///
/// # Errors
/// Ошибка redb или ввода-вывода.
#[doc(hidden)]
pub fn set_schema_for_tests(path: &Path, schema: u64, unclean: bool) -> Result<(), Error> {
    let file = OpenOptions::new().read(true).write(true).open(path).map_err(Error::Io)?;
    let backend = Unlocked(Mutex::new(file));
    let db = Database::builder().create_with_backend(backend).map_err(|e| open_error(path, e))?;
    let txn = db.begin_write().map_err(Error::from_redb)?;
    txn.open_table(META)
        .map_err(Error::from_redb)?
        .insert(KEY_SCHEMA, schema)
        .map_err(Error::from_redb)?;
    txn.commit().map_err(Error::from_redb)?;
    let crashed = if unclean { Some(std::fs::read(path).map_err(Error::Io)?) } else { None };
    drop(db);
    if let Some(bytes) = crashed {
        std::fs::write(path, bytes).map_err(Error::Io)?;
    }
    Ok(())
}
