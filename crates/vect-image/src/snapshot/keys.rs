//! Тождество папки дампа — ключ образа в проекте и в хранилище знаний —
//! считает rdex (`ProcessSnapshot::key`, FACTS 24): SHA-256 над
//! отсортированным списком `(база, размер, SHA-256 файла)` каждого файла,
//! что держит хоть байт памяти снимка, с префиксом версии.
//!
//! **Версия** (`SnapshotKeyVersion`) — та, что выбирает rdex `key()`: `V3`
//! у папки, где память даёт Memory64 (такие папки rdex открывает с FACTS
//! 30), иначе `V2`. Прежний ключ VectRE (`V1`, до F24) не считается и
//! записи под ним не переключаются (решение владельца 2026-11-26: миграции
//! нет). Запись проекта под ним бывает и в схеме 7 (проект пересохранила
//! сборка с миграцией): повторное добавление той же папки в такой проект —
//! отказ (тот же путь, другой ключ), не вторая запись.
//!
//! Манифест v2 несёт `sha256` файлов, но ключ ему не верит: ключ, который
//! не читал байты, не заметил бы подменённый или битый файл.

use std::path::Path;

use rdex::facts::KeyRefusal;

use super::{load, snapshot_folder};
use crate::cancel::Cancel;
use crate::pe::ImageError;

fn key_error(e: KeyRefusal) -> ImageError {
    match e {
        KeyRefusal::Cancelled => ImageError::Cancelled,
        other => ImageError::NotASnapshot(other.to_string()),
    }
}

/// Ключ папки дампа по пути (папка, её манифест — [`snapshot_folder`]):
/// rdex `key()` (V3 у папки с Memory64, иначе V2 — FACTS 30).
///
/// # Errors
/// Путь — не папка дампа, rdex её не открывает (`PE0280`…), файл не
/// читается.
pub fn snapshot_identity(path: &Path) -> Result<[u8; 32], ImageError> {
    let folder = snapshot_folder(path).ok_or_else(|| {
        ImageError::NotASnapshot(format!(
            "{} is not a dump folder (no {})",
            path.display(),
            super::MANIFEST_NAME
        ))
    })?;
    let cancel = Cancel::none();
    let (snap, _) = load(&folder, &cancel)?;
    let key = snap.key(&cancel.read_options()).map_err(key_error)?;
    key.map(|k| k.digest)
        .ok_or_else(|| ImageError::NotASnapshot(format!("{}: no key", folder.display())))
}
