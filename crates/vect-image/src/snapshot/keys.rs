//! Тождество папки дампа — ключ образа в проекте и в хранилище знаний —
//! считает rdex (`ProcessSnapshot::key`, FACTS 24): SHA-256 над
//! отсортированным списком `(база, размер, SHA-256 файла)` каждого файла,
//! что держит хоть байт памяти снимка, с префиксом версии.
//!
//! **Версии** (`SnapshotKeyVersion`): ключ — тот, что выбирает rdex
//! `key()`: `V3` у папки, где память даёт Memory64 (такие папки rdex
//! открывает с FACTS 30 — прежде они не открывались, и хранилищ под иным
//! ключом у них нет), иначе `V2`; `V1` — наш прежний
//! (182338d7, префикс `vectre dump folder key v1\n`, состав — модули и
//! регионы, которые отображал наш план), байт в байт на всех 21 папке
//! корпуса rdex. `V1` нужен ровно для одного: найти хранилище образца или
//! запись проекта, записанные до F24, и перенести их под `V2`
//! (`vect_project`, migrate-on-miss). Обе версии читают каждый файл
//! целиком; дайджесты файлов у снимка общие — вторая версия файлов заново
//! не читает.
//!
//! Манифест v2 несёт `sha256` файлов, но ключ ему не верит: ключ, который
//! не читал байты, не заметил бы подменённый или битый файл.

use std::path::Path;

use rdex::facts::{KeyRefusal, ProcessSnapshot, SnapshotKeyVersion};

use super::{load, snapshot_folder};
use crate::cancel::Cancel;
use crate::pe::ImageError;

/// Ключи папки дампа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotKeys {
    /// Ключ (`V2`, у папки с Memory64 — `V3`).
    pub key: [u8; 32],
    /// Ключ до F24 (`V1`); `None` — наш прежний план эту папку не открывал
    /// (`KeyRefusal::NoLegacyKey`), записей под ним быть не может.
    pub legacy: Option<[u8; 32]>,
}

fn key_error(e: KeyRefusal) -> ImageError {
    match e {
        KeyRefusal::Cancelled => ImageError::Cancelled,
        other => ImageError::NotASnapshot(other.to_string()),
    }
}

/// Ключ снимка `snap`: `None` — нынешний (rdex `key()` выбирает версию
/// сам: V3 у папки с Memory64, иначе V2 — FACTS 30), `Some(v)` — версии
/// `v` (V1 — только для переноса хранилищ).
fn key_of(
    snap: &ProcessSnapshot,
    version: Option<SnapshotKeyVersion>,
    cancel: &Cancel,
) -> Result<Option<[u8; 32]>, KeyRefusal> {
    let options = cancel.read_options();
    let key = match version {
        None => snap.key(&options)?,
        Some(v) => snap.key_with(v, &options)?,
    };
    Ok(key.map(|k| k.digest))
}

/// Оба ключа папки дампа по пути (папка, её манифест — [`snapshot_folder`]).
///
/// # Errors
/// Путь — не папка дампа, rdex её не открывает (`PE0280`…), файл не
/// читается.
pub fn snapshot_keys(path: &Path) -> Result<SnapshotKeys, ImageError> {
    let folder = snapshot_folder(path).ok_or_else(|| {
        ImageError::NotASnapshot(format!(
            "{} is not a dump folder (no {})",
            path.display(),
            super::MANIFEST_NAME
        ))
    })?;
    let cancel = Cancel::none();
    let (snap, _) = load(&folder, &cancel)?;
    let key = key_of(&snap, None, &cancel)
        .map_err(key_error)?
        .ok_or_else(|| ImageError::NotASnapshot(format!("{}: no key", folder.display())))?;
    let legacy = match key_of(&snap, Some(SnapshotKeyVersion::V1), &cancel) {
        Ok(k) => k,
        Err(KeyRefusal::NoLegacyKey { .. }) => None,
        Err(e) => return Err(key_error(e)),
    };
    Ok(SnapshotKeys { key, legacy })
}

/// Ключ папки дампа ([`SnapshotKeys::key`]).
///
/// # Errors
/// Как у [`snapshot_keys`].
pub fn snapshot_identity(path: &Path) -> Result<[u8; 32], ImageError> {
    snapshot_keys(path).map(|k| k.key)
}
