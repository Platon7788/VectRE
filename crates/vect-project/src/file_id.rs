//! Отпечаток файла на диске: размер, mtime и **идентичность** (HASH-1).
//!
//! Размера и mtime мало: замена файла переименованием (`MoveFileEx` с
//! `REPLACE_EXISTING`, `rename(2)`) другим файлом того же размера, чьё время
//! изменения выставлено тем же (копия с сохранением времени, распаковка
//! архива, `touch -r`), даёт тот же `(len, mtime)`. Идентичность файла на
//! томе при такой замене меняется: это другой файл.
//!
//! - Windows: серийный номер тома и 128-битный FileId
//!   (`GetFileInformationByHandleEx(FileIdInfo)`, ReFS и NTFS); где класса
//!   нет — 64-битный индекс файла (`GetFileInformationByHandle`). Файл
//!   открывается без прав на данные и с полным разделением — открытию
//!   чужого писателя (redb держит `.vectre`) это не мешает.
//! - Unix: `st_dev` и `st_ino`.
//! - Иначе — идентичности нет (`None`), остаются размер и mtime.

use std::path::Path;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

/// Идентичность файла: том и номер файла на нём.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileId {
    /// Серийный номер тома (Windows) или `st_dev` (Unix).
    pub volume: u64,
    /// FileId (128 бит) / индекс файла (64 бита) или `st_ino`.
    pub file: u128,
}

/// Размер, mtime и идентичность файла — дешёвый отпечаток без чтения
/// содержимого.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileMeta {
    pub len: u64,
    pub mtime_ns: Option<u128>,
    /// `None` — система или файловая система идентичности не дала.
    pub id: Option<FileId>,
}

impl FileMeta {
    /// Отпечаток файла `path` (одно открытие без прав на данные).
    ///
    /// # Errors
    /// Нет файла / нет прав.
    pub fn of(path: &Path) -> std::io::Result<Self> {
        let (meta, id) = sys::stat(path)?;
        if meta.is_dir() {
            return Self::of_folder(path, id);
        }
        Ok(Self { len: meta.len(), mtime_ns: mtime_ns(&meta), id })
    }

    /// Папка-образец (папка дампа, RGN-1): правка файла в ней не меняет
    /// mtime каталога, поэтому отпечаток — по её файлам (сумма длин, самый
    /// поздний mtime) и идентичность каталога. Без чтения содержимого.
    fn of_folder(path: &Path, id: Option<FileId>) -> std::io::Result<Self> {
        let (mut len, mut mtime) = (0u64, None::<u128>);
        for entry in std::fs::read_dir(path)? {
            let meta = entry?.metadata()?;
            if meta.is_file() {
                len = len.wrapping_add(meta.len());
                mtime = mtime.max(mtime_ns(&meta));
            }
        }
        Ok(Self { len, mtime_ns: mtime, id })
    }

    /// Тот же файл, что снят в `earlier`: размер и mtime равны, и
    /// идентичность не противоречит. Идентичности у `earlier` нет (штамп до
    /// HASH-1) — сверяются только размер и mtime; у `earlier` есть, а сейчас
    /// не получена — не тот же (доказать нечем).
    #[must_use]
    pub fn same_file_as(&self, earlier: &FileMeta) -> bool {
        self.len == earlier.len
            && self.mtime_ns == earlier.mtime_ns
            && (earlier.id.is_none() || self.id == earlier.id)
    }
}

pub(crate) fn mtime_ns(meta: &std::fs::Metadata) -> Option<u128> {
    meta.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::fs::{Metadata, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;

    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };

    use super::FileId;

    pub(super) fn stat(path: &Path) -> std::io::Result<(Metadata, Option<FileId>)> {
        // Права 0 — только атрибуты: так же открывает `std::fs::metadata`.
        // Полное разделение: ни чужой писатель, ни удаление/переименование
        // не упираются в наш дескриптор.
        let file = OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path);
        let file = match file {
            Ok(f) => f,
            // Открыть не дали (системный файл под эксклюзивом) — размер и
            // mtime из каталога, как это делает `std::fs::metadata`.
            Err(_) => return Ok((std::fs::metadata(path)?, None)),
        };
        let meta = file.metadata()?;
        Ok((meta, file_id(file.as_raw_handle())))
    }

    fn file_id(handle: std::os::windows::io::RawHandle) -> Option<FileId> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: `handle` — открытый дескриптор файла, живущий до конца
        // вызова; буфер — `FILE_ID_INFO` своего размера.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok != 0 {
            return Some(FileId {
                volume: info.VolumeSerialNumber,
                file: u128::from_le_bytes(info.FileId.Identifier),
            });
        }
        // FileIdInfo нет (FAT, старая система): 64-битный индекс.
        let mut by = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` открыт; `by` — `BY_HANDLE_FILE_INFORMATION`.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut by) };
        (ok != 0).then(|| FileId {
            volume: u64::from(by.dwVolumeSerialNumber),
            file: (u128::from(by.nFileIndexHigh) << 32) | u128::from(by.nFileIndexLow),
        })
    }
}

#[cfg(unix)]
mod sys {
    use std::fs::Metadata;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::FileId;

    pub(super) fn stat(path: &Path) -> std::io::Result<(Metadata, Option<FileId>)> {
        let meta = std::fs::metadata(path)?;
        let id = FileId { volume: meta.dev(), file: u128::from(meta.ino()) };
        Ok((meta, Some(id)))
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use std::fs::Metadata;
    use std::path::Path;

    use super::FileId;

    pub(super) fn stat(path: &Path) -> std::io::Result<(Metadata, Option<FileId>)> {
        Ok((std::fs::metadata(path)?, None))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("vectre-file-id-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn one_file_keeps_its_identity_and_a_replacement_gets_another() {
        let (a, b) = (tmp("a"), tmp("b"));
        std::fs::write(&a, b"xy").unwrap();
        let first = FileMeta::of(&a).unwrap();
        assert!(first.id.is_some(), "the temp volume reports file identity");
        assert_eq!(FileMeta::of(&a).unwrap(), first);
        assert!(FileMeta::of(&a).unwrap().same_file_as(&first));

        // Замена переименованием: тот же размер, тот же mtime — другой файл.
        let mtime = std::fs::metadata(&a).unwrap().modified().unwrap();
        std::fs::write(&b, b"zw").unwrap();
        std::fs::File::options().write(true).open(&b).unwrap().set_modified(mtime).unwrap();
        std::fs::rename(&b, &a).unwrap();
        let second = FileMeta::of(&a).unwrap();
        assert_eq!((second.len, second.mtime_ns), (first.len, first.mtime_ns));
        assert_ne!(second.id, first.id);
        assert!(!second.same_file_as(&first));

        // Отпечаток без идентичности (старый штамп) — только размер и mtime.
        assert!(second.same_file_as(&FileMeta { id: None, ..first }));
        let _ = std::fs::remove_file(&a);
    }

    #[test]
    fn a_hard_link_is_the_same_file() {
        let (a, b) = (tmp("link-a"), tmp("link-b"));
        std::fs::write(&a, b"xy").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        assert_eq!(FileMeta::of(&a).unwrap().id, FileMeta::of(&b).unwrap().id);
        let _ = std::fs::remove_file(&a);
        let _ = std::fs::remove_file(&b);
    }

    #[test]
    fn a_missing_file_is_an_error() {
        assert!(FileMeta::of(&tmp("missing")).is_err());
    }
}
