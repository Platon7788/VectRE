//! Тождество папки дампа — ключ образа в проекте и в хранилище знаний:
//! SHA-256 над отсортированным списком `(база, размер, SHA-256 файла)`
//! каждого отображаемого модуля и региона.
//!
//! Цена — чтение всех файлов (1,2 ГБ у AdenLand); файлы хешируются
//! параллельно (замер — `tests/snapshot_measure.rs`, `docs/files.md`).
//! Манифест v2 несёт `sha256` файлов, но ключ ему не верит: ключ, который
//! не читал байты, не заметил бы подменённый или битый файл.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use super::{diag, snapshot_folder};
use crate::cancel::Cancel;
use crate::pe::ImageError;

/// Префикс хешируемого текста: смена правила ключа — новая версия здесь.
const KEY_VERSION: &[u8] = b"vectre dump folder key v1\n";

/// Ключ папки дампа по пути (папка, её манифест — [`snapshot_folder`]).
///
/// # Errors
/// Путь — не папка дампа, манифест не открывается (`RGN…`), файл не
/// читается.
pub fn snapshot_identity(path: &Path) -> Result<[u8; 32], ImageError> {
    let folder = snapshot_folder(path).ok_or_else(|| {
        ImageError::NotASnapshot(diag::refusal(diag::Code::NoManifest, path.display()))
    })?;
    let opened = super::open(&folder, &Cancel::none())?;
    let mut list: Vec<(u64, u64, PathBuf)> = Vec::new();
    if let Some(info) = opened.meta.snapshot.as_deref() {
        for m in &info.modules {
            list.push((m.base, m.size, folder.join(&m.file)));
        }
        for r in info.regions.iter().filter(|r| r.mapped > 0) {
            if let Some(f) = &r.file {
                list.push((r.base, r.size, folder.join(f)));
            }
        }
    }
    list.sort();
    key_of(&list)
}

/// Ключ списка `(база, размер, файл)`, уже отсортированного.
pub(super) fn key_of(list: &[(u64, u64, PathBuf)]) -> Result<[u8; 32], ImageError> {
    let digests = hash_files(list.iter().map(|(_, _, p)| p.as_path()).collect())?;
    let mut h = Sha256::new();
    h.update(KEY_VERSION);
    for ((base, size, _), digest) in list.iter().zip(&digests) {
        h.update(base.to_le_bytes());
        h.update(size.to_le_bytes());
        h.update(digest);
    }
    Ok(h.finalize().into())
}

/// SHA-256 каждого файла, в порядке `files`, — потоками по числу ядер.
fn hash_files(files: Vec<&Path>) -> Result<Vec<[u8; 32]>, ImageError> {
    let out: Mutex<Vec<Option<std::io::Result<[u8; 32]>>>> =
        Mutex::new((0..files.len()).map(|_| None).collect());
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                let mut buf = vec![0u8; 1 << 20];
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files.get(i) else { break };
                    let r = hash_file(path, &mut buf);
                    if let Ok(mut out) = out.lock() {
                        out[i] = Some(r);
                    }
                }
            });
        }
    });
    let out = out.into_inner().unwrap_or_default();
    files
        .iter()
        .zip(out)
        .map(|(path, r)| match r {
            Some(Ok(d)) => Ok(d),
            Some(Err(e)) => {
                Err(ImageError::NotASnapshot(format!("reading {}: {e}", path.display())))
            }
            None => Err(ImageError::NotASnapshot(format!("{} was not hashed", path.display()))),
        })
        .collect()
}

fn hash_file(path: &Path, buf: &mut [u8]) -> std::io::Result<[u8; 32]> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    loop {
        match f.read(buf) {
            Ok(0) => return Ok(h.finalize().into()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
