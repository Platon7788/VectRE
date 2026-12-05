//! Сколько файлов лежит в папке дампа. rdex обходит её целиком в поисках ссылок,
//! без отмены и без предела, а манифест может лежать и в корне диска.

use std::path::{Path, PathBuf};

use super::has_manifest;
use crate::cancel::Cancel;
use crate::pe::ImageError;

/// Больше имён папка дампа не держит: манифест лежит не в своей папке.
const MAX_NAMES: usize = 1 << 18;

/// В том, что обойдёт rdex, не больше [`MAX_NAMES`] имён. Ссылки не проходятся,
/// а папке, которую не прочитать, откажет rdex.
pub(super) fn check(folder: &Path, cancel: &Cancel) -> Result<(), ImageError> {
    let mut folders = vec![folder.to_path_buf()];
    if !has_manifest(folder) {
        folders.extend(beside(folder));
    }
    let mut names = 0usize;
    while let Some(at) = folders.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            cancel.check()?;
            names += 1;
            if names > MAX_NAMES {
                let text = format!("{}: more than {MAX_NAMES} files", folder.display());
                return Err(ImageError::NotASnapshot(text));
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                folders.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Папки `X_*` рядом с `X`: без манифеста в `X` rdex ищет среди них готовый
/// снимок.
fn beside(folder: &Path) -> Vec<PathBuf> {
    let (Some(name), Some(parent)) = (folder.file_name(), folder.parent()) else { return vec![] };
    let prefix = format!("{}_", name.to_string_lossy());
    let entries = std::fs::read_dir(parent).into_iter().flatten().flatten();
    entries
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .filter(|e| e.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|e| e.path())
        .collect()
}
