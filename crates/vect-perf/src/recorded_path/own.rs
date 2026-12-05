//! Файлы, которые VectRE держит или ищет рядом с тем, что выбрал пользователь:
//! `x.pdb`, `p.vectre.wait`, замки, временные файлы, манифесты. Их имена
//! VectRE выбирает сам, а папку могли прислать — и положить под таким именем
//! ссылку. Здесь ссылка не проходится никогда, куда бы она ни вела.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::path::Path;

/// Открыть файл `path` с правами `options`. Ссылка под этим именем — отказ.
/// `truncate` не задавать (он стёр бы саму ссылку): [`File::set_len`] после.
///
/// # Errors
/// Как у [`OpenOptions::open`]; под именем ссылка.
pub fn open_own(path: &Path, options: &OpenOptions) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const REPARSE_POINT: u32 = 0x400;

        let file = options.clone().custom_flags(OPEN_REPARSE_POINT).open(path)?;
        let meta = file.metadata()?;
        if meta.is_symlink() {
            return Err(is_a_link(path));
        }
        if meta.file_attributes() & REPARSE_POINT == 0 {
            return Ok(file);
        }
        // Не ссылка, а файл, чьи байты отдаёт фильтр (OneDrive, дедупликация).
        drop(file);
    }
    #[cfg(not(windows))]
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
        return Err(is_a_link(path));
    }
    options.open(path)
}

fn is_a_link(path: &Path) -> io::Error {
    let text = format!("{} is a link, not a file of this folder", path.display());
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// Байты файла `path`; ссылка — отказ.
///
/// # Errors
/// Как у [`open_own`]; чтение.
pub fn read_own(path: &Path) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    open_own(path, OpenOptions::new().read(true))?.read_to_end(&mut out)?;
    Ok(out)
}

/// Текст файла `path`; ссылка — отказ.
///
/// # Errors
/// Как у [`read_own`]; не UTF-8.
pub fn read_own_text(path: &Path) -> io::Result<String> {
    String::from_utf8(read_own(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Файл есть, и это не ссылка.
#[must_use]
pub fn is_own_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

/// Папка есть, и это не ссылка.
#[must_use]
pub fn is_own_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}
