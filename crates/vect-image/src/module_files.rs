//! Файлы модулей дампа на этой машине — только по выбору пользователя.
//!
//! Где искать файл модуля, написано в самом дампе, а его мог сделать кто
//! угодно. Поэтому открытие дампа не ищет ничего. Без файлов теряются модули,
//! чьих страниц в дампе нет (`MiniDumpNormal` — все): их код, `.pdata`,
//! экспорты и стеки дальше захваченных байтов.
//!
//! Выбор — на содержимое одного дампа, в этом процессе: другой дамп,
//! сохранённый на то же место, его не получает. Агенту этот выбор недоступен.

use std::collections::HashSet;
use std::fs::File;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rdex::facts::DiskImageOptions;
use sha2::{Digest as _, Sha256};

/// Длина и SHA-256 файла дампа.
type DumpId = (u64, [u8; 32]);

/// Разрешённые дампы.
static ALLOWED: Mutex<Option<HashSet<DumpId>>> = Mutex::new(None);

/// Пользователь разрешил искать файлы модулей дампа, который сейчас лежит в
/// `path`: по путям, записанным в дампе, и в `_NT_SYMBOL_PATH`. Действует со
/// следующего открытия.
///
/// # Errors
/// Файл не читается.
pub fn allow_module_files(path: &Path) -> std::io::Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    allow_module_files_of(len, sha256(&mut file)?);
    Ok(())
}

/// [`allow_module_files`] для дампа, чьи длина и SHA-256 уже известны.
pub fn allow_module_files_of(len: u64, sha256: [u8; 32]) {
    let mut allowed = ALLOWED.lock().unwrap_or_else(PoisonError::into_inner);
    allowed.get_or_insert_default().insert((len, sha256));
}

/// Разрешён ли поиск файлов модулей дампа `path`. Ответ — файл, который никто
/// не изменит, пока он открыт: разрешено то, что прочитано.
pub(crate) fn allowed(path: &Path) -> Option<File> {
    let asked = |len: u64, sha: Option<&[u8; 32]>| {
        let allowed = ALLOWED.lock().unwrap_or_else(PoisonError::into_inner);
        let mut dumps = allowed.iter().flatten();
        dumps.any(|(l, s)| *l == len && sha.is_none_or(|sha| sha == s))
    };
    // Дамп другой длины — другой: хешировать его незачем.
    if !asked(std::fs::metadata(path).ok()?.len(), None) {
        return None;
    }
    let mut options = File::options();
    // `FILE_SHARE_READ`: пока файл открыт, никто в него не пишет.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 1);
    let mut file = options.read(true).open(path).ok()?;
    let len = file.metadata().ok()?.len();
    asked(len, Some(&sha256(&mut file).ok()?)).then_some(file)
}

fn sha256(file: &mut File) -> std::io::Result<[u8; 32]> {
    use std::io::Read as _;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf)? {
            0 => return Ok(hasher.finalize().into()),
            n => hasher.update(&buf[..n]),
        }
    }
}

/// Что rdex ищет на диске: ничего, пока пользователь не разрешил.
pub(crate) fn search(allowed: bool) -> DiskImageOptions {
    if allowed { DiskImageOptions::searching() } else { DiskImageOptions::new() }
}
