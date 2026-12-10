//! Файлы модулей дампа на этой машине — включены по умолчанию (решение
//! владельца 2026-12-10: что нужно обычному анализу, включено сразу;
//! эксперт выключает сам).
//!
//! Без файлов теряются модули, чьих страниц в дампе нет (`MiniDumpNormal` —
//! все): их код, `.pdata`, экспорты и стеки дальше первого кадра. С файлами
//! rdex (`DiskImageOptions::searching`) ищет образ по пути, записанному в
//! дампе, и в локальных папках `_NT_SYMBOL_PATH`. Ограждения — у rdex и не
//! выключаются: путь только с буквой диска (UNC — отказ `PE0077`,
//! `any_recorded_path` не включается), файл принимается, только если это
//! тот самый модуль (`TimeDateStamp`, `SizeOfImage`, `RSDS`), иначе —
//! захваченные байты, как без файлов. Только чтение; ничего не пишется.
//!
//! Выключатель — [`set_module_files`]: настройка GUI «офлайн», флаг
//! `--no-module-files` у `vectre` и `vectre-mcp`. Действует со следующего
//! открытия дампа.

use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rdex::facts::DiskImageOptions;

/// Искать ли файлы модулей дампов. По умолчанию — да.
static ON: AtomicBool = AtomicBool::new(true);

/// Включить или выключить поиск файлов модулей дампов (со следующего
/// открытия).
pub fn set_module_files(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

/// Ищутся ли файлы модулей дампов.
#[must_use]
pub fn module_files() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Держатель дампа `path` на время разбора, если файлы модулей ищутся:
/// `FILE_SHARE_READ` — пока он открыт, никто в дамп не пишет, и rdex читает
/// тот самый файл. `None` — выключено или файл не открыть.
pub(crate) fn allowed(path: &Path) -> Option<File> {
    if !module_files() {
        return None;
    }
    let mut options = File::options();
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 1);
    options.read(true).open(path).ok()
}

/// Что rdex ищет на диске.
pub(crate) fn search(on: bool) -> DiskImageOptions {
    if on { DiskImageOptions::searching() } else { DiskImageOptions::new() }
}

/// Код rdex «PDB не найден» (`pdb-not-found`): фасад `rdex::facts` его не
/// выставляет, а строка кода — часть стабильного каталога диагностик.
const PDB_NOT_FOUND: &str = "PE0378";

/// PDB этого образа из мест rdex (`find_pdb`, FACTS 55): путь, записанный
/// в `RSDS` (только с буквой диска; UNC — заметка `PE0077`), затем
/// хранилище VectRE (`vect_perf::locations::symbols_dir`) и локальные
/// хранилища `_NT_SYMBOL_PATH` (`<имя>\<GUID><age>\<имя>`).
/// Тот же выключатель, что у файлов модулей: офлайн — ничего не ищется.
///
/// Ответ — путь найденного файла и строки диагностики о том, что нашлось и
/// не подошло (чужая сборка) или не прочлось; «не найден» строкой не
/// считается — у образцов PDB почти никогда нет. Тождество (GUID, age) rdex
/// уже сверил; вызывающий сверяет байты ещё раз, когда их прочтёт.
pub fn find_pdb(key: &rdex::facts::PdbInfo) -> (Option<std::path::PathBuf>, Vec<String>) {
    if !module_files() {
        return (None, Vec::new());
    }
    let mut options = search(true);
    // Наше хранилище (SYM-1: сюда кладутся скачанные PDB) — первым.
    if let Some(dir) = vect_perf::locations::symbols_dir().map(|l| l.path)
        && dir.is_dir()
    {
        options = options.store(dir);
    }
    match options.find_pdb_with_diagnostics(key) {
        Ok((found, diagnostics)) => (
            found.map(|f| f.path),
            // Нет PDB — обычное дело (у образцов почти всегда): не строка
            // диагностики. Видно то, что нашлось и не подошло, и сбои.
            diagnostics
                .iter()
                .filter(|d| d.code != PDB_NOT_FOUND)
                .map(|d| format!("PDB search: {d}"))
                .collect(),
        ),
        Err(e) => (None, vec![format!("PDB search: {e}")]),
    }
}
