//! Системные диалоги выбора файла без блокировки UI-потока (UI-C-23,
//! аудит 2026-09-23).
//!
//! `rfd::FileDialog::pick_file` модален и держит поток, который его
//! открыл: на UI-потоке это значит «ни кадров, ни ответов воркера, ни
//! автоанализа», пока диалог открыт. Здесь диалог открывается на своём
//! потоке; результат ждёт в реестре под ключом места вызова, и кадр,
//! которому он нужен, забирает его через [`take`]. Когда диалог закрыт,
//! поток будит UI (`Context::request_repaint`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, PoisonError};

/// Что спрашивает диалог.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Files,
    Folder,
    Save,
}

enum Slot {
    Open,
    Done(Vec<PathBuf>),
}

fn registry() -> &'static Mutex<HashMap<String, Slot>> {
    static REG: OnceLock<Mutex<HashMap<String, Slot>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Фильтр образов диалогов — умолчание и «Открыть», и «Добавить файлы» хаба
/// (BIN, владелец 2026-10-03: образ, записанный как `.bin`, прятался в
/// хабе). Только видимость в диалоге: образ узнаётся по содержимому (`MZ` /
/// `MDMP`, `vect_project::prepare_image`), а «Все файлы» показывают любой.
pub(crate) const IMAGE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "ocx", "cpl", "drv", "efi", "scr", "mui", "ax", "acm", "ime", "tsp",
    "pyd", "node", "xll", "winmd", "bin", "dmp", "mdmp", "json",
];

/// Подпись фильтра образов. `json` — манифест папки дампа регионов
/// (`dump_manifest.json`, RGN-1): папка открывается через него.
pub(crate) const IMAGE_FILTER: &str = "PE / minidump / dump folder";

/// Подпись фильтра без ограничений.
pub(crate) const ALL_FILES_FILTER: &str = "All files (*)";

/// Диалог «Открыть» с фильтром образов первым (умолчание) и «Все файлы»
/// последним; `extra` — между ними (проект `.vectre` у «Открыть»).
pub(crate) fn image_dialog(start: &std::path::Path, extra: &[(&str, &[&str])]) -> rfd::FileDialog {
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter(IMAGE_FILTER, IMAGE_EXTENSIONS);
    for (name, exts) in extra {
        dialog = dialog.add_filter(*name, exts);
    }
    dialog = dialog.add_filter(ALL_FILES_FILTER, &["*"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog
}

/// Открыть диалог под ключом `key` (место вызова). Пока диалог с этим
/// ключом открыт, повторный вызов ничего не делает.
pub(crate) fn spawn(ctx: &egui::Context, key: &str, kind: Kind, dialog: rfd::FileDialog) {
    {
        let mut reg = registry().lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(reg.get(key), Some(Slot::Open)) {
            return;
        }
        // Тесты: ответ задан заранее — системного окна нет.
        #[cfg(test)]
        if let Some(paths) = preset().lock().unwrap_or_else(PoisonError::into_inner).remove(key) {
            reg.insert(key.to_owned(), Slot::Done(paths));
            ctx.request_repaint();
            return;
        }
        reg.insert(key.to_owned(), Slot::Open);
    }
    let key = key.to_owned();
    let ctx = ctx.clone();
    let spawned = std::thread::Builder::new().name("vect-ui-file-dialog".into()).spawn({
        let key = key.clone();
        move || {
            let picked: Vec<PathBuf> = match kind {
                Kind::File => dialog.pick_file().into_iter().collect(),
                Kind::Files => dialog.pick_files().unwrap_or_default(),
                Kind::Folder => dialog.pick_folder().into_iter().collect(),
                Kind::Save => dialog.save_file().into_iter().collect(),
            };
            registry()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, Slot::Done(picked));
            ctx.request_repaint();
        }
    });
    if let Err(err) = spawned {
        tracing::warn!(%err, "file dialog thread not started");
        registry().lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
    }
}

/// Результат диалога `key`, если он закрыт: выбранные пути (пусто —
/// отмена). `None` — диалога нет или он ещё открыт.
pub(crate) fn take(key: &str) -> Option<Vec<PathBuf>> {
    let mut reg = registry().lock().unwrap_or_else(PoisonError::into_inner);
    if matches!(reg.get(key), Some(Slot::Done(_))) {
        match reg.remove(key) {
            Some(Slot::Done(paths)) => Some(paths),
            _ => None,
        }
    } else {
        None
    }
}

/// Результат-одиночка: первый выбранный путь (отмена — `None` внутри).
pub(crate) fn take_one(key: &str) -> Option<Option<PathBuf>> {
    take(key).map(|paths| paths.into_iter().next())
}

#[cfg(test)]
fn preset() -> &'static Mutex<HashMap<String, Vec<PathBuf>>> {
    static PRESET: OnceLock<Mutex<HashMap<String, Vec<PathBuf>>>> = OnceLock::new();
    PRESET.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Тесты: следующий диалог `key` ответит `paths` сразу, без
/// системного окна (пусто — «Отмена»).
#[cfg(test)]
pub(crate) fn answer_next(key: &str, paths: Vec<PathBuf>) {
    preset().lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_owned(), paths);
}

#[cfg(test)]
pub(crate) fn complete_for_test(key: &str, paths: Vec<PathBuf>) {
    registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.to_owned(), Slot::Done(paths));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_is_taken_once_and_an_open_dialog_is_not_ready() {
        registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("test.open".into(), Slot::Open);
        assert!(take("test.open").is_none(), "still open");
        complete_for_test("test.done", vec![PathBuf::from("a.exe")]);
        assert_eq!(take_one("test.done"), Some(Some(PathBuf::from("a.exe"))));
        assert_eq!(take("test.done"), None, "taken once");
        complete_for_test("test.cancel", Vec::new());
        assert_eq!(take_one("test.cancel"), Some(None), "cancel is a finished dialog");
    }

    /// BIN: оба диалога показывают одни и те же образы, `.bin` среди них.
    #[test]
    fn the_image_filter_lists_every_common_image_extension_once() {
        for ext in
            ["exe", "dll", "sys", "ocx", "cpl", "drv", "efi", "scr", "mui", "bin", "dmp", "mdmp"]
        {
            assert!(IMAGE_EXTENSIONS.contains(&ext), "{ext}");
        }
        let mut sorted = IMAGE_EXTENSIONS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), IMAGE_EXTENSIONS.len(), "no duplicates");
        assert!(IMAGE_EXTENSIONS.iter().all(|e| *e == e.to_ascii_lowercase() && !e.contains('.')));
        assert!(!IMAGE_EXTENSIONS.contains(&"vectre"), "a project is its own filter");
    }
}
