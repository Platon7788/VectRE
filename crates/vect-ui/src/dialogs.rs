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

/// Открыть диалог под ключом `key` (место вызова). Пока диалог с этим
/// ключом открыт, повторный вызов ничего не делает.
pub(crate) fn spawn(ctx: &egui::Context, key: &str, kind: Kind, dialog: rfd::FileDialog) {
    {
        let mut reg = registry().lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(reg.get(key), Some(Slot::Open)) {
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
}
