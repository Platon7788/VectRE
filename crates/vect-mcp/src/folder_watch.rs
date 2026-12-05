//! Слежка за папкой открытого `.vectre`: `notify`, который не трогает файлы.

use std::ffi::OsStr;

use notify::{Config, EventHandler, EventKindMask, RecommendedWatcher, Watcher as _};

/// Наблюдатель без событий «создан». О таком файле `notify` спросил бы диск,
/// папка ли это, и прошёл бы по ссылке, появившейся рядом с проектом. Запись в
/// новый файл и замену переименованием приносят остальные события.
///
/// # Errors
/// Наблюдатель не поднялся.
pub fn folder_watcher(handler: impl EventHandler) -> notify::Result<RecommendedWatcher> {
    let kinds = EventKindMask::ALL_MODIFY | EventKindMask::REMOVE;
    RecommendedWatcher::new(handler, Config::default().with_event_kinds(kinds))
}

/// Одно имя файла в одной папке.
#[must_use]
pub fn same_name(a: &OsStr, b: &OsStr) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use notify::{Event, EventKind, RecursiveMode};

    use super::*;

    /// О созданном файле `notify` спрашивает диск, прежде чем сообщить о нём.
    #[test]
    fn a_new_file_is_reported_by_its_writes_only() {
        let dir = vect_perf::app_dir::for_tests();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = folder_watcher(move |event: notify::Result<Event>| {
            let _ = tx.send(event.map(|e| e.kind));
        })
        .unwrap();
        watcher.watch(&dir, RecursiveMode::NonRecursive).unwrap();
        std::fs::write(dir.join("p.vectre"), b"new").unwrap();
        let mut seen = Vec::new();
        while let Ok(kind) =
            rx.recv_timeout(Duration::from_secs(if seen.is_empty() { 30 } else { 1 }))
        {
            seen.push(kind.unwrap());
        }
        assert!(seen.iter().any(|kind| matches!(kind, EventKind::Modify(_))), "{seen:?}");
        assert!(!seen.iter().any(EventKind::is_create), "{seen:?}");
        drop(watcher);
        let _ = std::fs::remove_dir_all(dir);
    }
}
