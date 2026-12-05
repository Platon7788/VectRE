//! Поток записи экспорта: куски из канала → `<путь>.part` → `<путь>`.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};

use super::CHANNEL_CHUNKS;

/// Что пишет поток.
enum Msg {
    Chunk(Vec<u8>),
    /// Всё отдано: дописать, закрыть, переименовать.
    Finish,
}

/// Итог потока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Outcome {
    Written {
        bytes: u64,
    },
    Failed(String),
    /// Прервано хозяином (отмена, смена данных): `.part` удалён.
    Aborted,
}

/// Хозяйская сторона потока записи.
pub(super) struct Writer {
    tx: Option<SyncSender<Msg>>,
    slot: Arc<Mutex<Option<Outcome>>>,
}

/// Путь временного файла рядом с целью.
pub(super) fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(".part");
    path.with_file_name(name)
}

impl Writer {
    /// Создать `<path>.part` (ошибка — сразу) и поток записи. `wake` —
    /// разбудить UI, когда итог готов.
    pub(super) fn spawn(path: &Path, wake: Arc<dyn Fn() + Send + Sync>) -> std::io::Result<Self> {
        let part = part_path(path);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        let file = vect_perf::recorded_path::open_own(&part, &options)?;
        file.set_len(0)?;
        let (tx, rx) = sync_channel(CHANNEL_CHUNKS);
        let slot = Arc::new(Mutex::new(None));
        let thread_slot = Arc::clone(&slot);
        let target = path.to_path_buf();
        let spawned = std::thread::Builder::new().name("vect-ui-export".into()).spawn(move || {
            let outcome = run(rx, file, &part, &target);
            *thread_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
            wake();
        });
        if let Err(e) = spawned {
            let _ = std::fs::remove_file(part_path(path));
            return Err(e);
        }
        Ok(Self { tx: Some(tx), slot })
    }

    /// Отдать кусок; канал полон — кусок обратно (кадр подождёт).
    pub(super) fn try_send(&mut self, chunk: Vec<u8>) -> Result<(), Vec<u8>> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        match tx.try_send(Msg::Chunk(chunk)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(Msg::Chunk(c))) => Err(c),
            // Поток уже вышел (ошибка записи): итог в слоте, кусок не нужен.
            Err(_) => Ok(()),
        }
    }

    /// Всё отдано: поток дописывает и переименовывает. `false` — канал
    /// полон (UI-поток не ждёт диск), повторить на следующем кадре.
    pub(super) fn try_finish(&mut self) -> bool {
        let Some(tx) = &self.tx else {
            return true;
        };
        match tx.try_send(Msg::Finish) {
            Err(TrySendError::Full(_)) => false,
            // Отправлено или поток уже вышел (итог в слоте).
            _ => {
                self.tx = None;
                true
            }
        }
    }

    /// Прервать: поток видит закрытый канал без `Finish` и удаляет `.part`.
    pub(super) fn abort(&mut self) {
        self.tx = None;
    }

    /// Ошибка записи, если поток уже вышел с ней.
    pub(super) fn peek_failure(&self) -> Option<Outcome> {
        match &*self.slot.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(o @ Outcome::Failed(_)) => Some(o.clone()),
            _ => None,
        }
    }

    /// Итог, если поток вышел.
    pub(super) fn poll(&mut self) -> Option<Outcome> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // Без `Finish` поток удалит `.part` сам.
        self.tx = None;
    }
}

fn run(rx: Receiver<Msg>, file: File, part: &Path, target: &Path) -> Outcome {
    let mut out = BufWriter::with_capacity(1 << 20, file);
    let mut bytes = 0u64;
    let fail = |e: std::io::Error, part: &Path| {
        let _ = std::fs::remove_file(part);
        Outcome::Failed(e.to_string())
    };
    loop {
        match rx.recv() {
            Ok(Msg::Chunk(c)) => {
                if let Err(e) = out.write_all(&c) {
                    drop(out);
                    return fail(e, part);
                }
                bytes += c.len() as u64;
            }
            Ok(Msg::Finish) => {
                let file = match out.into_inner() {
                    Ok(f) => f,
                    Err(e) => return fail(e.into_error(), part),
                };
                if let Err(e) = file.sync_all() {
                    drop(file);
                    return fail(e, part);
                }
                drop(file);
                return match std::fs::rename(part, target) {
                    Ok(()) => Outcome::Written { bytes },
                    Err(e) => fail(e, part),
                };
            }
            Err(_) => {
                drop(out);
                let _ = std::fs::remove_file(part);
                return Outcome::Aborted;
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Экспорт в присланную папку: имя временного файла заняла ссылка.
    #[test]
    fn a_part_file_that_is_a_link_is_not_written_through() {
        let dir = vect_perf::app_dir::for_tests();
        let (target, victim) = (dir.join("t.tsv"), dir.join("victim.txt"));
        std::fs::write(&victim, "theirs").unwrap();
        if crate::odd_link::odd_link(&victim, &part_path(&target)) {
            assert!(Writer::spawn(&target, Arc::new(|| {})).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "theirs");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
