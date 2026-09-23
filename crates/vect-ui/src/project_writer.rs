//! Единственный владелец `.vectre` в процессе UI (UI-C-2, аудит 2026-09-23).
//!
//! redb берёт на файл эксклюзивную блокировку: раньше каждое задание пула
//! (переименование, комментарий, индекс функций, seed'ы, reload overlay)
//! открывало `Project` само, и параллельные задания ловили «database already
//! open» друг от друга и от `vectre-mcp`, а хаб проекта открывал файл на
//! UI-потоке каждый кадр. Теперь все чтения и записи проекта идут через один
//! поток: задания выполняются строго по очереди (порядок записей сохранён),
//! проект держится открытым только пока в очереди есть работа — и не дольше
//! [`HOLD_MAX`] подряд, чтобы другой процесс (MCP) не голодал, — а занятый
//! чужим процессом файл открывается с повтором и растущей паузой до
//! [`LOCK_WAIT`].

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use vect_project::Project;

/// Сколько ждать файл, занятый другим процессом, прежде чем сдаться.
pub const LOCK_WAIT: Duration = Duration::from_secs(5);
/// Дольше этого подряд проект открытым не держим, даже если очередь не
/// пуста: чужой писатель должен успевать между нашими пачками.
pub const HOLD_MAX: Duration = Duration::from_millis(250);

/// Открытый проект на время пачки заданий.
pub struct Session {
    open: Option<(PathBuf, Project)>,
    /// Функция открытия (подменяется в тестах).
    opener: fn(&Path) -> Result<Project, vect_project::Error>,
}

impl Session {
    fn new(opener: fn(&Path) -> Result<Project, vect_project::Error>) -> Self {
        Self { open: None, opener }
    }

    /// Выполнить `f` над проектом `path`: открыть (или взять уже открытый
    /// в этой пачке), на `Locked` повторить с паузой. Ошибка — текстом для
    /// тоста.
    pub fn with<T>(
        &mut self,
        path: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error>,
    ) -> Result<T, String> {
        let project = self.project(path)?;
        f(project).map_err(|e| e.to_string())
    }

    fn project(&mut self, path: &Path) -> Result<&Project, String> {
        if self.open.as_ref().is_some_and(|(p, _)| p != path) {
            self.open = None;
        }
        if self.open.is_none() {
            let project = open_with_retry(path, self.opener, LOCK_WAIT)?;
            self.open = Some((path.to_path_buf(), project));
        }
        match &self.open {
            Some((_, project)) => Ok(project),
            None => Err(format!("{}: project not open", path.display())),
        }
    }

    /// Отпустить файл (конец пачки).
    fn release(&mut self) {
        self.open = None;
    }
}

/// `Project::open` с повтором, пока файл занят другим владельцем.
fn open_with_retry(
    path: &Path,
    opener: fn(&Path) -> Result<Project, vect_project::Error>,
    budget: Duration,
) -> Result<Project, String> {
    let deadline = Instant::now() + budget;
    let mut pause = Duration::from_millis(20);
    loop {
        match opener(path) {
            Ok(project) => return Ok(project),
            Err(err) if err.is_locked() && Instant::now() + pause < deadline => {
                tracing::debug!(path = %path.display(), ?pause, "project is locked — retrying");
                thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(400));
            }
            Err(err) if err.is_locked() => {
                return Err(format!(
                    "{}: занят другим процессом дольше {} с ({err})",
                    path.display(),
                    budget.as_secs()
                ));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

type Task = Box<dyn FnOnce(&mut Session) + Send>;

enum Req {
    Run(Task),
    Stop,
}

/// Поток-владелец проекта. `handle()` раздаёт отправителей; `shutdown`
/// дожидается всего, что уже поставлено в очередь (записи не теряются
/// на выходе — UI-C-11).
pub struct ProjectWriter {
    tx: Sender<Req>,
    thread: Option<thread::JoinHandle<()>>,
}

/// Клонируемый отправитель заданий писателю.
#[derive(Clone)]
pub struct WriterHandle {
    tx: Sender<Req>,
}

impl ProjectWriter {
    pub fn spawn() -> Self {
        Self::spawn_with(Project::open)
    }

    fn spawn_with(opener: fn(&Path) -> Result<Project, vect_project::Error>) -> Self {
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("vect-ui-project-writer".into())
            .spawn(move || run(rx, opener))
            .map_err(|e| tracing::error!(%e, "project writer thread not started"))
            .ok();
        Self { tx, thread }
    }

    pub fn handle(&self) -> WriterHandle {
        WriterHandle { tx: self.tx.clone() }
    }

    /// Дождаться очереди (не дольше `timeout`) и остановить поток. `true` —
    /// всё записано и поток вышел.
    pub fn shutdown(&mut self, timeout: Duration) -> bool {
        let _ = self.tx.send(Req::Stop);
        let Some(thread) = self.thread.take() else {
            return true;
        };
        let deadline = Instant::now() + timeout;
        while !thread.is_finished() {
            if Instant::now() >= deadline {
                tracing::warn!("project writer still busy at shutdown — detached");
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if thread.join().is_err() {
            tracing::warn!("project writer thread ended with a panic");
        }
        true
    }
}

impl Drop for ProjectWriter {
    fn drop(&mut self) {
        let _ = self.tx.send(Req::Stop);
    }
}

impl WriterHandle {
    /// Поставить задание в очередь. `false` — писатель уже остановлен.
    pub fn submit(&self, task: impl FnOnce(&mut Session) + Send + 'static) -> bool {
        self.tx.send(Req::Run(Box::new(task))).is_ok()
    }

    /// Выполнить `f` над проектом `path` и дождаться результата. Только с
    /// рабочих потоков — UI-поток не ждёт диск.
    pub fn call<T: Send + 'static>(
        &self,
        path: PathBuf,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        let queued = self.submit(move |session| {
            let _ = tx.send(session.with(&path, f));
        });
        if !queued {
            return Err("project writer is stopped".into());
        }
        rx.recv().unwrap_or_else(|_| Err("project writer dropped the request".into()))
    }
}

fn run(rx: Receiver<Req>, opener: fn(&Path) -> Result<Project, vect_project::Error>) {
    let mut session = Session::new(opener);
    'outer: while let Ok(req) = rx.recv() {
        let started = Instant::now();
        let mut next = Some(req);
        while let Some(req) = next.take() {
            match req {
                Req::Stop => {
                    session.release();
                    // Stop пришёл после всего, что уже было в очереди, — это
                    // выполнено; остальное (если кто-то прислал позже) — нет.
                    break 'outer;
                }
                Req::Run(task) => {
                    if catch_unwind(AssertUnwindSafe(|| task(&mut session))).is_err() {
                        tracing::error!("project writer task panicked");
                        // Состояние открытого проекта после паники неизвестно.
                        session.release();
                    }
                }
            }
            if started.elapsed() >= HOLD_MAX {
                break;
            }
            next = rx.try_recv().ok();
        }
        session.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn tmp_project(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vect-ui-writer-{tag}-{}-{}.vectre",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        drop(Project::create(&path).expect("create project"));
        path
    }

    #[test]
    fn calls_are_serialized_and_see_each_others_writes() {
        let path = tmp_project("serial");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        // Параллельные вызовы из нескольких потоков — ни одного Locked.
        let threads: Vec<_> = (0..8u64)
            .map(|i| {
                let h = h.clone();
                let path = path.clone();
                thread::spawn(move || {
                    h.call(path, move |p| p.user_functions().map(|m| m.len() + i as usize))
                })
            })
            .collect();
        for t in threads {
            assert!(t.join().expect("thread").is_ok(), "no call fails on the redb lock");
        }
        assert!(writer.shutdown(Duration::from_secs(5)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_file_is_released_between_batches_for_another_process() {
        let path = tmp_project("release");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        h.call(path.clone(), |p| p.images()).expect("read");
        // Писатель отпускает файл сразу после пачки (ответ уходит чуть
        // раньше): «другой процесс» открывает его сам, подождав не больше
        // одного `HOLD_MAX`.
        let other = open_with_retry(&path, Project::open, HOLD_MAX * 4);
        assert!(other.is_ok(), "the writer must not hold the lock while idle");
        drop(other);
        assert!(writer.shutdown(Duration::from_secs(5)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_locked_file_is_retried_until_the_holder_lets_go() {
        let path = tmp_project("locked");
        let holder = Project::open(&path).expect("hold");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            drop(holder);
        });
        let got = h.call(path.clone(), |p| p.images().map(|v| v.len()));
        release.join().expect("release");
        assert_eq!(got, Ok(0), "the call waits for the other holder instead of failing");
        assert!(writer.shutdown(Duration::from_secs(5)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn shutdown_drains_everything_queued_before_it() {
        let path = tmp_project("drain");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        let done = Arc::new(AtomicUsize::new(0));
        for _ in 0..20 {
            let done = Arc::clone(&done);
            let path = path.clone();
            h.submit(move |s| {
                if s.with(&path, |p| p.images()).is_ok() {
                    done.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        assert!(writer.shutdown(Duration::from_secs(10)));
        assert_eq!(done.load(Ordering::Relaxed), 20, "queued writes are not lost at exit");
        assert!(!h.submit(|_| {}), "a stopped writer refuses new work");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_panicking_task_does_not_kill_the_writer() {
        let path = tmp_project("panic");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        h.submit(|_| panic!("boom"));
        assert!(h.call(path.clone(), |p| p.images()).is_ok());
        assert!(writer.shutdown(Duration::from_secs(5)));
        let _ = std::fs::remove_file(&path);
    }
}
