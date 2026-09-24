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
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use vect_project::Project;

/// Сколько ждать файл, занятый другим процессом, прежде чем сдаться.
pub const LOCK_WAIT: Duration = Duration::from_secs(5);
/// Дольше этого подряд проект открытым не держим, даже если очередь не
/// пуста: чужой писатель должен успевать между нашими пачками.
pub const HOLD_MAX: Duration = Duration::from_millis(250);

/// Отпечаток файла проекта после нашей пачки: размер и время изменения.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    path: PathBuf,
    len: u64,
    modified: std::time::SystemTime,
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(Stamp { path: path.to_path_buf(), len: meta.len(), modified: meta.modified().ok()? })
}

/// UI-C-9 (аудит 2026-09-23): отпечаток файла после нашей последней
/// пачки. Watcher `.vectre` срабатывает и на наши собственные записи;
/// если файл на диске ровно такой, каким его оставила наша пачка, —
/// это наше эхо, перечитывать нечего. Если между нашими пачками файл
/// менял кто-то ещё, отпечаток сбрасывается, и следующее событие
/// watcher'а честно перечитает проект.
type OwnStamp = Arc<Mutex<Option<Stamp>>>;

/// Открытый проект на время пачки заданий.
pub struct Session {
    open: Option<(PathBuf, Project)>,
    /// Функция открытия (подменяется в тестах).
    opener: fn(&Path) -> Result<Project, vect_project::Error>,
    own: OwnStamp,
    /// Файл изменил кто-то другой после нашей прошлой пачки.
    foreign_change: bool,
    /// Пачка перечитала проект целиком (открытие, reload) — чужие правки
    /// до неё теперь известны UI.
    synced: bool,
}

impl Session {
    fn new(opener: fn(&Path) -> Result<Project, vect_project::Error>, own: OwnStamp) -> Self {
        Self { open: None, opener, own, foreign_change: false, synced: false }
    }

    /// Задание перечитало проект для UI (открытие, reload overlay): чужие
    /// правки до этого момента учтены — отпечаток после пачки снова «наш».
    pub fn mark_synced(&mut self) {
        self.synced = true;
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
            let before = stamp_of(path);
            let own = self.own.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if own.is_none() || before != own {
                self.foreign_change = true;
            }
            let project = open_with_retry(path, self.opener, LOCK_WAIT)?;
            self.open = Some((path.to_path_buf(), project));
        }
        match &self.open {
            Some((_, project)) => Ok(project),
            None => Err(format!("{}: project not open", path.display())),
        }
    }

    /// Отпустить файл до конца пачки — перед переименованием / удалением.
    pub fn close(&mut self) {
        self.release();
    }

    /// Отпустить файл (конец пачки) и запомнить, каким мы его оставили —
    /// только если до пачки он был ровно нашим (иначе чужая правка ещё не
    /// перечитана, и эхо-фильтр не должен её спрятать).
    fn release(&mut self) {
        let Some((path, project)) = self.open.take() else {
            return;
        };
        drop(project);
        let after = if self.foreign_change && !self.synced { None } else { stamp_of(&path) };
        *self.own.lock().unwrap_or_else(PoisonError::into_inner) = after;
        self.foreign_change = false;
        self.synced = false;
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
    own: OwnStamp,
}

/// Клонируемый отправитель заданий писателю.
#[derive(Clone)]
pub struct WriterHandle {
    tx: Sender<Req>,
    own: OwnStamp,
}

impl ProjectWriter {
    pub fn spawn() -> Self {
        Self::spawn_with(Project::open)
    }

    fn spawn_with(opener: fn(&Path) -> Result<Project, vect_project::Error>) -> Self {
        let (tx, rx) = mpsc::channel();
        let own: OwnStamp = Arc::new(Mutex::new(None));
        let session = Session::new(opener, Arc::clone(&own));
        // Same stack as the pool (`WORKER_STACK_SIZE`): the writer serializes
        // the project state the pool produced.
        let thread = crate::worker::analysis_thread("vect-ui-project-writer")
            .spawn(move || run(rx, session))
            .map_err(|e| tracing::error!(%e, "project writer thread not started"))
            .ok();
        Self { tx, thread, own }
    }

    pub fn handle(&self) -> WriterHandle {
        WriterHandle { tx: self.tx.clone(), own: Arc::clone(&self.own) }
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
    /// UI-C-9: файл `path` сейчас ровно такой, каким его оставила наша
    /// последняя пачка, — событие watcher'а об этом файле наше эхо.
    pub fn is_own_echo(&self, path: &Path) -> bool {
        let own = self.own.lock().unwrap_or_else(PoisonError::into_inner).clone();
        own.is_some_and(|own| own.path == path && stamp_of(path).as_ref() == Some(&own))
    }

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

fn run(rx: Receiver<Req>, mut session: Session) {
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

    /// Предел ожидания в тестах писателя — страховка от зависания, не
    /// мера скорости: под нагрузкой (параллельные гейты) секундные
    /// пределы давали ложные падения. Ожидания кончаются по событию.
    const BOUND: Duration = Duration::from_secs(120);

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
        assert!(writer.shutdown(BOUND));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_file_is_released_between_batches_for_another_process() {
        let path = tmp_project("release");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        h.call(path.clone(), |p| p.images()).expect("read");
        // Писатель отпускает файл сразу после пачки (ответ уходит чуть
        // раньше): «другой процесс» открывает его сам, повторяя, пока
        // писатель не отпустит (держи он файл в простое — предел истечёт).
        let other = open_with_retry(&path, Project::open, BOUND);
        assert!(other.is_ok(), "the writer must not hold the lock while idle");
        drop(other);
        assert!(writer.shutdown(BOUND));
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
        assert!(writer.shutdown(BOUND));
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
        assert!(writer.shutdown(BOUND));
        assert_eq!(done.load(Ordering::Relaxed), 20, "queued writes are not lost at exit");
        assert!(!h.submit(|_| {}), "a stopped writer refuses new work");
        let _ = std::fs::remove_file(&path);
    }

    /// UI-C-9: своя запись — эхо, чужая после неё — нет.
    #[test]
    fn own_writes_are_recognised_as_echo_and_foreign_ones_are_not() {
        let path = tmp_project("echo");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        assert!(!h.is_own_echo(&path), "nothing written by us yet");
        // Первая пачка — открытие проекта UI: синхронизирует.
        let synced = {
            let path = path.clone();
            move |s: &mut Session| {
                let _ = s.with(&path, |p| p.images());
                s.mark_synced();
            }
        };
        h.submit(synced.clone());
        h.call(path.clone(), |p| p.user_functions()).expect("read");
        // Пачка закончилась — ждём, пока писатель отпустит файл.
        let deadline = Instant::now() + BOUND;
        while !h.is_own_echo(&path) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(h.is_own_echo(&path), "the file is as our batch left it");
        // Другой процесс пишет — это уже не эхо.
        thread::sleep(Duration::from_millis(20));
        {
            let other = Project::open(&path).expect("other writer");
            let img = std::env::current_exe().expect("exe");
            let _ = other.add_image(&img, None);
        }
        assert!(!h.is_own_echo(&path), "a foreign write must be reloaded");
        // Наша следующая пачка не прячет ту чужую правку.
        h.call(path.clone(), |p| p.images()).expect("read");
        thread::sleep(Duration::from_millis(50));
        assert!(!h.is_own_echo(&path), "the foreign change is still pending a reload");
        // Reload перечитал проект — дальше снова узнаём своё эхо.
        h.submit(synced);
        let deadline = Instant::now() + BOUND;
        while !h.is_own_echo(&path) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(h.is_own_echo(&path), "after the reload our own batches are echo again");
        assert!(writer.shutdown(BOUND));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_panicking_task_does_not_kill_the_writer() {
        let path = tmp_project("panic");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        h.submit(|_| panic!("boom"));
        assert!(h.call(path.clone(), |p| p.images()).is_ok());
        assert!(writer.shutdown(BOUND));
        let _ = std::fs::remove_file(&path);
    }
}
