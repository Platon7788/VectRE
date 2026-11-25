//! Единственный владелец `.vectre` в процессе UI (UI-C-2, аудит 2026-09-23).
//!
//! redb берёт на файл эксклюзивную блокировку: раньше каждое задание пула
//! (переименование, комментарий, индекс функций, seed'ы, reload overlay)
//! открывало `Project` само, и параллельные задания ловили «database already
//! open» друг от друга и от `vectre-mcp`, а хаб проекта открывал файл на
//! UI-потоке каждый кадр. Теперь все чтения и записи проекта идут через один
//! поток: задания выполняются строго по очереди (порядок записей сохранён),
//! проект держится открытым только пока в очереди есть работа — и не дольше
//! [`HOLD_MAX`] подряд, — а занятый чужим процессом файл открывается с
//! повтором и растущей паузой до [`LOCK_WAIT`].
//!
//! **Честная очередь с другим процессом (RV-D 4).** Отпустить файл на миг
//! между пачками мало: MCP повторяет открытие с паузами и почти никогда не
//! попадал в это окно под автоанализом. Ждущий процесс подаёт заявку
//! ([`vect_project::WaitNotice`]); писатель, увидев её, обрывает пачку после
//! текущего задания и не открывает файл снова, пока заявка свежа (не
//! дольше [`YIELD_MAX`]).
//!
//! **Чтение — без записи.** Задания, которые только читают (открытие
//! проекта UI, просмотр хаба, перечитывание overlay, индекс функций),
//! идут через [`Session::read`]: общий замок, файл не меняется. Файл
//! старой схемы первое открытие (любое) один раз мигрирует с копией
//! `<файл>.bak` — об этом [`ProjectWriter::take_migrations`].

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
/// Дольше этого не уступаем файл свежей чужой заявке подряд.
pub const YIELD_MAX: Duration = Duration::from_secs(2);

/// Отпечаток файла проекта после нашей пачки: размер, время изменения и
/// идентичность файла на томе (HASH-1: чужая замена переименованием тем же
/// размером и mtime — не наше эхо).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    path: PathBuf,
    file: vect_project::FileMeta,
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let file = vect_project::FileMeta::of(path).ok()?;
    // Без времени изменения отпечаток ничего не доказывает — как и раньше.
    file.mtime_ns?;
    Some(Stamp { path: path.to_path_buf(), file })
}

/// RV-D 26: отпечаток файла, который мы только что отпустили с ревизией
/// содержимого `revision`, — только если между нашим закрытием и `stat`
/// никто не записал. `redb` пишет заголовок при закрытии, поэтому
/// отпечаток снимается после него; чужая запись в этом окне подняла бы
/// ревизию (её поднимает каждая запись `vect-project`), а чужой, кто
/// держит файл прямо сейчас, не даст открыть на чтение — тогда отпечатка
/// нет, и следующее событие watcher'а честно перечитает проект.
fn settled_stamp(path: &Path, revision: u64) -> Option<Stamp> {
    let before = stamp_of(path)?;
    let now = Project::open_read(path).ok()?.revision().ok()?;
    let after = stamp_of(path)?;
    (now == revision && before == after).then_some(before)
}

/// UI-C-9 (аудит 2026-09-23): отпечаток файла после нашей последней
/// пачки. Watcher `.vectre` срабатывает и на наши собственные записи;
/// если файл на диске ровно такой, каким его оставила наша пачка, —
/// это наше эхо, перечитывать нечего. Если между нашими пачками файл
/// менял кто-то ещё, отпечаток сбрасывается, и следующее событие
/// watcher'а честно перечитает проект.
///
/// MP-1: по отпечатку на файл — у каждого открытого проекта (и хранилища
/// образца) свой; пачка в одном файле не стирает «наше» другого, и эхо
/// записи в проект A после пачки в B не перечитывает A заново.
type OwnStamp = Arc<Mutex<std::collections::HashMap<PathBuf, Stamp>>>;

/// REDB5: миграции старых файлов, сделанные открытиями писателя, — пока UI
/// не заберёт их тостом ([`ProjectWriter::take_migrations`]).
type Migrations = Arc<Mutex<Vec<(PathBuf, vect_project::Migration)>>>;

/// Как открыт проект в пачке.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Read,
    Write,
}

type Opener = fn(&Path) -> Result<Project, vect_project::Error>;

/// Открытый проект на время пачки заданий.
pub struct Session {
    open: Option<(PathBuf, Mode, Project)>,
    /// Функция открытия на запись (подменяется в тестах).
    opener: Opener,
    own: OwnStamp,
    migrations: Migrations,
    /// Файл изменил кто-то другой после нашей прошлой пачки.
    foreign_change: bool,
    /// Пачка перечитала проект целиком (открытие, reload) — чужие правки
    /// до неё теперь известны UI.
    synced: bool,
}

impl Session {
    fn new(opener: Opener, own: OwnStamp, migrations: Migrations) -> Self {
        Self { open: None, opener, own, migrations, foreign_change: false, synced: false }
    }

    /// Задание перечитало проект для UI (открытие, reload overlay): чужие
    /// правки до этого момента учтены — отпечаток после пачки снова «наш».
    pub fn mark_synced(&mut self) {
        self.synced = true;
    }

    /// Выполнить запись `f` над проектом `path`: открыть на запись (или
    /// взять уже открытый так в этой пачке), на `Locked` повторить с
    /// паузой. Файл старой схемы мигрирует при открытии (копия `.bak`).
    /// Ошибка — текстом для тоста.
    pub fn with<T>(
        &mut self,
        path: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error>,
    ) -> Result<T, String> {
        let project = self.project(path, Mode::Write)?;
        f(project).map_err(|e| e.to_string())
    }

    /// Прочитать проект `path`: открытый в этой пачке (как угодно) или
    /// открыть только на чтение — файл не меняется (кроме разовой миграции
    /// старой схемы).
    pub fn read<T>(
        &mut self,
        path: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error>,
    ) -> Result<T, String> {
        let project = self.project(path, Mode::Read)?;
        f(project).map_err(|e| e.to_string())
    }

    fn project(&mut self, path: &Path, mode: Mode) -> Result<&Project, String> {
        if self
            .open
            .as_ref()
            .is_some_and(|(p, m, _)| p != path || (mode == Mode::Write && *m == Mode::Read))
        {
            self.release();
        }
        if self.open.is_none() {
            yield_to_waiters(path);
            let before = stamp_of(path);
            let own = self.own.lock().unwrap_or_else(PoisonError::into_inner).get(path).cloned();
            if own.is_none() || before != own {
                self.foreign_change = true;
            }
            let opener = match mode {
                Mode::Write => self.opener,
                Mode::Read => Project::open_read,
            };
            let project = open_with_retry(path, opener, LOCK_WAIT)?;
            if let Some(m) = project.migration() {
                tracing::warn!(
                    path = %path.display(),
                    from = m.from,
                    backup = %m.backup.display(),
                    "project migrated to the current schema; the old file is kept as a backup"
                );
                let mut all = self.migrations.lock().unwrap_or_else(PoisonError::into_inner);
                all.push((path.to_path_buf(), m.clone()));
            }
            self.open = Some((path.to_path_buf(), mode, project));
        }
        match &self.open {
            Some((_, _, project)) => Ok(project),
            None => Err(format!("{}: project not open", path.display())),
        }
    }

    /// Отпустить файл до конца пачки — перед переименованием / удалением.
    pub fn close(&mut self) {
        self.release();
    }

    /// Другой процесс ждёт открытый сейчас файл — пачку пора оборвать.
    fn someone_waits(&self) -> bool {
        self.open.as_ref().is_some_and(|(p, _, _)| vect_project::someone_waits(p))
    }

    /// Отпустить файл (конец пачки) и запомнить, каким мы его оставили —
    /// только если до пачки он был ровно нашим (иначе чужая правка ещё не
    /// перечитана, и эхо-фильтр не должен её спрятать) и после нашего
    /// закрытия в него никто не записал ([`settled_stamp`]).
    fn release(&mut self) {
        let Some((path, _, project)) = self.open.take() else {
            return;
        };
        // Ревизия — пока файл ещё наш.
        let revision = project.revision().ok();
        drop(project);
        let after = if self.foreign_change && !self.synced {
            None
        } else {
            revision.and_then(|r| settled_stamp(&path, r))
        };
        let mut own = self.own.lock().unwrap_or_else(PoisonError::into_inner);
        match after {
            Some(stamp) => {
                own.insert(path, stamp);
            }
            None => {
                own.remove(&path);
            }
        }
        self.foreign_change = false;
        self.synced = false;
    }
}

/// Свежая заявка другого процесса на `path` — не открывать файл, пока она
/// жива (не дольше [`YIELD_MAX`]).
fn yield_to_waiters(path: &Path) {
    let deadline = Instant::now() + YIELD_MAX;
    let mut logged = false;
    while vect_project::someone_waits(path) && Instant::now() < deadline {
        if !logged {
            tracing::debug!(path = %path.display(), "another process waits for the project — yielding");
            logged = true;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// `Project::open` с повтором, пока файл занят другим владельцем.
fn open_with_retry(path: &Path, opener: Opener, budget: Duration) -> Result<Project, String> {
    let deadline = Instant::now() + budget;
    let mut pause = Duration::from_millis(20);
    loop {
        match opener(path) {
            Ok(project) => return Ok(project),
            Err(err) if err.is_locked() && Instant::now() + pause < deadline => {
                tracing::debug!(path = %path.display(), ?pause, "project is locked — retrying");
                thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(100));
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
    migrations: Migrations,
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

    fn spawn_with(opener: Opener) -> Self {
        let (tx, rx) = mpsc::channel();
        let own: OwnStamp = Arc::default();
        let migrations: Migrations = Arc::default();
        let session = Session::new(opener, Arc::clone(&own), Arc::clone(&migrations));
        // Same stack as the pool (`WORKER_STACK_SIZE`): the writer serializes
        // the project state the pool produced.
        let thread = crate::worker::analysis_thread("vect-ui-project-writer")
            .spawn(move || run(rx, session))
            .map_err(|e| tracing::error!(%e, "project writer thread not started"))
            .ok();
        Self { tx, thread, own, migrations }
    }

    /// Миграции старых `.vectre` с прошлого вызова: путь файла и что
    /// сделано (схема до, копия) — для тоста UI.
    pub fn take_migrations(&self) -> Vec<(PathBuf, vect_project::Migration)> {
        std::mem::take(&mut *self.migrations.lock().unwrap_or_else(PoisonError::into_inner))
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
        let own = self.own.lock().unwrap_or_else(PoisonError::into_inner).get(path).cloned();
        own.is_some_and(|own| own.path == path && stamp_of(path).as_ref() == Some(&own))
    }

    /// Поставить задание в очередь. `false` — писатель уже остановлен.
    pub fn submit(&self, task: impl FnOnce(&mut Session) + Send + 'static) -> bool {
        self.tx.send(Req::Run(Box::new(task))).is_ok()
    }

    /// Выполнить запись `f` над проектом `path` и дождаться результата.
    /// Только с рабочих потоков — UI-поток не ждёт диск.
    pub fn call<T: Send + 'static>(
        &self,
        path: PathBuf,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.wait(move |session| session.with(&path, f))
    }

    /// Прочитать проект `path` ([`Session::read`]) и дождаться результата.
    /// Только с рабочих потоков.
    pub fn read<T: Send + 'static>(
        &self,
        path: PathBuf,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.wait(move |session| session.read(&path, f))
    }

    fn wait<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Session) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        let queued = self.submit(move |session| {
            let _ = tx.send(f(session));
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
            // Предел пачки — или раньше, если файла ждёт другой процесс.
            if started.elapsed() >= HOLD_MAX || session.someone_waits() {
                break;
            }
            next = rx.try_recv().ok();
        }
        session.release();
    }
}

/// Переименовать файл `from` в `to`, **не заменяя** существующий `to`
/// (RV-H 12): занято — [`std::io::ErrorKind::AlreadyExists`], оба файла
/// как были. Проверка и переименование — одна операция ФС, без окна между
/// «`to` свободен» и записью (`std::fs::rename` на Windows —
/// `MoveFileExW` с `MOVEFILE_REPLACE_EXISTING`, на Unix — `rename(2)`:
/// оба молча заменяют цель).
///
/// Windows — `MoveFileExW` без `MOVEFILE_REPLACE_EXISTING`; Unix — жёсткая
/// ссылка (`link(2)` не заменяет цель) и удаление старого имени.
///
/// # Errors
/// Цель существует, нет исходного файла, нет прав, другой том.
pub(crate) fn rename_no_clobber(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        move_no_replace(from, to)
    }
    #[cfg(not(windows))]
    {
        std::fs::hard_link(from, to)?;
        if let Err(e) = std::fs::remove_file(from) {
            // Старое имя осталось — снять новое, чтобы не было двух.
            let _ = std::fs::remove_file(to);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn move_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    // `std::path::absolute` + `\\?\` не нужен: пути проектов — обычные
    // полные пути; длинный путь вернёт ошибку ОС, а не заменит файл.
    let wide =
        |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(std::iter::once(0)).collect() };
    let (f, t) = (wide(from), wide(to));
    // SAFETY: `f` и `t` — UTF-16 строки с завершающим нулём, живые на время
    // вызова; `MoveFileExW` их только читает.
    let ok = unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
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

    /// RV-H 12: переименование не заменяет существующую цель.
    #[test]
    fn rename_no_clobber_refuses_an_existing_target_and_keeps_both_files() {
        let dir = std::env::temp_dir().join(format!("vect-ui-noclobber-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (a, b, c) = (dir.join("a.vectre"), dir.join("b.vectre"), dir.join("c.vectre"));
        std::fs::write(&a, b"A").expect("a");
        std::fs::write(&b, b"B").expect("b");
        let err = rename_no_clobber(&a, &b).expect_err("b exists");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(std::fs::read(&a).expect("a kept"), b"A");
        assert_eq!(std::fs::read(&b).expect("b kept"), b"B");
        rename_no_clobber(&a, &c).expect("free target");
        assert!(!a.exists());
        assert_eq!(std::fs::read(&c).expect("c"), b"A");
        assert!(rename_no_clobber(&a, &dir.join("d.vectre")).is_err(), "no source");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tmp_project(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vect-ui-writer-{tag}-{}-{}.vectre",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        // Image 1 — annotations are refused for an image the project does
        // not have (RV-H H3).
        let image = path.with_extension("dmp");
        std::fs::write(&image, b"MDMP\0\0").expect("image stub");
        let p = Project::create(&path).expect("create project");
        assert_eq!(p.add_image(&image, None).expect("add image"), 1);
        drop(p);
        path
    }

    /// The project of [`tmp_project`] and its image stub.
    fn drop_project(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("dmp"));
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
        drop_project(&path);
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
        drop_project(&path);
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
        assert_eq!(got, Ok(1), "the call waits for the other holder instead of failing");
        assert!(writer.shutdown(BOUND));
        drop_project(&path);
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
        drop_project(&path);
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
        drop_project(&path);
    }

    /// RV-D 26: отпечаток «нашего» файла не берётся, если после нашего
    /// закрытия кто-то записал (ревизия ушла вперёд) или держит файл
    /// прямо сейчас — иначе эхо-фильтр спрятал бы чужую правку навсегда.
    #[test]
    fn the_echo_stamp_is_refused_after_a_foreign_write_in_the_gap() {
        let path = tmp_project("gap");
        let ours = {
            let p = Project::open(&path).expect("open");
            p.rename_function(1, 0x10, "ui").expect("our write");
            p.revision().expect("revision")
        };
        assert!(settled_stamp(&path, ours).is_some(), "nobody wrote since — our echo");
        // Чужая запись в окне между нашим закрытием и `stat`.
        {
            let other = Project::open(&path).expect("other");
            other.set_comment(1, 0x10, "mcp").expect("foreign write");
        }
        assert!(settled_stamp(&path, ours).is_none(), "a foreign write is not our echo");
        // Чужой держит файл — отпечатка нет (не знаем, что он запишет).
        let holder = Project::open(&path).expect("holder");
        let now = holder.revision().expect("revision");
        assert!(settled_stamp(&path, now).is_none());
        drop(holder);
        assert!(settled_stamp(&path, now).is_some());
        drop_project(&path);
    }

    /// HASH-1: другой `.vectre` того же размера и с тем же mtime, поставленный
    /// на место нашего переименованием (восстановление из копии, синхронизация
    /// папки), — не наше эхо: отпечаток несёт идентичность файла на томе.
    #[test]
    fn a_replacement_by_rename_with_the_same_size_and_mtime_is_not_our_echo() {
        let path = tmp_project("replace");
        let ours = stamp_of(&path).expect("stamp of our file");
        let copy = path.with_extension("copy");
        std::fs::copy(&path, &copy).expect("copy");
        let mtime = std::fs::metadata(&path).expect("meta").modified().expect("mtime");
        std::fs::File::options()
            .write(true)
            .open(&copy)
            .expect("open copy")
            .set_modified(mtime)
            .expect("keep mtime");
        std::fs::rename(&copy, &path).expect("replace by rename");
        let theirs = stamp_of(&path).expect("stamp of the replacement");
        assert_eq!((theirs.file.len, theirs.file.mtime_ns), (ours.file.len, ours.file.mtime_ns));
        assert_ne!(theirs, ours, "same size and mtime, another file");
        drop_project(&path);
    }

    /// RV-D 13: чтения писателя (открытие проекта, хаб, reload) файл
    /// текущей схемы не трогают — ни байта; запись в той же пачке
    /// открывает его на запись.
    #[test]
    fn reads_leave_the_file_untouched_and_a_write_reopens_for_writing() {
        let path = tmp_project("ro");
        let before = std::fs::read(&path).expect("bytes");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        assert_eq!(h.read(path.clone(), |p| p.images().map(|v| v.len())), Ok(1));
        let got = h.read(path.clone(), |p| p.rename_function(1, 0x10, "x"));
        assert!(got.is_err_and(|e| e.contains("read-only")), "a read session does not write");
        assert!(writer.shutdown(BOUND));
        assert_eq!(std::fs::read(&path).expect("bytes"), before, "a read changes no byte");

        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        let (tx, rx) = mpsc::channel();
        let p2 = path.clone();
        h.submit(move |s| {
            let a = s.read(&p2, |p| p.names().map(|n| n.len()));
            let b = s.with(&p2, |p| p.rename_function(1, 0x10, "named"));
            let c = s.read(&p2, |p| p.name_of(1, 0x10));
            let _ = tx.send((a, b, c));
        });
        let (a, b, c) = rx.recv().expect("reply");
        assert_eq!(a, Ok(0));
        assert_eq!(b, Ok(()));
        assert_eq!(c, Ok(Some("named".into())));
        assert!(writer.shutdown(BOUND));
        drop_project(&path);
    }

    /// REDB5: первое чтение писателем старого `.vectre` (redb 4) мигрирует
    /// его один раз — UI узнаёт об этом ровно одной записью для тоста.
    #[test]
    fn a_migration_by_the_writer_is_reported_once() {
        const OLD: &[u8] = include_bytes!("../../vect-project/tests/fixtures/schema6-redb4.vectre");
        let path = tmp_project("old");
        std::fs::write(&path, OLD).expect("old file");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        assert_eq!(h.read(path.clone(), |p| p.images().map(|v| v.len())), Ok(3));
        assert_eq!(h.read(path.clone(), |p| p.name_of(1, 0x1000)), Ok(Some("parse_header".into())));
        let got = writer.take_migrations();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((got[0].0.as_path(), got[0].1.from), (path.as_path(), 6));
        assert_eq!(std::fs::read(&got[0].1.backup).expect("backup"), OLD);
        assert!(writer.take_migrations().is_empty(), "reported once");
        assert!(writer.shutdown(BOUND));
        let _ = std::fs::remove_file(&got[0].1.backup);
        drop_project(&path);
    }

    /// Нагрузка «автоанализ»: очередь писателя не пустеет (16 заданий в
    /// полёте, каждое — запись и 2 мс работы), пока `run` пишет чужим
    /// процессом. Возвращает (успешных записей `run`, время).
    fn under_load(tag: &str, attempts: u64, run: fn(&Path, u64) -> bool) -> (u64, Duration) {
        let path = tmp_project(tag);
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inflight = Arc::new(AtomicUsize::new(0));
        let loader = {
            let (h, path, stop, inflight) =
                (h.clone(), path.clone(), Arc::clone(&stop), Arc::clone(&inflight));
            thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    if inflight.load(Ordering::Relaxed) >= 16 {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    inflight.fetch_add(1, Ordering::Relaxed);
                    let (path, inflight) = (path.clone(), Arc::clone(&inflight));
                    n += 1;
                    h.submit(move |s| {
                        let _ = s.with(&path, |p| p.rename_function(1, n, "ui"));
                        thread::sleep(Duration::from_millis(2));
                        inflight.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            })
        };
        // Нагрузка пошла: очередь писателя полна.
        let deadline = Instant::now() + BOUND;
        while inflight.load(Ordering::Relaxed) < 8 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let started = Instant::now();
        let mut worst = Duration::ZERO;
        let ok = (0..attempts)
            .filter(|&i| {
                let t = Instant::now();
                let ok = run(&path, i);
                worst = worst.max(t.elapsed());
                ok
            })
            .count() as u64;
        eprintln!("  {tag}: slowest foreign write {worst:?}");
        let spent = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        loader.join().expect("loader");
        assert!(writer.shutdown(BOUND));
        drop_project(&path);
        let _ = std::fs::remove_file(vect_project::wait_marker_path(&path));
        (ok, spent)
    }

    /// Как пишет MCP теперь: заявка + частые попытки (`open_patiently`).
    fn fair_write(path: &Path, i: u64) -> bool {
        vect_project::open_patiently(path, false, vect_project::PEER_WAIT)
            .is_ok_and(|p| p.set_comment(1, i, "mcp").is_ok())
    }

    /// Как писал MCP до RV-D: 8 попыток с удвоением паузы от 10 мс
    /// (~1,3 с), без заявки.
    fn legacy_write(path: &Path, i: u64) -> bool {
        let mut delay = Duration::from_millis(10);
        for _ in 1..8 {
            match Project::open(path) {
                Ok(p) => return p.set_comment(1, i, "mcp").is_ok(),
                Err(e) if e.is_locked() => {
                    thread::sleep(delay);
                    delay = delay.saturating_mul(2);
                }
                Err(_) => return false,
            }
        }
        Project::open(path).is_ok_and(|p| p.set_comment(1, i, "mcp").is_ok())
    }

    /// RV-D 4: чужой писатель с заявкой не голодает под нагрузкой — каждая
    /// его запись проходит.
    #[test]
    fn a_waiting_process_gets_the_file_under_a_busy_queue() {
        let (ok, _) = under_load("fair", 5, fair_write);
        assert_eq!(ok, 5, "every foreign write goes through");
    }

    /// (4) Замер до/после: `cargo test -p vect-ui --lib
    /// measure_foreign_writes -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement"]
    fn measure_foreign_writes_under_load() {
        let (ok, spent) = under_load("legacy", 20, legacy_write);
        eprintln!("legacy MCP retries: {ok}/20 in {spent:?}");
        let (ok, spent) = under_load("fair", 20, fair_write);
        eprintln!("wait notice: {ok}/20 in {spent:?}");
    }

    #[test]
    fn a_panicking_task_does_not_kill_the_writer() {
        let path = tmp_project("panic");
        let mut writer = ProjectWriter::spawn();
        let h = writer.handle();
        h.submit(|_| panic!("boom"));
        assert!(h.call(path.clone(), |p| p.images()).is_ok());
        assert!(writer.shutdown(BOUND));
        drop_project(&path);
    }
}
