//! Миграция старого `.vectre` (схемы 1–6, записанные redb 4) в схему
//! [`SCHEMA_VERSION`] — единственное место, где читаются старые таблицы
//! (`redb::Legacy`, строки прежних схем). Обычные открытие, чтение и запись
//! знают только живую схему.
//!
//! **Когда.** Любое открытие ([`Project::open`], [`Project::open_read`])
//! сначала зовёт [`ensure_modern`]: файл схемы 7 — ничего (второе открытие
//! мигрированного файла ничего не делает), новее — отказ без записи, старше
//! — миграция один раз.
//!
//! **Как.** Всё — под общим замком redb ([`ReadOnlyDatabase`]: ни байта
//! оригинала не меняется, писатели ждут):
//! 1. копия байтов файла — `<файл>.bak` рядом ([`backup`]): временный файл,
//!    fsync, жёсткая ссылка без перезаписи; занято другой копией — `.bak2`,
//!    `.bak3`, …; та же копия (прерванная прежде миграция) берётся снова;
//! 2. все таблицы — в новый файл рядом (`<файл>.migrate-….tmp`) в родных
//!    типах redb 5, со всеми таблицами схемы 7 ([`convert`]);
//! 3. fsync нового файла и атомарная замена переименованием.
//!
//! Мигрирующих процессов — один за раз (`<файл>.migrate.lock`, см.
//! [`ensure_modern`]).
//!
//! Сбой на любом шаге (и обрыв процесса) — оригинал цел: временный файл
//! убирается (после обрыва — следующей миграцией), повторное открытие
//! мигрирует заново. Ошибки — обычные [`Error`]: `NotAVectre` с путём,
//! схемой и причиной, `Io` с путём; хост показывает их текстом.

mod convert;
#[cfg(test)]
mod tests;

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::time::{Duration, SystemTime};

use redb::backends::FileBackend;

use super::*;

/// Первая схема, у которой индекс функций со штампом версии обнаружения
/// (F10): более старые индексы устарели все — миграция их не переносит.
const SCHEMA_STAMPED_INDEX: u64 = 5;
/// Схема 1: overlay и журнал без id образа.
const SCHEMA_V1: u64 = 1;
/// Временный файл старше этого — остаток оборванной миграции.
const STALE_TMP: Duration = Duration::from_secs(60);

/// Файл `path` — в схеме [`SCHEMA_VERSION`]: уже такой — `Ok(None)`;
/// старый — мигрирует (см. модуль), `Ok(Some(..))`; новее — отказ.
///
/// Мигрирует один процесс за раз ([`MigrationLock`]): кто ждал, смотрит
/// схему снова — файл уже новый, ничего не делает. Иначе второй переписал
/// бы своим (старым) чтением файл, в который первый уже успел записать.
pub(crate) fn ensure_modern(path: &Path) -> Result<Option<Migration>, Error> {
    let Some((ro, from)) = open_old(path)? else { return Ok(None) };
    drop(ro);
    let lock = MigrationLock::take(path).map_err(|e| context(path, from, e))?;
    let done = match open_old(path) {
        Ok(None) => Ok(None),
        Ok(Some((ro, from))) => {
            migrate_file(path, ro, from).map(Some).map_err(|e| context(path, from, e))
        }
        Err(e) => Err(e),
    };
    lock.release(done.is_ok());
    done
}

/// Файл `path` под общим замком и его схема, если она старая; текущая —
/// `None`; новее или не наша — отказ.
fn open_old(path: &Path) -> Result<Option<(ReadOnlyDatabase, u64)>, Error> {
    // Файл, не закрытый чисто, восстанавливается — и по кругу.
    for _ in 0..4 {
        let ro = match ReadOnlyDatabase::open(path) {
            Ok(db) => db,
            Err(DatabaseError::RepairAborted) => {
                repair(path)?;
                continue;
            }
            Err(e) => return Err(Error::from_redb(e).locked_at(path)),
        };
        let from = schema_of(&ro)?;
        check_known(from)?;
        return Ok((from != SCHEMA_VERSION).then_some((ro, from)));
    }
    Err(Error::NotAVectre(format!("{}: could not be repaired", path.display())))
}

/// Замок миграции файла: `<файл>.migrate.lock` рядом, исключительная
/// блокировка ОС на время миграции (миграция — миллисекунды, ждущий
/// блокируется). Удачная миграция убирает файл замка: кто ждал на нём,
/// посмотрит схему снова и увидит новую; неудачная — оставляет, чтобы
/// следующие мигранты по-прежнему шли по одному.
struct MigrationLock {
    file: File,
    path: PathBuf,
}

impl MigrationLock {
    fn take(project: &Path) -> Result<Self, Error> {
        let mut name = project.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
        name.push(".migrate.lock");
        let path = project.with_file_name(name);
        let mut tries = 0;
        let file = loop {
            match OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)
            {
                Ok(f) => break f,
                // Файл замка удаляется (Windows без POSIX-удаления): миг.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(Error::Io(e)),
            }
        };
        file.lock().map_err(Error::Io)?;
        Ok(Self { file, path })
    }

    fn release(self, done: bool) {
        let Self { file, path } = self;
        drop(file);
        if done {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Открытая база — схемы [`SCHEMA_VERSION`]. Иначе файл сменили между
/// миграцией и открытием (старая сборка вернула копию) — отказ, повтор
/// открытия мигрирует снова.
pub(crate) fn require_current(db: &impl ReadableDatabase, path: &Path) -> Result<(), Error> {
    match schema_of(db)? {
        SCHEMA_VERSION => Ok(()),
        other => Err(Error::NotAVectre(format!(
            "{}: schema_version {other} appeared while opening; open it again",
            path.display()
        ))),
    }
}

/// `meta.schema_version` открытой базы (любого вида). Таблица `meta`
/// `&str → u64` одинакова во всех схемах.
fn schema_of(db: &impl ReadableDatabase) -> Result<u64, Error> {
    let txn = db.begin_read().map_err(Error::from_redb)?;
    let meta = match txn.open_table(META) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => {
            return Err(Error::NotAVectre("missing meta table".into()));
        }
        Err(e) => return Err(Error::from_redb(e)),
    };
    Ok(meta
        .get(KEY_SCHEMA)
        .map_err(Error::from_redb)?
        .ok_or_else(|| Error::NotAVectre("missing schema_version".into()))?
        .value())
}

/// Схема, которую эта сборка открывает (текущую) или мигрирует (1–6).
fn check_known(version: u64) -> Result<(), Error> {
    match version {
        SCHEMA_V1..=SCHEMA_VERSION => Ok(()),
        other if other > SCHEMA_VERSION => Err(Error::NotAVectre(format!(
            "schema_version {other} is newer than this VectRE understands \
             ({SCHEMA_VERSION}); open it with a newer build"
        ))),
        other => Err(Error::NotAVectre(format!(
            "schema_version {other} is not a VectRE schema (expected 1..={SCHEMA_VERSION})"
        ))),
    }
}

/// Ошибка миграции — с путём и схемой; файл не тронут. Замок — как есть
/// (повтор уместен).
fn context(path: &Path, from: u64, err: Error) -> Error {
    let why = format!(
        "{}: cannot migrate schema {from} to {SCHEMA_VERSION} (the file is unchanged)",
        path.display()
    );
    match err {
        Error::Io(e) => Error::Io(std::io::Error::new(e.kind(), format!("{why}: {e}"))),
        Error::NotAVectre(e) => Error::NotAVectre(format!("{why}: {e}")),
        other => other,
    }
}

/// Шаги миграции, на которых тест обрывает её (`tests`).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Копия `.bak` готова.
    Backup,
    /// Половина таблиц перенесена.
    Copy,
    /// Новый файл готов, замены ещё не было.
    Replace,
}

#[cfg(test)]
thread_local! {
    /// Шаг, на котором миграция этого потока «падает».
    pub(super) static FAIL_AT: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
}

/// Точка обрыва для тестов; в сборке — ничего.
#[cfg(test)]
fn checkpoint(step: Step) -> Result<(), Error> {
    if FAIL_AT.get() == Some(step) {
        return Err(Error::Io(std::io::Error::other(format!("injected failure at {step:?}"))));
    }
    Ok(())
}

/// Миграция файла `path` схемы `from`, открытого `ro` (общий замок).
fn migrate_file(path: &Path, ro: ReadOnlyDatabase, from: u64) -> Result<Migration, Error> {
    remove_stale(path);
    let backup = backup(path)?;
    #[cfg(test)]
    checkpoint(Step::Backup)?;
    let tmp = temp_path(path, "migrate");
    let done = write_modern(&ro, from, &tmp).and_then(|()| {
        #[cfg(test)]
        checkpoint(Step::Replace)?;
        replace(&tmp, path, ro)
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map(|()| Migration { from, backup })
}

/// Новый файл `tmp` схемы [`SCHEMA_VERSION`] со всем содержимым `ro`:
/// одна транзакция, fsync (redb `Durability::Immediate` и ещё раз — файл
/// после закрытия базы).
fn write_modern(ro: &ReadOnlyDatabase, from: u64, tmp: &Path) -> Result<(), Error> {
    let file =
        OpenOptions::new().read(true).write(true).create_new(true).open(tmp).map_err(Error::Io)?;
    let db = Database::builder()
        .create_with_backend(FileBackend::new(file))
        .map_err(Error::from_redb)?;
    let old = ro.begin_read().map_err(Error::from_redb)?;
    let txn = db.begin_write().map_err(Error::from_redb)?;
    create_tables(&txn)?;
    convert::copy(&old, &txn, from)?;
    txn.commit().map_err(Error::from_redb)?;
    db.close().map_err(Error::from_redb)?;
    OpenOptions::new().write(true).open(tmp).and_then(|f| f.sync_all()).map_err(Error::Io)
}

/// Атомарная замена `path` файлом `tmp`. Переименование идёт, пока общий
/// замок `ro` ещё держит оригинал: писатель не вклинится между чтением и
/// заменой. Где поверх открытого файла переименовать нельзя (не NTFS,
/// сетевой том), — без замка, с короткими повторами (антивирус тоже
/// держит файл мгновение).
fn replace(tmp: &Path, path: &Path, ro: ReadOnlyDatabase) -> Result<(), Error> {
    if std::fs::rename(tmp, path).is_err() {
        drop(ro);
        let mut tries = 0;
        while let Err(e) = std::fs::rename(tmp, path) {
            tries += 1;
            if tries >= 10 {
                return Err(Error::Io(e));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    sync_dir(path);
    Ok(())
}

/// Каталог после переименования — на диск (POSIX; на Windows каталог не
/// открывается как файл, NTFS журналирует переименование сам).
fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let _ = File::open(dir).and_then(|d| d.sync_all());
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Копия байтов `path` рядом (см. модуль, шаг 1); путь копии.
fn backup(path: &Path) -> Result<PathBuf, Error> {
    let tmp = temp_path(path, "bak");
    let made = (|| {
        std::fs::copy(path, &tmp).map_err(Error::Io)?;
        OpenOptions::new().write(true).open(&tmp).and_then(|f| f.sync_all()).map_err(Error::Io)?;
        for n in 1..=99 {
            let bak = backup_candidate(path, n);
            match std::fs::hard_link(&tmp, &bak) {
                Ok(()) => return Ok(bak),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if same_bytes(&bak, &tmp).map_err(Error::Io)? {
                        return Ok(bak);
                    }
                }
                // Том без жёстких ссылок: переименование туда, где пусто.
                Err(_) if !bak.exists() => {
                    std::fs::rename(&tmp, &bak).map_err(Error::Io)?;
                    return Ok(bak);
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Err(Error::NotAVectre(format!(
            "{}: 99 backup copies already lie next to it; move them away",
            path.display()
        )))
    })();
    let _ = std::fs::remove_file(&tmp);
    made
}

/// `<файл>.bak` — копия файла до миграции (первая; занята другой копией —
/// [`Migration::backup`] назовёт `.bak2`, …).
#[must_use]
pub fn backup_path(path: &Path) -> PathBuf {
    backup_candidate(path, 1)
}

fn backup_candidate(path: &Path, n: u32) -> PathBuf {
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    if n == 1 {
        name.push(".bak");
    } else {
        name.push(format!(".bak{n}"));
    }
    path.with_file_name(name)
}

/// Временный файл рядом с `path`: `<файл>.<tag>-<pid>-<n>.tmp` — свой у
/// каждой миграции (два процесса, мигрирующие один файл, не делят его).
fn temp_path(path: &Path, tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".{tag}-{}-{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

/// Остатки оборванных миграций `path` (временные файлы старше
/// [`STALE_TMP`]) — прочь. Свежие не трогаются: их пишет кто-то сейчас.
fn remove_stale(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return };
    let name = name.to_string_lossy();
    let Ok(entries) =
        std::fs::read_dir(if dir.as_os_str().is_empty() { Path::new(".") } else { dir })
    else {
        return;
    };
    for e in entries.flatten() {
        let n = e.file_name();
        let n = n.to_string_lossy();
        let ours = ["migrate-", "bak-"].iter().any(|t| n.starts_with(&format!("{name}.{t}")));
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| SystemTime::now().duration_since(t).is_ok_and(|age| age > STALE_TMP));
        if ours && n.ends_with(".tmp") && old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Байты двух файлов совпадают.
fn same_bytes(a: &Path, b: &Path) -> std::io::Result<bool> {
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    if fa.metadata()?.len() != fb.metadata()?.len() {
        return Ok(false);
    }
    let (mut ba, mut bb) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = read_full(&mut fa, &mut ba)?;
        if n != read_full(&mut fb, &mut bb)? || ba[..n] != bb[..n] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

fn read_full(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}
