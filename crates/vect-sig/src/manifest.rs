//! Манифест базы `sigdb/manifest.json` (`vsig-manifest/1`): поколение и
//! список сегментов. Писатель один — `File::lock` на `sigdb/.lock`; замена
//! манифеста — временный файл, `sync_all`, `rename`. Сегмент после
//! публикации не меняется, новые сегменты — новые имена.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vect_perf::recorded_path::{open_own, plain_file_name, read_own_text};

pub const MANIFEST: &str = "manifest.json";
pub const SCHEMA: &str = "vsig-manifest/1";
const LOCK: &str = ".lock";

/// Пакет сегмента в манифесте (импорт знает, что уже есть, не открывая
/// сегменты).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPack {
    pub id: String,
    pub sha256: String,
}

/// Сегмент в манифесте.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSegment {
    pub file: String,
    pub family: String,
    pub arch: String,
    pub endian: String,
    pub bits: u32,
    pub records: u32,
    /// Размер файла, байт — открытие сверяет.
    pub bytes: u64,
    /// Эпоха сегмента (hex sha256 его пакетов) — открытие сверяет с
    /// заголовком.
    pub epoch: String,
    pub format_ver: u32,
    pub norm_ver: u32,
    /// Наибольший приоритет пакетов сегмента.
    pub priority: u32,
    /// Все пакеты сегмента можно распространять.
    pub redistributable: bool,
    pub packs: Vec<ManifestPack>,
}

/// Манифест базы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: String,
    pub generation: u64,
    pub segments: Vec<ManifestSegment>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self { schema: SCHEMA.to_owned(), generation: 0, segments: Vec::new() }
    }
}

impl Manifest {
    /// Прочитать манифест `dir`; файла нет — пустая база поколения 0.
    ///
    /// # Errors
    /// Ввод-вывод, не JSON, другая схема.
    pub fn read(dir: &Path) -> io::Result<Self> {
        let path = dir.join(MANIFEST);
        let text = match read_own_text(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        Self::parse(dir, &text)
    }

    /// Манифест базы `dir` из его текста.
    pub(crate) fn parse(dir: &Path, text: &str) -> io::Result<Self> {
        let path = dir.join(MANIFEST);
        let m: Self = serde_json::from_str(text).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
        })?;
        if m.schema != SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: schema {:?}, want {SCHEMA}", path.display(), m.schema),
            ));
        }
        // Базу могли прислать, а по этим именам файлы читаются и удаляются.
        for (i, s) in m.segments.iter().enumerate() {
            segment_path(dir, &s.file)?;
            if m.segments[..i].iter().any(|other| other.file.eq_ignore_ascii_case(&s.file)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: segment {:?} is listed twice", path.display(), s.file),
                ));
            }
        }
        Ok(m)
    }

    /// Файл `name` — сегмент этой базы. Для Windows имя с другими буквами —
    /// тот же файл.
    pub(crate) fn lists(&self, name: &str) -> bool {
        self.segments.iter().any(|s| s.file.eq_ignore_ascii_case(name))
    }

    /// Номер следующего поколения.
    pub(crate) fn next_generation(&self) -> io::Result<u64> {
        self.generation.checked_add(1).ok_or_else(|| {
            let text = format!("generation {} is the last one", self.generation);
            io::Error::new(io::ErrorKind::InvalidData, text)
        })
    }

    /// Имя и путь нового сегмента `stem`, которых в этой базе ещё нет.
    pub(crate) fn new_segment(&self, dir: &Path, stem: &str) -> io::Result<(String, PathBuf)> {
        let mut name = format!("{stem}.vsig");
        for n in 1u32.. {
            if !self.lists(&name) {
                break;
            }
            name = format!("{stem}-{n}.vsig");
        }
        let path = segment_path(dir, &name)?;
        Ok((name, path))
    }

    /// Заменить манифест `dir` атомарно (под замком писателя).
    pub(crate) fn write(&self, dir: &Path) -> io::Result<()> {
        let tmp = dir.join(format!("{MANIFEST}.{}.tmp", std::process::id()));
        let text = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        let written = (|| {
            let mut f = File::create_new(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()
        })();
        if let Err(e) = written.and_then(|()| rename_retrying(&tmp, &dir.join(MANIFEST))) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

/// `rename` поверх файла, который читатель держит мгновение: на Windows
/// замена открытого файла — отказ доступа, пробуем ещё.
fn rename_retrying(from: &Path, to: &Path) -> io::Result<()> {
    let mut last = None;
    for i in 0..50u64 {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                last = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(5 + i));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("rename failed")))
}

/// Файл замка базы `dir` (каталог создаётся).
fn lock_file(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let mut options = std::fs::OpenOptions::new();
    open_own(&dir.join(LOCK), options.create(true).truncate(false).write(true))
}

/// Файл сегмента `name` в папке базы `dir`: ничего другого база не читает, не
/// пишет и не удаляет. Имя — из ASCII: только такие сравниваются без регистра
/// точно так же, как в Windows.
pub(crate) fn segment_path(dir: &Path, name: &str) -> io::Result<PathBuf> {
    match plain_file_name(name).filter(|name| name.is_ascii() && name.ends_with(".vsig")) {
        Some(name) => Ok(dir.join(name)),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name:?} is not the name of a segment in {}", dir.display()),
        )),
    }
}

/// Замок писателя базы: держится до `drop`.
#[derive(Debug)]
pub struct WriterLock {
    _file: File,
    pub dir: PathBuf,
}

impl WriterLock {
    /// Взять замок `dir` (создать каталог); занят — ждать.
    ///
    /// # Errors
    /// Каталог не создаётся, замок не берётся.
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        let file = lock_file(dir)?;
        file.lock()?;
        sweep_tmp(dir);
        Ok(Self { _file: file, dir: dir.to_path_buf() })
    }

    /// Взять замок, если свободен.
    ///
    /// # Errors
    /// Как у [`WriterLock::acquire`]; занят — `WouldBlock`.
    pub fn try_acquire(dir: &Path) -> io::Result<Self> {
        let file = lock_file(dir)?;
        file.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => io::ErrorKind::WouldBlock.into(),
            std::fs::TryLockError::Error(e) => e,
        })?;
        sweep_tmp(dir);
        Ok(Self { _file: file, dir: dir.to_path_buf() })
    }

    /// Опубликовать `next` (поколение + 1) и удалить сегменты, которых в
    /// нём нет.
    ///
    /// # Errors
    /// Запись манифеста.
    pub(crate) fn publish(&self, prev: &Manifest, mut next: Manifest) -> io::Result<Manifest> {
        next.schema = SCHEMA.to_owned();
        next.generation = prev.next_generation()?;
        next.write(&self.dir)?;
        for s in &prev.segments {
            if !next.lists(&s.file) {
                // Открытые читателем файлы удаляются по закрытии (std
                // открывает с FILE_SHARE_DELETE).
                let _ = std::fs::remove_file(self.dir.join(&s.file));
            }
        }
        Ok(next)
    }
}

/// Недописанное прошлым писателем (`*.tmp`) — под замком, значит, ничьё.
fn sweep_tmp(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "tmp") {
            let _ = std::fs::remove_file(p);
        }
    }
}
