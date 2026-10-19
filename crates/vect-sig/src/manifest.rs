//! Манифест базы `sigdb/manifest.json` (`vsig-manifest/1`): поколение и
//! список сегментов. Писатель один — `File::lock` на `sigdb/.lock`; замена
//! манифеста — временный файл, `sync_all`, `rename`. Сегмент после
//! публикации не меняется, новые сегменты — новые имена.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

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
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let m: Self = serde_json::from_str(&text).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
        })?;
        if m.schema != SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: schema {:?}, want {SCHEMA}", path.display(), m.schema),
            ));
        }
        Ok(m)
    }

    /// Заменить манифест `dir` атомарно (под замком писателя).
    pub(crate) fn write(&self, dir: &Path) -> io::Result<()> {
        let tmp = dir.join(format!("{MANIFEST}.{}.tmp", std::process::id()));
        let text = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        let written = (|| {
            let mut f = File::create(&tmp)?;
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
        std::fs::create_dir_all(dir)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK))?;
        file.lock()?;
        sweep_tmp(dir);
        Ok(Self { _file: file, dir: dir.to_path_buf() })
    }

    /// Взять замок, если свободен.
    ///
    /// # Errors
    /// Как у [`WriterLock::acquire`]; занят — `WouldBlock`.
    pub fn try_acquire(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK))?;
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
        next.generation = prev.generation + 1;
        next.write(&self.dir)?;
        let keep: std::collections::HashSet<&str> =
            next.segments.iter().map(|s| s.file.as_str()).collect();
        for s in &prev.segments {
            if !keep.contains(s.file.as_str()) {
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
