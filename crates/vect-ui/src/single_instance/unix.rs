//! Не-Windows (спек §10.2): замок — `File::try_lock` на `<ключ>.lock`,
//! канал — Unix-сокет `<ключ>.sock` рядом. Каталог — `$XDG_RUNTIME_DIR/vectre`
//! или `<temp>/vectre-<user>`; права каталога 0700 (чужой или открытый
//! другим каталог — отказ), сокета 0600. Ядро снимает `flock` и при
//! падении; сокет, оставшийся от упавшего, держатель замка удаляет перед
//! привязкой.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::{InstanceName, ReadSome, cancelled};

/// Каталог уже на пользователя — метка в имени не нужна.
pub(super) fn user_tag() -> io::Result<String> {
    Ok(String::new())
}

fn runtime_dir() -> io::Result<PathBuf> {
    let dir = match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(d) if d.is_absolute() => d.join("vectre"),
        _ => {
            let user = std::env::var("USER").unwrap_or_else(|_| "user".to_owned());
            let user: String = user
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                .collect();
            std::env::temp_dir().join(format!("vectre-{user}"))
        }
    };
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a private directory", dir.display()),
        ));
    }
    Ok(dir)
}

fn socket_path(name: &InstanceName) -> io::Result<PathBuf> {
    Ok(runtime_dir()?.join(format!("{}.sock", name.key())))
}

/// Замок: файл с `flock`. Сокет удаляется до снятия замка.
pub(super) struct Lock {
    socket: PathBuf,
    _file: File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

pub(super) fn try_lock(name: &InstanceName) -> io::Result<Option<Lock>> {
    let dir = runtime_dir()?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(format!("{}.lock", name.key())))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Lock { socket: socket_path(name)?, _file: file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

pub(super) struct Server {
    listener: UnixListener,
}

impl Server {
    pub(super) fn bind(name: &InstanceName) -> io::Result<Self> {
        let path = socket_path(name)?;
        // Замок наш: сокет на этом месте — от упавшего.
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { listener })
    }

    pub(super) fn accept(&mut self) -> io::Result<Conn> {
        let (stream, _) = self.listener.accept()?;
        Ok(Conn(stream))
    }
}

pub(super) fn wake(name: &InstanceName) {
    if let Ok(path) = socket_path(name) {
        drop(UnixStream::connect(path));
    }
}

pub(super) fn connect(name: &InstanceName) -> io::Result<Option<ClientConn>> {
    match UnixStream::connect(socket_path(name)?) {
        Ok(s) => Ok(Some(ClientConn(Conn(s)))),
        Err(e)
            if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub(super) struct Conn(UnixStream);

impl Conn {
    pub(super) fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
}

impl ReadSome for Conn {
    fn read_some(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize> {
        loop {
            if cancelled(cancel) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            let step = (deadline - now).clamp(Duration::from_millis(1), Duration::from_millis(50));
            self.0.set_read_timeout(Some(step))?;
            match self.0.read(buf) {
                Ok(n) => return Ok(n),
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

pub(super) struct ClientConn(Conn);

impl ClientConn {
    pub(super) fn server_pid(&self) -> Option<u32> {
        None
    }

    pub(super) fn allow_foreground(&self) {}

    pub(super) fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data)
    }
}

impl ReadSome for ClientConn {
    fn read_some(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize> {
        self.0.read_some(buf, deadline, cancel)
    }
}
