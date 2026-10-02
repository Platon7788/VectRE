//! MG-7 (спек MG §10): один GUI на пользователя и установку.
//!
//! **Замок и канал.** Первый `vect-ui.exe` берёт замок и держит канал;
//! следующий видит замок занятым, подключается к каналу, отдаёт свои пути
//! одной строкой JSON и выходит. Windows — именованный мьютекс
//! `Local\<ключ>` + канал `\\.\pipe\<ключ>.<сессия>` (`win32.rs`); прочие —
//! `File::try_lock` + Unix-сокет в каталоге времени выполнения пользователя
//! (`unix.rs`). Ключ — [`InstanceName`]: хэш пути exe и пользователя, две
//! установки (и два пользователя одной сессии) друг другу не мешают.
//!
//! **Гонки.** Захват — [`acquire`]: «замок наш → создать канал → первый»,
//! иначе «подключиться → клиент»; между ними — повтор не дольше
//! [`CONNECT_WAIT`] (первый мог взять замок и ещё не создать канал или уже
//! закрыть канал и ещё не отпустить замок). Канал создаётся *в* `acquire`,
//! до возврата первого: клиент, подключившийся раньше, чем первый начал
//! слушать ([`Listener::serve`]), просто ждёт ответа. Первый, решивший
//! выйти, сначала закрывает канал, потом отпускает замок
//! ([`Listener::shutdown`]); пересылка, пришедшая в окно выхода, получает
//! ответ «закрываюсь» ([`Delivery::Closing`]), и второй пробует снова — и
//! становится первым, когда замок свободен. Два «первых» невозможны (замок
//! один), «оба вышли» — тоже: второй выходит с кодом 0 только по ответу
//! «принято».
//!
//! **Подтверждение.** Слушатель (поток `vect-ui-instance`) отдаёт пути в
//! цикл UI ([`Forwarded`]) и ждёт, пока UI их *примет*, не дольше
//! [`ACK_WAIT`]. Принятие и отказ от ожидания решаются под одним замком:
//! либо UI открыл пути и второй услышал «принято», либо второй услышал
//! «занят» и UI их уже не откроет — вкладка не открывается молча после
//! сообщения об ошибке.
//!
//! **Протокол** — одна строка JSON `{"v":1,"cwd":"…","args":["…"]}` ≤
//! [`MAX_MESSAGE`] байт с `\n`; ответ — `{"v":1,"ok":true}` или
//! `{"v":1,"ok":false,"code":"closing|busy|refused","error":"…"}`. Не та
//! версия, негодный JSON, превышение предела, молчание дольше 2 с — отказ
//! этому клиенту; приложение и следующий клиент не замечают.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
mod win32;
#[cfg(windows)]
use win32 as sys;

/// Версия протокола пересылки.
pub const PROTOCOL_VERSION: u32 = 1;

/// Предел сообщения в обе стороны, вместе с завершающим `\n`.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// Сколько второй ждёт канал при занятом замке (спек §10.1).
pub const CONNECT_WAIT: Duration = Duration::from_secs(3);

/// Сколько слушатель ждёт, пока UI примет пути.
pub const ACK_WAIT: Duration = Duration::from_secs(5);

/// Сколько слушатель ждёт полное сообщение клиента.
const READ_WAIT: Duration = Duration::from_secs(2);

/// Сколько клиент ждёт ответ: чтение сервера + ожидание UI + запас.
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// Шаг повтора захвата.
const RETRY_STEP: Duration = Duration::from_millis(20);

/// Шаг опроса при ожидании (чтение с пределом, флаг остановки).
const POLL: Duration = Duration::from_millis(5);

/// Подряд неудачных приёмов, после которых слушатель сдаётся.
const MAX_ACCEPT_FAILURES: u32 = 50;

/// Имя замка и канала: `VectRE.Gui.<16 hex>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceName {
    key: String,
}

impl InstanceName {
    /// Имя этой установки и этого пользователя: хэш канонического пути exe
    /// (на Windows — без учёта регистра) и SID пользователя (Windows).
    pub fn for_current_exe() -> io::Result<Self> {
        Self::for_exe(&std::env::current_exe()?)
    }

    /// Имя установки `exe` для этого пользователя (тесты бинаря: держать
    /// замок собранного `vect-ui.exe`).
    pub fn for_exe(exe: &Path) -> io::Result<Self> {
        let exe = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
        Ok(Self::derive(&exe, &sys::user_tag()?))
    }

    /// Имя по пути exe и метке пользователя (без обращения к системе).
    #[must_use]
    pub fn derive(exe: &Path, user: &str) -> Self {
        let mut path = exe.to_string_lossy().into_owned();
        if cfg!(windows) {
            path = path.to_lowercase();
        }
        let mut hasher = Sha256::new();
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(user.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        Self { key: format!("VectRE.Gui.{hex}") }
    }

    /// Имя как есть (тесты: своё имя на каждый тест). Только
    /// `[A-Za-z0-9._-]`, 1–64 символа.
    pub fn new(key: &str) -> io::Result<Self> {
        let ok = !key.is_empty()
            && key.len() <= 64
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            Ok(Self { key: key.to_owned() })
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad instance name {key:?}")))
        }
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

/// Итог захвата.
pub enum Acquired {
    /// Замок наш, канал создан: этот процесс — GUI.
    First(Listener),
    /// GUI уже запущен: отдать ему пути.
    Running(Client),
}

/// Захватить замок или подключиться к держателю, повторяя не дольше
/// [`CONNECT_WAIT`]. `TimedOut` — замок занят, а канал не ответил.
pub fn acquire(name: &InstanceName) -> io::Result<Acquired> {
    acquire_within(name, CONNECT_WAIT)
}

/// [`acquire`] со своим пределом ожидания.
pub fn acquire_within(name: &InstanceName, wait: Duration) -> io::Result<Acquired> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(lock) = sys::try_lock(name)? {
            // Канал — до возврата: подключившийся раньше `serve` ждёт ответа.
            let server = sys::Server::bind(name)?;
            return Ok(Acquired::First(Listener {
                name: name.clone(),
                stop: Arc::new(AtomicBool::new(false)),
                server: Some(server),
                thread: None,
                lock: Some(lock),
            }));
        }
        if let Some(conn) = sys::connect(name)? {
            return Ok(Acquired::Running(Client { conn }));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "another VectRE holds the instance lock, but its channel did not answer \
                     within {} s",
                    wait.as_secs_f32()
                ),
            ));
        }
        thread::sleep(RETRY_STEP);
    }
}

/// Ответ первого экземпляра на пересылку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Пути приняты: вкладки открываются, окно выводится вперёд.
    Accepted,
    /// Первый закрывается: захватить заново (и, вероятно, стать первым).
    Closing,
    /// UI не принял пути за [`ACK_WAIT`]; открыто ничего не будет.
    Busy,
    /// Сообщение отвергнуто (негодный JSON, версия, предел) — текст.
    Refused(String),
}

/// Сторона второго запуска.
pub struct Client {
    conn: sys::ClientConn,
}

impl Client {
    /// Процесс первого экземпляра (Windows; иначе `None`).
    #[must_use]
    pub fn server_pid(&self) -> Option<u32> {
        self.conn.server_pid()
    }

    /// Отдать пути. Относительные первый разрешит от `cwd`; `cwd` должен
    /// быть абсолютным. Перед отправкой первому разрешается вывести окно
    /// вперёд (`AllowSetForegroundWindow`). `InvalidInput` — сообщение не
    /// собрать (путь не Unicode, больше [`MAX_MESSAGE`]); ничего не
    /// отправлено.
    pub fn forward(self, cwd: &Path, paths: &[PathBuf]) -> io::Result<Delivery> {
        let msg = encode_request(cwd, paths)?;
        self.exchange(&msg)
    }

    /// Тесты: отправить байты как есть (негодное сообщение, превышение).
    #[doc(hidden)]
    pub fn send_raw(self, bytes: &[u8]) -> io::Result<Delivery> {
        self.exchange(bytes)
    }

    fn exchange(mut self, msg: &[u8]) -> io::Result<Delivery> {
        self.conn.allow_foreground();
        // Ошибка записи не окончательна: первый мог уже ответить отказом
        // (предел) и закрыть свой конец — ответ всё ещё читается.
        let written = self.conn.write_all(msg);
        match read_line(&mut self.conn, Instant::now() + REPLY_WAIT, None) {
            Ok(line) => decode_reply(&line),
            Err(LineError::Io(e)) => Err(written.err().unwrap_or(e)),
            Err(e) => Err(written.err().unwrap_or_else(|| e.into_io("the reply"))),
        }
    }
}

/// Пути второго запуска на пути в цикл UI. Принять — [`Forwarded::accept`];
/// уронить, не приняв, — ответ «закрываюсь».
pub struct Forwarded {
    paths: Vec<PathBuf>,
    ack: Arc<Ack>,
}

impl std::fmt::Debug for Forwarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarded").field("paths", &self.paths).finish_non_exhaustive()
    }
}

impl Forwarded {
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Принять пути — если слушатель ещё ждёт. `None` — он уже ответил
    /// «занят» (или «закрываюсь»): открывать нельзя, второй об этом сообщил.
    #[must_use]
    pub fn accept(mut self) -> Option<Vec<PathBuf>> {
        self.ack.settle(AckState::Accepted).then(|| std::mem::take(&mut self.paths))
    }
}

impl Drop for Forwarded {
    fn drop(&mut self) {
        self.ack.settle(AckState::Dropped);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckState {
    Waiting,
    Accepted,
    /// UI уронил пересылку, не приняв (цикл закрывается).
    Dropped,
    /// Слушатель перестал ждать (предел, остановка).
    Abandoned,
}

struct Ack {
    state: Mutex<AckState>,
    cond: Condvar,
}

impl Ack {
    /// Из `Waiting` — в `to`; `false` — решено раньше.
    fn settle(&self, to: AckState) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if *state != AckState::Waiting {
            return false;
        }
        *state = to;
        self.cond.notify_all();
        true
    }

    fn wait(&self, limit: Duration, stop: &AtomicBool) -> Delivery {
        let deadline = Instant::now() + limit;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match *state {
                AckState::Accepted => return Delivery::Accepted,
                AckState::Dropped | AckState::Abandoned => return Delivery::Closing,
                AckState::Waiting => {}
            }
            let now = Instant::now();
            if stop.load(Ordering::Acquire) {
                *state = AckState::Abandoned;
                return Delivery::Closing;
            }
            if now >= deadline {
                *state = AckState::Abandoned;
                return Delivery::Busy;
            }
            let step = (deadline - now).min(Duration::from_millis(50));
            state = self.cond.wait_timeout(state, step).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

/// Сторона первого экземпляра: замок и канал. Слушать — [`Listener::serve`];
/// уронить или [`Listener::shutdown`] — закрыть канал, затем отпустить
/// замок.
pub struct Listener {
    name: InstanceName,
    stop: Arc<AtomicBool>,
    /// До `serve` — здесь, потом — у потока.
    server: Option<sys::Server>,
    thread: Option<JoinHandle<()>>,
    /// Последним: замок держится, пока канал не закрыт.
    lock: Option<sys::Lock>,
}

impl Listener {
    /// Слушать на потоке `vect-ui-instance`: каждую пересылку отдать `post`
    /// (`false` — цикл UI закрыт) и ждать принятия не дольше [`ACK_WAIT`].
    /// Повторный вызов ничего не делает.
    pub fn serve(&mut self, post: impl Fn(Forwarded) -> bool + Send + 'static) {
        self.serve_with(post, ACK_WAIT);
    }

    /// [`Listener::serve`] со своим пределом ожидания UI (тесты).
    #[doc(hidden)]
    pub fn serve_with(
        &mut self,
        post: impl Fn(Forwarded) -> bool + Send + 'static,
        ack_wait: Duration,
    ) {
        let Some(server) = self.server.take() else {
            return;
        };
        let stop = Arc::clone(&self.stop);
        let spawned = thread::Builder::new()
            .name("vect-ui-instance".to_owned())
            .spawn(move || accept_loop(server, &post, &stop, ack_wait));
        match spawned {
            Ok(t) => self.thread = Some(t),
            // Канал закрыт вместе с `server`; второй запуск получит отказ по
            // таймауту и скажет об этом — не молча.
            Err(e) => tracing::error!("single instance: listener thread: {e}"),
        }
    }

    /// Закрыть канал (ответив «закрываюсь» тому, кто ждёт), затем отпустить
    /// замок. Не дольше нескольких шагов опроса.
    pub fn shutdown(mut self) {
        self.close();
    }

    fn close(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            // Поток спит в приёме — разбудить своим подключением; занятый
            // клиентом канал отказывает, тогда поток увидит флаг сам.
            for _ in 0..200 {
                if t.is_finished() {
                    break;
                }
                sys::wake(&self.name);
                thread::sleep(POLL);
            }
            if !t.is_finished() {
                // Выход окна не ждёт потока сверх секунды: поток кончится
                // сам, когда приём вернётся.
                tracing::warn!("single instance: listener did not stop in time; detached");
            } else if t.join().is_err() {
                tracing::error!("single instance: listener thread panicked");
            }
        }
        self.server = None;
        self.lock = None;
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

fn accept_loop(
    mut server: sys::Server,
    post: &dyn Fn(Forwarded) -> bool,
    stop: &AtomicBool,
    ack_wait: Duration,
) {
    let mut failures = 0u32;
    while !stop.load(Ordering::Acquire) {
        let mut conn = match server.accept() {
            Ok(conn) => {
                failures = 0;
                conn
            }
            Err(e) => {
                failures += 1;
                tracing::warn!("single instance: accept failed ({failures}): {e}");
                if failures >= MAX_ACCEPT_FAILURES {
                    tracing::error!("single instance: listener gives up");
                    return;
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if stop.load(Ordering::Acquire) {
            // Своё пробуждение или клиент в последний миг — «закрываюсь».
            let _ = conn.write_all(&encode_reply(&Delivery::Closing));
            return;
        }
        serve_one(&mut conn, post, stop, ack_wait);
    }
}

fn serve_one(
    conn: &mut sys::Conn,
    post: &dyn Fn(Forwarded) -> bool,
    stop: &AtomicBool,
    ack_wait: Duration,
) {
    let reply = match read_line(conn, Instant::now() + READ_WAIT, Some(stop)) {
        Ok(line) => match parse_request(&line) {
            Ok(paths) => deliver(paths, post, stop, ack_wait),
            Err(e) => Delivery::Refused(e),
        },
        Err(LineError::TooLarge) => {
            Delivery::Refused(format!("the message exceeds {MAX_MESSAGE} bytes"))
        }
        Err(LineError::TimedOut) => {
            Delivery::Refused(format!("no complete message within {} s", READ_WAIT.as_secs()))
        }
        Err(LineError::Cancelled) => Delivery::Closing,
        // Клиент ушёл (своё пробуждение, обрыв) — отвечать некому.
        Err(LineError::Closed | LineError::Io(_)) => return,
    };
    if let Delivery::Refused(e) = &reply {
        tracing::warn!("single instance: refused a forwarded launch: {e}");
    }
    if let Err(e) = conn.write_all(&encode_reply(&reply)) {
        tracing::debug!("single instance: reply not sent: {e}");
    }
}

fn deliver(
    paths: Vec<PathBuf>,
    post: &dyn Fn(Forwarded) -> bool,
    stop: &AtomicBool,
    ack_wait: Duration,
) -> Delivery {
    let ack = Arc::new(Ack { state: Mutex::new(AckState::Waiting), cond: Condvar::new() });
    if !post(Forwarded { paths, ack: Arc::clone(&ack) }) {
        return Delivery::Closing;
    }
    ack.wait(ack_wait, stop)
}

// ---- протокол ----

#[derive(Debug, Serialize, Deserialize)]
struct Request {
    v: u32,
    cwd: String,
    args: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Reply {
    v: u32,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn encode_request(cwd: &Path, paths: &[PathBuf]) -> io::Result<Vec<u8>> {
    let utf8 = |p: &Path| {
        p.to_str().map(str::to_owned).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the path {} is not valid Unicode", p.display()),
            )
        })
    };
    if !cwd.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cwd is not absolute"));
    }
    let req = Request {
        v: PROTOCOL_VERSION,
        cwd: utf8(cwd)?,
        args: paths.iter().map(|p| utf8(p)).collect::<io::Result<_>>()?,
    };
    let mut msg = serde_json::to_vec(&req).map_err(io::Error::other)?;
    msg.push(b'\n');
    if msg.len() > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the arguments take {} bytes; one launch forwards at most {} KiB",
                msg.len(),
                MAX_MESSAGE / 1024
            ),
        ));
    }
    Ok(msg)
}

/// Пути запроса: относительные — от `cwd` второго процесса.
fn parse_request(line: &[u8]) -> Result<Vec<PathBuf>, String> {
    let req: Request =
        serde_json::from_slice(line).map_err(|e| format!("malformed request: {e}"))?;
    if req.v != PROTOCOL_VERSION {
        return Err(format!(
            "protocol version {} is not supported (this VectRE speaks {PROTOCOL_VERSION})",
            req.v
        ));
    }
    let cwd = PathBuf::from(req.cwd);
    if !cwd.is_absolute() {
        return Err(format!("cwd {} is not absolute", cwd.display()));
    }
    Ok(req
        .args
        .into_iter()
        .filter(|a| !a.is_empty())
        .map(|a| {
            let p = PathBuf::from(a);
            if p.is_absolute() { p } else { cwd.join(p) }
        })
        .collect())
}

fn encode_reply(d: &Delivery) -> Vec<u8> {
    let (ok, code, error) = match d {
        Delivery::Accepted => (true, None, None),
        Delivery::Closing => (false, Some("closing"), None),
        Delivery::Busy => (false, Some("busy"), None),
        Delivery::Refused(e) => (false, Some("refused"), Some(e.clone())),
    };
    let reply = Reply { v: PROTOCOL_VERSION, ok, code: code.map(str::to_owned), error };
    let mut msg = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{\"v\":1,\"ok\":false}".to_vec());
    msg.push(b'\n');
    msg
}

fn decode_reply(line: &[u8]) -> io::Result<Delivery> {
    let reply: Reply = serde_json::from_slice(line)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("malformed reply: {e}")))?;
    if reply.ok {
        return Ok(Delivery::Accepted);
    }
    Ok(match reply.code.as_deref() {
        Some("closing") => Delivery::Closing,
        Some("busy") => Delivery::Busy,
        _ => Delivery::Refused(reply.error.unwrap_or_else(|| "refused".to_owned())),
    })
}

// ---- чтение строки с пределом ----

#[derive(Debug)]
enum LineError {
    TooLarge,
    TimedOut,
    Cancelled,
    /// Конец потока до `\n`.
    Closed,
    Io(io::Error),
}

impl LineError {
    fn into_io(self, what: &str) -> io::Error {
        match self {
            Self::Io(e) => e,
            Self::TooLarge => io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{what} exceeds {MAX_MESSAGE} bytes"),
            ),
            Self::TimedOut => io::Error::new(io::ErrorKind::TimedOut, format!("no {what} in time")),
            Self::Cancelled => io::Error::new(io::ErrorKind::Interrupted, "cancelled"),
            Self::Closed => io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("the channel closed before {what}"),
            ),
        }
    }
}

/// Поток с чтением «что есть, не дольше срока».
trait ReadSome {
    /// `Ok(0)` — конец потока; `TimedOut` — срок; `Interrupted` — `cancel`.
    fn read_some(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize>;
}

/// Одна строка до `\n` (без него), не длиннее [`MAX_MESSAGE`] с ним.
fn read_line(
    conn: &mut impl ReadSome,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, LineError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if pos + 1 > MAX_MESSAGE {
                return Err(LineError::TooLarge);
            }
            buf.truncate(pos);
            return Ok(buf);
        }
        if buf.len() >= MAX_MESSAGE {
            return Err(LineError::TooLarge);
        }
        let want = chunk.len().min(MAX_MESSAGE + 1 - buf.len());
        match conn.read_some(&mut chunk[..want], deadline, cancel) {
            Ok(0) => return Err(LineError::Closed),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(LineError::TimedOut),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(LineError::Cancelled),
            Err(e) => return Err(LineError::Io(e)),
        }
    }
}

fn cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_follows_the_exe_and_the_user() {
        let a = InstanceName::derive(Path::new(r"C:\VectRE\vect-ui.exe"), "S-1-5-21-1");
        let b = InstanceName::derive(Path::new(r"D:\Other\vect-ui.exe"), "S-1-5-21-1");
        let c = InstanceName::derive(Path::new(r"C:\VectRE\vect-ui.exe"), "S-1-5-21-2");
        assert_ne!(a, b, "two installations do not share a lock");
        assert_ne!(a, c, "two users do not share a lock");
        assert_eq!(a, InstanceName::derive(Path::new(r"C:\VectRE\vect-ui.exe"), "S-1-5-21-1"));
        assert!(a.key().starts_with("VectRE.Gui.") && a.key().len() == "VectRE.Gui.".len() + 16);
        if cfg!(windows) {
            let upper = InstanceName::derive(Path::new(r"C:\VECTRE\VECT-UI.EXE"), "S-1-5-21-1");
            assert_eq!(a, upper, "Windows paths are case-insensitive");
        }
        assert!(InstanceName::new("ok.name_1-2").is_ok());
        assert!(InstanceName::new(r"bad\name").is_err());
        assert!(InstanceName::new("").is_err());
    }

    #[test]
    fn a_request_round_trips_and_relative_args_resolve_against_cwd() {
        let cwd = std::env::temp_dir();
        let abs = cwd.join("abs.exe");
        let msg = encode_request(&cwd, &[abs.clone(), PathBuf::from("rel.dll")]).unwrap();
        assert_eq!(msg.last(), Some(&b'\n'));
        let paths = parse_request(&msg[..msg.len() - 1]).unwrap();
        assert_eq!(paths, vec![abs, cwd.join("rel.dll")]);
    }

    #[test]
    fn bad_requests_are_refused_with_a_reason() {
        assert!(parse_request(b"not json").unwrap_err().contains("malformed"));
        let v2 = br#"{"v":2,"cwd":"/","args":[]}"#;
        assert!(parse_request(v2).unwrap_err().contains("version 2"));
        let rel = br#"{"v":1,"cwd":"relative","args":["a"]}"#;
        assert!(parse_request(rel).unwrap_err().contains("not absolute"));
        assert!(encode_request(Path::new("relative"), &[]).is_err());
    }

    #[test]
    fn a_request_over_the_limit_is_not_built() {
        let cwd = std::env::temp_dir();
        let long = PathBuf::from("x".repeat(MAX_MESSAGE));
        let e = encode_request(&cwd, &[long]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("64 KiB"), "{e}");
    }

    #[test]
    fn replies_round_trip() {
        for d in [
            Delivery::Accepted,
            Delivery::Closing,
            Delivery::Busy,
            Delivery::Refused("why".to_owned()),
        ] {
            let msg = encode_reply(&d);
            assert_eq!(decode_reply(&msg[..msg.len() - 1]).unwrap(), d);
        }
        assert!(decode_reply(b"{").is_err());
    }

    /// Поток из готовых кусков: проверка предела и конца без канала.
    struct Chunks(Vec<Vec<u8>>);

    impl ReadSome for Chunks {
        fn read_some(
            &mut self,
            buf: &mut [u8],
            _deadline: Instant,
            _cancel: Option<&AtomicBool>,
        ) -> io::Result<usize> {
            let Some(first) = self.0.first_mut() else {
                return Ok(0);
            };
            let n = first.len().min(buf.len());
            buf[..n].copy_from_slice(&first[..n]);
            first.drain(..n);
            if first.is_empty() {
                self.0.remove(0);
            }
            Ok(n)
        }
    }

    #[test]
    fn a_line_is_read_up_to_the_limit_and_no_further() {
        let far = Instant::now() + Duration::from_secs(5);
        let mut ok = Chunks(vec![b"ab".to_vec(), b"c\nrest".to_vec()]);
        assert_eq!(read_line(&mut ok, far, None).unwrap(), b"abc");

        let mut exact = vec![b'x'; MAX_MESSAGE - 1];
        exact.push(b'\n');
        assert_eq!(read_line(&mut Chunks(vec![exact]), far, None).unwrap().len(), MAX_MESSAGE - 1);

        let mut over = vec![b'x'; MAX_MESSAGE];
        over.push(b'\n');
        assert!(matches!(read_line(&mut Chunks(vec![over]), far, None), Err(LineError::TooLarge)));
        let endless = vec![vec![b'y'; 4096]; 40];
        assert!(matches!(read_line(&mut Chunks(endless), far, None), Err(LineError::TooLarge)));
        assert!(matches!(
            read_line(&mut Chunks(vec![b"no newline".to_vec()]), far, None),
            Err(LineError::Closed)
        ));
    }

    #[test]
    fn an_ack_is_decided_once() {
        let stop = AtomicBool::new(false);
        let ack = Arc::new(Ack { state: Mutex::new(AckState::Waiting), cond: Condvar::new() });
        let fwd = Forwarded { paths: vec![PathBuf::from("a")], ack: Arc::clone(&ack) };
        assert_eq!(ack.wait(Duration::from_millis(20), &stop), Delivery::Busy);
        assert_eq!(fwd.accept(), None, "the listener gave up: nothing is opened");

        let ack = Arc::new(Ack { state: Mutex::new(AckState::Waiting), cond: Condvar::new() });
        let fwd = Forwarded { paths: vec![PathBuf::from("b")], ack: Arc::clone(&ack) };
        assert_eq!(fwd.accept(), Some(vec![PathBuf::from("b")]));
        assert_eq!(ack.wait(Duration::from_millis(20), &stop), Delivery::Accepted);

        let ack = Arc::new(Ack { state: Mutex::new(AckState::Waiting), cond: Condvar::new() });
        drop(Forwarded { paths: vec![], ack: Arc::clone(&ack) });
        assert_eq!(ack.wait(Duration::from_millis(20), &stop), Delivery::Closing);
    }
}
