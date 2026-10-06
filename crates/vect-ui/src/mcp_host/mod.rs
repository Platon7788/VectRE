//! GUI-хост MCP (стадия MG, спек `docs/superpowers/specs/2026-09-29-mg-mcp-in-gui-design.md`
//! §3, §13, §14): запущенный GUI отдаёт MCP на `127.0.0.1` — те же
//! инструменты, что `vectre-mcp`, над вкладками, базой salsa и проектом GUI.
//!
//! **Выключен по умолчанию** (`[mcp] gui`): сетевой слушатель — только по
//! явному согласию; выключенный хост не держит ни runtime, ни потоков, ни
//! связи (память и CPU GUI — как до MG).
//!
//! **Жизненный цикл — на своём потоке.** Запуск (runtime tokio: 2 потока
//! `vect-mcp-io`, стек 8 МиБ; привязка порта) и остановка (связь закрыта →
//! идущие вызовы получают ошибку, приём остановлен, ответы в полёте
//! дописываются не дольше [`GRACE`], затем runtime гасится не дольше
//! [`GRACE`]) исполняет поток `vect-mcp-host` по командам из [`McpHost`]:
//! UI-поток не ждёт ни привязки, ни слива соединений; перезапуск (смена
//! порта, новый токен) — «стоп, потом старт» строго по порядку, и порт
//! прежнего слушателя уже свободен. Итог — [`HostStatus`], UI читает его
//! раз в кадр; занятый порт — `Failed` с текстом, не паника.
//!
//! Чтения агента идут в пул GUI ([`link`]), команды — в `App`
//! (`app/agent.rs`), контекст — [`context`].

pub(crate) mod context;
pub(crate) mod journal;
pub(crate) mod link;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use vect_mcp::{HttpConfig, VectServer, Workspace};

pub(crate) use journal::McpJournal;
pub(crate) use link::{Bridge, Envelope, UiLink};

/// Общий будильник UI.
pub(crate) type Waker = Arc<dyn Fn() + Send + Sync>;

/// Стек потоков runtime хоста — как у `vectre-mcp` (`THREAD_STACK`) и пула
/// GUI: сами инструменты на потоках tokio не считают, но разбор и печать
/// ответа идут там.
const THREAD_STACK: usize = 8 << 20;

/// Потоков ввода-вывода у runtime хоста (спек MG §3): чтения — в пуле GUI.
const IO_THREADS: usize = 2;

/// Предел слива ответов в полёте и затем гашения runtime (спек MG §13).
pub(crate) const GRACE: Duration = Duration::from_secs(2);

/// Что запускать: порт на `127.0.0.1` (`0` — любой свободный, тесты) и
/// токен (`None` — явное «без токена»). MCP-1: ключи агентов из
/// `credentials.json` (путь — `None` у харнесса: файлы пользователя тесты
/// не трогают), ключ моста `vectre-mcp --stdio` (новый на каждый запуск,
/// в файле обнаружения) и учёт сессий — общий с консолью.
#[derive(Debug, Clone)]
pub(crate) struct HostConfig {
    pub(crate) port: u16,
    pub(crate) token: Option<String>,
    pub(crate) credentials: Option<std::path::PathBuf>,
    pub(crate) bridge_key: Option<String>,
    pub(crate) sessions: Arc<vect_mcp::sessions::SessionBook>,
}

impl PartialEq for HostConfig {
    /// Перезапуск нужен при смене порта, токена или файла ключей; ключ
    /// моста и учёт — не повод.
    fn eq(&self, other: &Self) -> bool {
        self.port == other.port
            && self.token == other.token
            && self.credentials == other.credentials
    }
}

/// Состояние хоста для UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostStatus {
    Off,
    Starting,
    Running {
        addr: SocketAddr,
    },
    /// Не запустился (порт занят, негодный токен); настройка остаётся
    /// включённой, повтор — «Перезапустить».
    Failed(String),
    Stopping,
}

enum Ctl {
    Start { cfg: HostConfig, link: Arc<UiLink>, journal: Arc<McpJournal> },
    Stop,
}

/// Состояние хоста и счёт отправленных команд (F27): итог команды
/// (`Running`, `Failed`, `Off`) поток пишет, только если за ней ничего не
/// отправлено, — иначе устаревший итог («слушает» после «выключить»)
/// виден, пока поток не дошёл до следующей; переход же
/// (`Starting` / `Stopping`) пишет отправитель сразу.
struct Shared {
    status: HostStatus,
    sent: u64,
}

/// Хост (см. модуль): команды — потоку `vect-mcp-host`.
pub(crate) struct McpHost {
    ctl: Option<mpsc::Sender<Ctl>>,
    status: Arc<Mutex<Shared>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl McpHost {
    /// Поток хоста; слушателя ещё нет (`Off`). `wake` — после каждой смены
    /// состояния.
    pub(crate) fn spawn(wake: Waker) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let status = Arc::new(Mutex::new(Shared { status: HostStatus::Off, sent: 0 }));
        let thread = thread::Builder::new().name("vect-mcp-host".to_owned()).spawn({
            let status = Arc::clone(&status);
            move || control(&rx, &status, &*wake)
        })?;
        Ok(Self { ctl: Some(tx), status, thread: Some(thread) })
    }

    /// Запустить (или перезапустить с новым `cfg`) — не ждёт. Каждый вызов
    /// сервера — запись в `journal` (MG-6, канал «MCP» консоли).
    pub(crate) fn start(&self, cfg: HostConfig, link: Arc<UiLink>, journal: Arc<McpJournal>) {
        self.send(Ctl::Start { cfg, link, journal }, HostStatus::Starting);
    }

    /// Остановить слушатель — не ждёт; до его остановки — `Stopping`.
    pub(crate) fn stop(&self) {
        self.send(Ctl::Stop, HostStatus::Stopping);
    }

    /// Команда потоку и переход `to` — под одним замком со счётом команд.
    fn send(&self, ctl: Ctl, to: HostStatus) {
        let mut shared = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(tx) = &self.ctl else { return };
        if tx.send(ctl).is_err() {
            tracing::warn!("MCP host thread is gone");
            shared.status = HostStatus::Off;
            return;
        }
        shared.sent += 1;
        shared.status = to;
    }

    pub(crate) fn status(&self) -> HostStatus {
        self.status.lock().unwrap_or_else(PoisonError::into_inner).status.clone()
    }

    /// Выход из GUI: остановить слушатель и дождаться потока хоста не
    /// дольше `bound`. `false` — не дождались (поток умрёт с процессом).
    pub(crate) fn shutdown(&mut self, bound: Duration) -> bool {
        self.send(Ctl::Stop, HostStatus::Stopping);
        // Закрытый канал — поток выходит после остановки.
        self.ctl = None;
        let Some(thread) = self.thread.take() else { return true };
        let deadline = Instant::now() + bound;
        while !thread.is_finished() {
            if Instant::now() >= deadline {
                tracing::warn!("MCP host did not stop in {bound:?}; exiting anyway");
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        thread.join().is_ok()
    }
}

impl Drop for McpHost {
    fn drop(&mut self) {
        // Без ожидания: поток сам остановит слушатель, увидев закрытый канал.
        self.ctl = None;
    }
}

/// Запущенный слушатель.
struct Running {
    runtime: tokio::runtime::Runtime,
    link: Arc<UiLink>,
    server: VectServer,
    /// Сигнал «перестать принимать» axum.
    accept_stop: CancellationToken,
    /// Токен остановки сервера: транспорт SDK и переписи.
    server_stop: CancellationToken,
    serve: tokio::task::JoinHandle<()>,
}

/// Итог команды номер `done` — если она последняя отправленная (см.
/// [`Shared`]); `None` — всегда (поток выходит).
fn set(shared: &Mutex<Shared>, to: HostStatus, done: Option<u64>, wake: &dyn Fn()) {
    let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
    if done.is_none_or(|n| n == s.sent) {
        s.status = to;
    }
    drop(s);
    wake();
}

/// Цикл потока хоста: команды по порядку; канал закрыт — остановить и
/// выйти.
fn control(rx: &mpsc::Receiver<Ctl>, status: &Mutex<Shared>, wake: &dyn Fn()) {
    let mut running: Option<Running> = None;
    let mut done = 0u64;
    while let Ok(ctl) = rx.recv() {
        done += 1;
        if let Some(r) = running.take() {
            stop(r);
        }
        match ctl {
            Ctl::Start { cfg, link, journal } => match start(&cfg, link, journal) {
                Ok(r) => {
                    let addr = r.addr();
                    tracing::info!("MCP host: listening on http://{addr}/mcp");
                    running = Some(r.running);
                    set(status, HostStatus::Running { addr }, Some(done), wake);
                }
                Err(e) => {
                    tracing::warn!("MCP host did not start: {e}");
                    set(status, HostStatus::Failed(e), Some(done), wake);
                }
            },
            Ctl::Stop => set(status, HostStatus::Off, Some(done), wake),
        }
    }
    if let Some(r) = running.take() {
        stop(r);
    }
    set(status, HostStatus::Off, None, wake);
}

struct Started {
    running: Running,
    addr: SocketAddr,
}

impl Started {
    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// Текст отказа привязки: занятый порт — называется прямо.
fn bind_error(port: u16, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "127.0.0.1:{port} is busy (another VectRE or vectre-mcp?): choose another port in \
             Settings → MCP"
        )
    } else {
        format!("127.0.0.1:{port}: {e}")
    }
}

fn start(cfg: &HostConfig, link: Arc<UiLink>, journal: Arc<McpJournal>) -> Result<Started, String> {
    if let Some(token) = &cfg.token {
        vect_mcp::http::check_token(token)
            .map_err(|e| format!("{e}: regenerate the token in Settings → MCP"))?;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(IO_THREADS)
        .thread_name("vect-mcp-io")
        .thread_stack_size(THREAD_STACK)
        .enable_all()
        .build()
        .map_err(|e| format!("the MCP runtime: {e}"))?;
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, cfg.port)))
        .map_err(|e| bind_error(cfg.port, &e))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let server_stop = CancellationToken::new();
    let ws = Arc::new(Workspace::gui(Arc::clone(&link) as Arc<dyn vect_mcp::GuiLink>));
    let keys =
        cfg.credentials.as_deref().map(|p| Arc::new(vect_mcp::credentials::Credentials::load(p)));
    let door = match (&cfg.token, keys.as_ref().is_some_and(|k| !k.is_empty())) {
        (Some(_), true) => "token+keys",
        (Some(_), false) => "token",
        (None, _) => "no-token",
    };
    let host = vect_mcp::HostInfo {
        listen: Some(addr),
        door,
        discovery: None,
        sessions: Some(Arc::clone(&cfg.sessions)),
        ..vect_mcp::HostInfo::default()
    };
    let server = VectServer::new(ws)
        .with_shutdown_token(server_stop.child_token())
        .with_journal(Arc::new(journal::JournalSink(journal)))
        .with_host_info(host);
    // «Без токена» (явная настройка) — дверь открыта всем, ключи не нужны.
    let open = cfg.token.is_none();
    let app = vect_mcp::router(
        server.clone(),
        HttpConfig {
            token: cfg.token.clone(),
            port: addr.port(),
            keys: if open { None } else { keys },
            bridge_key: if open { None } else { cfg.bridge_key.clone() },
            sessions: Some(Arc::clone(&cfg.sessions)),
            ..Default::default()
        },
    );
    let accept_stop = CancellationToken::new();
    let serve = runtime.spawn({
        let accept_stop = accept_stop.clone();
        async move {
            let served = axum::serve(listener, app)
                .with_graceful_shutdown(accept_stop.cancelled_owned())
                .await;
            if let Err(e) = served {
                tracing::warn!("MCP host: serving ended: {e}");
            }
        }
    });
    Ok(Started {
        running: Running { runtime, link, server, accept_stop, server_stop, serve },
        addr,
    })
}

/// Остановка (спек MG §13): связь закрыта — идущие вызовы получают «VectRE
/// GUI is closing» и дописываются; приём остановлен; соединения сливаются
/// не дольше [`GRACE`]; затем транспорт и задачи гасятся, runtime — не
/// дольше [`GRACE`].
fn stop(r: Running) {
    let Running { runtime, link, server, accept_stop, server_stop, serve } = r;
    link.close();
    accept_stop.cancel();
    let drained = runtime.block_on(async { tokio::time::timeout(GRACE, serve).await.is_ok() });
    if !drained {
        tracing::warn!("MCP host: connections still open after {GRACE:?} — closed");
    }
    server_stop.cancel();
    server.shutdown_tasks();
    runtime.shutdown_timeout(GRACE);
    tracing::info!("MCP host stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Хост без потока: команды копятся в канале, как у занятого потока.
    fn idle_host(status: HostStatus) -> (McpHost, mpsc::Receiver<Ctl>) {
        let (tx, rx) = mpsc::channel();
        let shared = Arc::new(Mutex::new(Shared { status, sent: 1 }));
        (McpHost { ctl: Some(tx), status: shared, thread: None }, rx)
    }

    /// F27: «выключить» видно сразу — не прежнее «слушает», пока поток не
    /// дошёл до команды (тест хоста принимал его за итог).
    #[test]
    fn stop_is_stopping_before_the_thread_takes_it() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let (host, rx) = idle_host(HostStatus::Running { addr });
        host.stop();
        assert_eq!(host.status(), HostStatus::Stopping);
        assert!(matches!(rx.try_recv(), Ok(Ctl::Stop)));
    }

    /// F27: итог команды, за которой отправлена следующая, не пишется —
    /// остаётся переход следующей; итог последней — пишется.
    #[test]
    fn a_superseded_result_is_not_shown() {
        let shared = Mutex::new(Shared { status: HostStatus::Stopping, sent: 2 });
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        set(&shared, HostStatus::Running { addr }, Some(1), &|| {});
        assert_eq!(shared.lock().unwrap().status, HostStatus::Stopping);
        set(&shared, HostStatus::Off, Some(2), &|| {});
        assert_eq!(shared.lock().unwrap().status, HostStatus::Off);
    }
}
