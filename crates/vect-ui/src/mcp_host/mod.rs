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
//! (`app_agent.rs`), контекст — [`context`].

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
/// токен (`None` — явное «без токена»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostConfig {
    pub(crate) port: u16,
    pub(crate) token: Option<String>,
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

/// Хост (см. модуль): команды — потоку `vect-mcp-host`.
pub(crate) struct McpHost {
    ctl: Option<mpsc::Sender<Ctl>>,
    status: Arc<Mutex<HostStatus>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl McpHost {
    /// Поток хоста; слушателя ещё нет (`Off`). `wake` — после каждой смены
    /// состояния.
    pub(crate) fn spawn(wake: Waker) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let status = Arc::new(Mutex::new(HostStatus::Off));
        let thread = thread::Builder::new().name("vect-mcp-host".to_owned()).spawn({
            let status = Arc::clone(&status);
            move || control(&rx, &status, &*wake)
        })?;
        Ok(Self { ctl: Some(tx), status, thread: Some(thread) })
    }

    /// Запустить (или перезапустить с новым `cfg`) — не ждёт. Каждый вызов
    /// сервера — запись в `journal` (MG-6, канал «MCP» консоли).
    pub(crate) fn start(&self, cfg: HostConfig, link: Arc<UiLink>, journal: Arc<McpJournal>) {
        *self.status.lock().unwrap_or_else(PoisonError::into_inner) = HostStatus::Starting;
        self.send(Ctl::Start { cfg, link, journal });
    }

    /// Остановить слушатель — не ждёт.
    pub(crate) fn stop(&self) {
        self.send(Ctl::Stop);
    }

    fn send(&self, ctl: Ctl) {
        if let Some(tx) = &self.ctl
            && tx.send(ctl).is_err()
        {
            tracing::warn!("MCP host thread is gone");
        }
    }

    pub(crate) fn status(&self) -> HostStatus {
        self.status.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Выход из GUI: остановить слушатель и дождаться потока хоста не
    /// дольше `bound`. `false` — не дождались (поток умрёт с процессом).
    pub(crate) fn shutdown(&mut self, bound: Duration) -> bool {
        self.send(Ctl::Stop);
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

fn set(status: &Mutex<HostStatus>, to: HostStatus, wake: &dyn Fn()) {
    *status.lock().unwrap_or_else(PoisonError::into_inner) = to;
    wake();
}

/// Цикл потока хоста: команды по порядку; канал закрыт — остановить и
/// выйти.
fn control(rx: &mpsc::Receiver<Ctl>, status: &Mutex<HostStatus>, wake: &dyn Fn()) {
    let mut running: Option<Running> = None;
    while let Ok(ctl) = rx.recv() {
        if let Some(r) = running.take() {
            set(status, HostStatus::Stopping, wake);
            stop(r);
        }
        match ctl {
            Ctl::Start { cfg, link, journal } => {
                set(status, HostStatus::Starting, wake);
                match start(&cfg, link, journal) {
                    Ok(r) => {
                        let addr = r.addr();
                        tracing::info!("MCP host: listening on http://{addr}/mcp");
                        running = Some(r.running);
                        set(status, HostStatus::Running { addr }, wake);
                    }
                    Err(e) => {
                        tracing::warn!("MCP host did not start: {e}");
                        set(status, HostStatus::Failed(e), wake);
                    }
                }
            }
            Ctl::Stop => set(status, HostStatus::Off, wake),
        }
    }
    if let Some(r) = running.take() {
        stop(r);
    }
    set(status, HostStatus::Off, wake);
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
    let server = VectServer::new(ws)
        .with_shutdown_token(server_stop.child_token())
        .with_journal(Arc::new(journal::JournalSink(journal)));
    let app = vect_mcp::router(
        server.clone(),
        HttpConfig { token: cfg.token.clone(), port: addr.port() },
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
