//! Мост `vectre-mcp --stdio` (MCP-1, дизайн 2026-10-05 §4.2): одна
//! регистрация у клиента на оба случая — с GUI и без, и на переходы между
//! ними, пока клиент держит процесс.
//!
//! Клиент (Claude Code, Cursor) запускает `vectre-mcp --stdio`. Перед каждой
//! строкой JSON-RPC со stdin мост читает файл обнаружения
//! ([`crate::discovery`]; маленький файл и проверка pid — дёшево) и решает,
//! кто ответит:
//!
//! - **живой GUI с включённым хостом** — строка уходит `POST` на
//!   `http://127.0.0.1:<порт>/mcp` с ключом моста, ответ (JSON или SSE)
//!   возвращается строкой в stdout (`bridge/gui.rs`);
//! - **иначе** — отдельный сервер в этом же процессе (`bridge/local.rs`): тот же
//!   [`crate::VectServer`], что у `--headless`, за трубой в памяти. Он
//!   создаётся при первой нужде и живёт до конца процесса: его образы
//!   переживают визит к GUI.
//!
//! Хост сменился (GUI закрыли, GUI запустили, GUI перезапустили) — мост
//! повторяет у нового хоста рукопожатие клиента (`initialize` и
//! `notifications/initialized`; ответ на повтор клиенту не идёт), и
//! следующий вызов отвечает уже он: без «переподключите MCP-сервер».
//! Образы, открытые у прежнего хоста, у нового не открыты — инструмент
//! ответит своим обычным отказом «нет такого образа», а мост допишет к
//! ответам-ошибкам и к `server_info` заметку о смене хоста, пока первый
//! успешный вызов её не снимет. `server_info` отвечает тот хост, что
//! ответил на самом деле.
//!
//! - **Смена — одна за раз** (`switching`): конкурентные вызовы не откроют
//!   у GUI двух сессий моста.
//! - **Повтор запроса** — только когда он точно не дошёл: соединение не
//!   установлено или хост не знает сессию (`404`) — тогда вызов не
//!   выполнялся. Связь порвалась после отправки — запрос (может быть
//!   `rename`) не повторяется: ответ-ошибка «мог примениться, проверьте».
//! - **Уведомления сервера → клиенту** (MCP-2, MCP-01): что GUI-хост шлёт в
//!   ответе на запрос (SSE), мост пересылает построчно; что он шлёт потоком
//!   сессии (`GET`: `resources/updated` подписки на кольцо изменений, ход
//!   задач старых протоколов) — тоже: у сессии моста открыт свой `GET`
//!   (`bridge/gui.rs`), он живёт, пока жив маршрут. Встроенный сервер
//!   пишет в ту же трубу, что и ответы.
//! - **Каталог инструментов** (MCP-2, MCP-01): оба хоста объявляют
//!   `tools.listChanged`; когда хост за мостом сменился (GUI закрыли,
//!   запустили, перезапустили другой сборкой), мост пишет клиенту
//!   `notifications/tools/list_changed` — клиент перечитывает `tools/list`
//!   (у отдельного сервера нет `gui_*`, у новой сборки GUI могут быть новые
//!   поля), а не живёт с каталогом, полученным при подключении.
//! - **EOF stdin** — сначала ответы на уже начатые вызовы к GUI (не дольше
//!   [`EOF_DRAIN`]), затем `DELETE` сессии у GUI (не копить их), конец
//!   встроенного сервера и выход: сирот нет.
//! - Имя агента — `--name` (заголовок [`crate::caller::AGENT_HEADER`]),
//!   иначе `clientInfo` клиента; pid моста — [`crate::caller::BRIDGE_HEADER`].

mod gui;
mod local;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::discovery::{self, GuiHost};

/// Отдельный сервер для встроенного режима: зовётся один раз, когда GUI
/// нет впервые.
pub type LocalServer = Arc<dyn Fn() -> crate::VectServer + Send + Sync>;

/// Что мосту нужно знать.
#[derive(Clone)]
pub struct BridgeConfig {
    /// Файл обнаружения — читается перед каждым вызовом.
    pub discovery: PathBuf,
    /// Имя агента (`--name`).
    pub name: Option<String>,
    /// Отдельный сервер на случай «GUI нет».
    pub local: LocalServer,
}

/// Живой GUI с включённым хостом по файлу обнаружения.
#[must_use]
pub fn find_gui(discovery_path: &std::path::Path) -> Option<GuiHost> {
    discovery::read_live(discovery_path).filter(|g| g.url().is_some() && g.bridge_key.is_some())
}

/// Кто отвечает.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    /// GUI-хост: процесс (pid, время создания), адрес и ключ моста.
    Gui(GuiId),
    /// Отдельный сервер в этом процессе.
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuiId {
    pid: u32,
    created: u64,
    url: String,
    key: String,
}

impl GuiId {
    fn of(g: &GuiHost) -> Self {
        Self {
            pid: g.pid,
            created: g.created,
            url: g.url().unwrap_or_default(),
            key: g.bridge_key.clone().unwrap_or_default(),
        }
    }
}

impl Host {
    fn describe(&self) -> String {
        match self {
            Self::Gui(g) => format!("the MCP host of the VectRE GUI (pid {}, {})", g.pid, g.url),
            Self::Local => "a standalone vectre-mcp inside this stdio bridge".to_owned(),
        }
    }
}

/// Текущий маршрут. `generation` растёт на каждой смене — вызов, начатый
/// при старом маршруте, узнаёт, что его уже сменили.
#[derive(Debug)]
struct Route {
    host: Host,
    generation: u64,
    /// Сессия старого протокола у GUI-хоста.
    session: Option<String>,
    protocol: Option<String>,
}

/// Рукопожатие клиента — повторить у нового хоста.
#[derive(Debug, Default)]
struct Hello {
    init: Option<String>,
    initialized: Option<String>,
    /// Клиент уже получил ответ на `initialize` — повтор у нового хоста
    /// нужен (до того его `initialize` сам дойдёт до хоста).
    answered: bool,
}

/// Префикс `id` повторного `initialize`: ответ на него клиенту не идёт.
const REPLAY_ID: &str = "vectre-bridge-hello-";

/// MCP-01: уведомление клиенту — хост сменился, каталог инструментов тоже.
const LIST_CHANGED: &str = r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;

/// Ошибка JSON-RPC на запрос `id`.
fn rpc_error(id: &Value, text: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32000, "message": text }
    })
    .to_string()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Bridge {
    http: reqwest::Client,
    out: tokio::sync::Mutex<tokio::io::Stdout>,
    name: Option<String>,
    discovery: PathBuf,
    local_server: LocalServer,
    route: Mutex<Route>,
    /// Смена маршрута — одна за раз.
    switching: tokio::sync::Mutex<()>,
    hello: Mutex<Hello>,
    local: tokio::sync::OnceCell<local::Local>,
    /// Заметка о смене хоста — к ответам-ошибкам и `server_info`.
    note: Mutex<Option<String>>,
    /// `tools/call` в полёте: `id` (JSON) → имя инструмента.
    calls: Mutex<HashMap<String, String>>,
    replays: std::sync::atomic::AtomicU64,
    /// GUI, отказавший мосту, и когда: не стучаться к нему на каждом вызове.
    refused: Mutex<Option<(GuiId, std::time::Instant)>>,
    /// MCP-01: поток `GET` сессии моста у GUI-хоста (уведомления сервера).
    listener: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Сколько после EOF stdin ждать ответов на начатые вызовы к GUI. Клиент,
/// который написал запросы и закрыл stdin, всё ещё читает stdout: ответ ему
/// не теряется. Потолок — длинный опрос `gui_context` (30 с) с запасом;
/// что не уложилось, обрывается.
const EOF_DRAIN: Duration = Duration::from_secs(60);

/// Сколько не стучаться к GUI-хосту, отказавшему в рукопожатии.
const REFUSED_BACKOFF: Duration = Duration::from_secs(5);

impl Bridge {
    fn route(&self) -> MutexGuard<'_, Route> {
        lock(&self.route)
    }

    async fn write_line(&self, line: &str) {
        let mut out = self.out.lock().await;
        let _ = out.write_all(line.as_bytes()).await;
        let _ = out.write_all(b"\n").await;
        let _ = out.flush().await;
    }

    /// Строка хоста → клиенту: ответ на повтор рукопожатия проглотить,
    /// заметку о смене хоста дописать.
    async fn emit(&self, line: &str) {
        if let Some(line) = self.decorate(line) {
            self.write_line(&line).await;
        }
    }

    /// `None` — строку клиенту не показывать.
    fn decorate(&self, line: &str) -> Option<String> {
        let line = line.trim();
        let Ok(mut v) = serde_json::from_str::<Value>(line) else {
            return Some(line.to_owned());
        };
        let Some(id) = v.get("id").cloned() else { return Some(line.to_owned()) };
        if id.as_str().is_some_and(|s| s.starts_with(REPLAY_ID)) {
            return None;
        }
        if v.get("result").is_none() && v.get("error").is_none() {
            return Some(line.to_owned()); // запрос сервера к клиенту
        }
        let tool = lock(&self.calls).remove(&id.to_string());
        let mut note = lock(&self.note);
        let Some(text) = note.clone() else { return Some(line.to_owned()) };
        if let Some(msg) = v.pointer_mut("/error/message")
            && let Some(m) = msg.as_str()
        {
            *msg = Value::String(format!("{m} — {text}"));
            return Some(v.to_string());
        }
        let Some(tool) = tool else { return Some(line.to_owned()) };
        let failed = v.pointer("/result/isError").and_then(Value::as_bool) == Some(true);
        if !failed && tool != "server_info" {
            *note = None; // первый успешный вызов у нового хоста
            return Some(line.to_owned());
        }
        if let Some(content) = v.pointer_mut("/result/content").and_then(Value::as_array_mut) {
            content.push(serde_json::json!({ "type": "text", "text": text }));
        }
        Some(v.to_string())
    }

    /// Куда звать сейчас по файлу обнаружения.
    fn wanted(&self) -> Host {
        let Some(id) = find_gui(&self.discovery).map(|g| GuiId::of(&g)) else {
            return Host::Local;
        };
        let refused = lock(&self.refused)
            .as_ref()
            .is_some_and(|(r, at)| *r == id && at.elapsed() < REFUSED_BACKOFF);
        if refused && self.route().host == Host::Local { Host::Local } else { Host::Gui(id) }
    }

    /// Маршрут на этот вызов: если файл обнаружения говорит о другом хосте
    /// (или `renew` — номер маршрута, чья сессия у GUI пропала), сменить его.
    async fn settle(self: &Arc<Self>, renew: Option<u64>) -> (Host, u64) {
        let fits = |r: &Route, want: &Host| r.host == *want && renew != Some(r.generation);
        {
            let want = self.wanted();
            let r = self.route();
            if fits(&r, &want) {
                return (r.host.clone(), r.generation);
            }
        }
        let _one = self.switching.lock().await;
        let want = self.wanted();
        let (cur, generation) = {
            let r = self.route();
            if fits(&r, &want) {
                return (r.host.clone(), r.generation);
            }
            (r.host.clone(), r.generation)
        };
        let (host, session, protocol) = match &want {
            Host::Gui(id) => match self.attach_gui(id).await {
                Ok((s, p)) => (want.clone(), s, p),
                Err(e) => {
                    tracing::warn!("the VectRE GUI host at {} refused the bridge: {e}", id.url);
                    *lock(&self.refused) = Some((id.clone(), std::time::Instant::now()));
                    if cur == Host::Local {
                        return (cur, generation);
                    }
                    self.attach_local().await;
                    (Host::Local, None, None)
                }
            },
            Host::Local => {
                self.attach_local().await;
                (Host::Local, None, None)
            }
        };
        if host != cur && lock(&self.hello).answered {
            let text = format!(
                "note from the stdio bridge: the VectRE host behind this MCP server changed — \
                 calls were served by {}, now by {}. Images opened before the change are not \
                 open here (call `images`, `open(path)` again); the tool list is the one this \
                 client got at connect time (`gui_*` tools exist only in the GUI host).",
                cur.describe(),
                host.describe()
            );
            tracing::info!("{text}");
            *lock(&self.note) = Some(text);
        }
        let changed = host != cur && lock(&self.hello).answered;
        let generation = {
            let mut r = self.route();
            r.generation = generation + 1;
            r.host = host.clone();
            r.session = session;
            r.protocol = protocol;
            r.generation
        };
        // MCP-01: поток уведомлений — у нового маршрута; клиенту — каталог
        // инструментов сменился вместе с хостом.
        self.listen(generation);
        if changed {
            self.write_line(LIST_CHANGED).await;
        }
        (host, generation)
    }

    /// Строку — хосту `host` (маршрут `generation`). Встроенный сервер —
    /// запись в трубу (по порядку строк); GUI — HTTP.
    async fn send(self: &Arc<Self>, line: String, msg: Value, host: Host, generation: u64) {
        match host {
            Host::Local => self.to_local(&line, &msg).await,
            Host::Gui(_) => self.to_gui(line, msg, generation).await,
        }
    }

    /// Конец stdin: закрыть сессию у GUI, остановить встроенный сервер.
    async fn close(&self) {
        let gui = {
            let r = self.route();
            match &r.host {
                Host::Gui(id) => r.session.clone().map(|s| (id.clone(), s)),
                Host::Local => None,
            }
        };
        if let Some(listener) = lock(&self.listener).take() {
            listener.abort();
        }
        if let Some((id, session)) = gui {
            self.delete_session(&id, &session).await;
        }
        if let Some(local) = self.local.get() {
            local.shutdown().await;
        }
    }
}

/// Проксировать stdin/stdout до EOF stdin: к GUI-хосту, когда он есть, к
/// встроенному отдельному серверу — когда нет.
///
/// # Errors
/// HTTP-клиент не создался; чтение stdin упало.
pub async fn proxy(cfg: BridgeConfig) -> anyhow::Result<()> {
    let http = reqwest::Client::builder().connect_timeout(Duration::from_secs(2)).build()?;
    let bridge = Arc::new(Bridge {
        http,
        out: tokio::sync::Mutex::new(tokio::io::stdout()),
        name: cfg.name,
        discovery: cfg.discovery,
        local_server: cfg.local,
        route: Mutex::new(Route {
            host: Host::Local,
            generation: 0,
            session: None,
            protocol: None,
        }),
        switching: tokio::sync::Mutex::new(()),
        hello: Mutex::new(Hello::default()),
        local: tokio::sync::OnceCell::new(),
        note: Mutex::new(None),
        calls: Mutex::new(HashMap::new()),
        replays: std::sync::atomic::AtomicU64::new(0),
        refused: Mutex::new(None),
        listener: Mutex::new(None),
    });
    let mut first = true;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut running = tokio::task::JoinSet::new();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_owned();
        if line.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            tracing::warn!("not JSON-RPC on stdin: {line:.80}");
            continue;
        };
        let method = msg.get("method").and_then(Value::as_str);
        match method {
            Some("initialize") => lock(&bridge.hello).init = Some(line.clone()),
            Some("notifications/initialized") => {
                lock(&bridge.hello).initialized = Some(line.clone());
            }
            Some("tools/call") => {
                if let (Some(id), Some(name)) =
                    (msg.get("id"), msg.pointer("/params/name").and_then(Value::as_str))
                {
                    lock(&bridge.calls).insert(id.to_string(), name.to_owned());
                }
            }
            _ => {}
        }
        let (host, generation) = if first {
            first = false;
            bridge.first_route().await
        } else {
            bridge.settle(None).await
        };
        // Встроенному серверу — по порядку строк, здесь же; рукопожатие с
        // GUI — тоже здесь (следующие запросы ждут его сессию); остальное к
        // GUI — конкурентно.
        if host == Host::Local || method == Some("initialize") {
            bridge.send(line, msg, host, generation).await;
        } else {
            let b = Arc::clone(&bridge);
            running.spawn(async move { b.send(line, msg, host, generation).await });
        }
        while running.try_join_next().is_some() {}
    }
    let drained =
        tokio::time::timeout(EOF_DRAIN, async { while running.join_next().await.is_some() {} })
            .await;
    if drained.is_err() {
        tracing::warn!(
            left = running.len(),
            "stdin closed: calls still running after the drain are cut"
        );
    }
    bridge.close().await;
    running.abort_all();
    Ok(())
}

impl Bridge {
    /// Первый маршрут: GUI по файлу — без рукопожатия (его пришлёт клиент);
    /// иначе встроенный сервер.
    async fn first_route(self: &Arc<Self>) -> (Host, u64) {
        let host = self.wanted();
        match &host {
            Host::Gui(id) => {
                tracing::info!(url = %id.url, gui_pid = id.pid, "stdio bridge to the VectRE GUI")
            }
            Host::Local => {
                tracing::info!(
                    "serving over stdio (standalone: no VectRE GUI with its MCP host is running)"
                );
                self.attach_local().await;
            }
        }
        let mut r = self.route();
        r.host = host.clone();
        r.generation = 1;
        (host, 1)
    }
}
