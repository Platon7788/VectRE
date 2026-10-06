//! Мост `vectre-mcp --stdio` → GUI-хост (MCP-1, дизайн 2026-10-05 §4.2):
//! одна регистрация у клиента на оба случая — с GUI и без.
//!
//! Клиент (Claude Code, Cursor) запускает `vectre-mcp --stdio`. При старте
//! мост читает файл обнаружения ([`crate::discovery`]): живой GUI с
//! включённым хостом — каждая строка JSON-RPC со stdin уходит `POST` на
//! `http://127.0.0.1:<порт>/mcp` с ключом моста, ответ (JSON или SSE)
//! возвращается строкой в stdout; иначе — тот же процесс работает отдельным
//! сервером (`main`). Агент в обоих случаях видит одно имя сервера, а
//! `server_info` говорит, какой хост перед ним.
//!
//! - **Сессия** старого протокола: `Mcp-Session-Id` и версия протокола из
//!   ответа на `initialize` идут в каждый следующий запрос.
//! - **GUI перезапустили** (соединение отвергнуто, `404` сессии): мост
//!   перечитывает файл, повторяет `initialize` клиента у нового хоста и
//!   один раз — сам запрос. Не вышло — ответ-ошибка с тем, что делать, а не
//!   тишина.
//! - **EOF stdin** — `DELETE` сессии (не копить их у GUI) и выход: сирот
//!   нет.
//! - Имя агента — `--name` (заголовок [`crate::caller::AGENT_HEADER`]),
//!   иначе `clientInfo` клиента; pid моста — [`crate::caller::BRIDGE_HEADER`].

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::caller::{AGENT_HEADER, BRIDGE_HEADER};
use crate::discovery::{self, GuiHost};

/// Что мосту нужно знать.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Живой GUI с хостом (из файла обнаружения).
    pub gui: GuiHost,
    /// Файл обнаружения — перечитать, если GUI перезапустили.
    pub discovery: PathBuf,
    /// Имя агента (`--name`).
    pub name: Option<String>,
}

/// Состояние связи с хостом.
#[derive(Debug, Default)]
struct Link {
    url: String,
    key: String,
    session: Option<String>,
    protocol: Option<String>,
    /// Строки клиента `initialize` и `notifications/initialized` — повторить
    /// у перезапущенного GUI.
    init: Option<String>,
    initialized: Option<String>,
}

struct Bridge {
    http: reqwest::Client,
    link: Mutex<Link>,
    out: tokio::sync::Mutex<tokio::io::Stdout>,
    name: Option<String>,
    discovery: PathBuf,
}

/// Живой GUI с включённым хостом по файлу обнаружения.
#[must_use]
pub fn find_gui(discovery_path: &std::path::Path) -> Option<GuiHost> {
    discovery::read_live(discovery_path).filter(|g| g.url().is_some() && g.bridge_key.is_some())
}

/// Ошибка JSON-RPC на запрос `id`.
fn rpc_error(id: &Value, text: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32000, "message": text }
    })
    .to_string()
}

impl Bridge {
    fn link(&self) -> std::sync::MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn write_line(&self, line: &str) {
        let mut out = self.out.lock().await;
        let _ = out.write_all(line.as_bytes()).await;
        let _ = out.write_all(b"\n").await;
        let _ = out.flush().await;
    }

    fn request(&self, body: String) -> reqwest::RequestBuilder {
        let link = self.link();
        let mut req = self
            .http
            .post(&link.url)
            .header("Authorization", format!("Bearer {}", link.key))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header(BRIDGE_HEADER, std::process::id().to_string())
            .body(body);
        if let Some(s) = &link.session {
            req = req.header("Mcp-Session-Id", s);
        }
        if let Some(p) = &link.protocol {
            req = req.header("MCP-Protocol-Version", p);
        }
        if let Some(n) = &self.name {
            req = req.header(AGENT_HEADER, n);
        }
        req
    }

    /// Переслать одну строку; ответы — в stdout.
    async fn forward(&self, line: String, msg: Value) {
        let id = msg.get("id").cloned();
        let is_init = msg.get("method").and_then(Value::as_str) == Some("initialize");
        let mut retried = false;
        loop {
            let sent = self.request(line.clone()).send().await;
            let gone = match &sent {
                Err(e) => e.is_connect() || e.is_request(),
                Ok(r) => r.status() == StatusCode::NOT_FOUND && self.link().session.is_some(),
            };
            if gone && !retried && !is_init {
                retried = true;
                if self.reattach().await {
                    continue;
                }
            }
            match sent {
                Ok(resp) => self.relay(resp, id.as_ref(), is_init).await,
                Err(e) => {
                    if let Some(id) = &id {
                        let url = self.link().url.clone();
                        let text = format!(
                            "the VectRE GUI at {url} does not answer ({e}); it was closed or its MCP \
                             host stopped. Start it (Settings → MCP → «MCP в GUI») and retry, or \
                             reconnect this MCP server to work without the GUI"
                        );
                        self.write_line(&rpc_error(id, &text)).await;
                    }
                }
            }
            return;
        }
    }

    /// Ответ хоста → строки stdout.
    async fn relay(&self, resp: reqwest::Response, id: Option<&Value>, is_init: bool) {
        let status = resp.status();
        if is_init
            && let Some(s) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok())
        {
            self.link().session = Some(s.to_owned());
        }
        if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT {
            return;
        }
        let sse = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.starts_with("text/event-stream"));
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            if let Some(id) = id {
                let text = format!("VectRE GUI answered HTTP {}: {}", status.as_u16(), body.trim());
                self.write_line(&rpc_error(id, &text)).await;
            }
            return;
        }
        if !sse {
            let body = resp.text().await.unwrap_or_default();
            self.note_protocol(&body, is_init);
            if !body.trim().is_empty() {
                self.write_line(body.trim()).await;
            }
            return;
        }
        let mut resp = resp;
        let mut buf = String::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            let normalized = buf.replace("\r\n", "\n");
            buf = normalized;
            while let Some(end) = buf.find("\n\n") {
                let event: String = buf.drain(..end + 2).collect();
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(|d| d.strip_prefix(' ').unwrap_or(d))
                    .collect();
                let data = data.join("\n");
                if data.trim().is_empty() {
                    continue;
                }
                self.note_protocol(&data, is_init);
                self.write_line(data.trim()).await;
            }
        }
    }

    /// Версия протокола из ответа на `initialize`.
    fn note_protocol(&self, body: &str, is_init: bool) {
        if !is_init {
            return;
        }
        let v: Option<Value> = serde_json::from_str(body).ok();
        if let Some(p) = v.as_ref().and_then(|v| v["result"]["protocolVersion"].as_str()) {
            self.link().protocol = Some(p.to_owned());
        }
    }

    /// GUI перезапустили или сессия пропала: перечитать файл обнаружения и
    /// повторить рукопожатие клиента. `false` — хоста нет.
    async fn reattach(&self) -> bool {
        let Some(gui) = find_gui(&self.discovery) else { return false };
        let (init, initialized) = {
            let mut link = self.link();
            link.url = gui.url().unwrap_or_default();
            link.key = gui.bridge_key.clone().unwrap_or_default();
            link.session = None;
            link.protocol = None;
            (link.init.clone(), link.initialized.clone())
        };
        let Some(init) = init else { return true };
        let Ok(resp) = self.request(init.clone()).send().await else { return false };
        if !resp.status().is_success() {
            return false;
        }
        if let Some(s) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            self.link().session = Some(s.to_owned());
        }
        // Ответ на повторное рукопожатие клиенту не нужен — он его уже видел.
        let body = resp.text().await.unwrap_or_default();
        let data = body
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| !d.is_empty())
            .map_or(body.clone(), str::to_owned);
        self.note_protocol(&data, true);
        if let Some(n) = initialized {
            let _ = self.request(n).send().await;
        }
        true
    }

    /// Конец stdin: закрыть сессию у GUI (не копить их), не ждать дольше
    /// полсекунды.
    async fn close(&self) {
        let (url, key, session) = {
            let l = self.link();
            (l.url.clone(), l.key.clone(), l.session.clone())
        };
        let Some(session) = session else { return };
        let del = self
            .http
            .delete(url)
            .header("Authorization", format!("Bearer {key}"))
            .header("Mcp-Session-Id", session)
            .send();
        let _ = tokio::time::timeout(Duration::from_millis(500), del).await;
    }
}

/// Проксировать stdin/stdout к GUI-хосту до EOF stdin.
///
/// # Errors
/// HTTP-клиент не создался; чтение stdin упало.
pub async fn proxy(cfg: BridgeConfig) -> anyhow::Result<()> {
    let http = reqwest::Client::builder().connect_timeout(Duration::from_secs(2)).build()?;
    let link = Link {
        url: cfg.gui.url().unwrap_or_default(),
        key: cfg.gui.bridge_key.clone().unwrap_or_default(),
        ..Link::default()
    };
    let bridge = Arc::new(Bridge {
        http,
        link: Mutex::new(link),
        out: tokio::sync::Mutex::new(tokio::io::stdout()),
        name: cfg.name,
        discovery: cfg.discovery,
    });
    tracing::info!(url = %bridge.link().url, gui_pid = cfg.gui.pid, "stdio bridge to the VectRE GUI");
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
        match msg.get("method").and_then(Value::as_str) {
            // Рукопожатие — по порядку: следующие запросы ждут его сессию.
            Some("initialize") => {
                bridge.link().init = Some(line.clone());
                bridge.forward(line, msg).await;
                continue;
            }
            Some("notifications/initialized") => bridge.link().initialized = Some(line.clone()),
            _ => {}
        }
        let b = Arc::clone(&bridge);
        running.spawn(async move { b.forward(line, msg).await });
        while running.try_join_next().is_some() {}
    }
    bridge.close().await;
    running.abort_all();
    Ok(())
}
