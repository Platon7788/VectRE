//! `vectre-mcp --check` (MCP-1, дизайн 2026-10-05 §4.2): самопроверка
//! подключения — то, что агент владельца выяснял сорока вызовами Bash.
//!
//! Печатает: найден ли GUI и включён ли его хост MCP, куда подключится
//! `vectre-mcp --stdio` (к GUI или отдельным сервером), годен ли ключ,
//! `tools/list` (число инструментов и размер в байтах) и пробные
//! `server_info` и `images`. Всё это — **обоими путями** протокола
//! ([`Route`], владелец 2026-12-02): 2026-07-28 без сессий (версия и
//! возможности клиента в каждом запросе) — так ходят современные клиенты, и
//! старое рукопожатие `initialize`. Код возврата — 0, если сервер, к
//! которому придёт клиент, ответил на всё обоими путями; иначе итог
//! называет отказавший путь. Без GUI проверяется отдельный сервер этого же
//! бинаря — в процессе, на свободном порту loopback.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::discovery::{self, GuiHost};

/// Ревизия протокола без сессий, которой говорит путь [`Route::Stateless`].
pub const STATELESS_PROTOCOL: &str = "2026-07-28";

/// Ревизия старого рукопожатия `initialize` ([`Route::Legacy`]).
pub const LEGACY_PROTOCOL: &str = "2025-06-18";

/// Путь протокола, которым клиент приходит к серверу.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// 2026-07-28: рукопожатия и сессии нет; `MCP-Protocol-Version` в
    /// заголовке и `_meta` каждого запроса — версия, возможности и имя
    /// клиента (SEP-2575).
    Stateless,
    /// До 2026-07-28: `initialize` + `notifications/initialized`, сессия
    /// `Mcp-Session-Id`.
    Legacy,
}

impl Route {
    /// Оба пути, в порядке проверки.
    pub const ALL: [Self; 2] = [Self::Stateless, Self::Legacy];

    /// Имя пути в выводе `--check`.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Stateless => "2026-07-28 stateless",
            Self::Legacy => "legacy initialize",
        }
    }
}

/// Клиент MCP по сырому HTTP: то, что видит агент, без SDK. Путь — по
/// конструктору: [`Self::new`] + [`Self::initialize`] — старое
/// рукопожатие, [`Self::stateless`] — 2026-07-28 без сессий.
pub struct RawClient {
    http: reqwest::Client,
    url: String,
    token: Option<String>,
    session: Option<String>,
    protocol: Option<String>,
    /// `_meta` каждого запроса (путь без сессий); `None` — старый путь.
    meta: Option<Value>,
    next_id: u64,
}

/// Ответ: код HTTP и тело JSON-RPC (первое событие SSE).
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Option<Value>,
    pub text: String,
}

impl RawClient {
    #[must_use]
    pub fn new(url: &str, token: Option<&str>) -> Self {
        Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(2))
                .build()
                .unwrap_or_default(),
            url: url.to_owned(),
            token: token.map(str::to_owned),
            session: None,
            protocol: None,
            meta: None,
            next_id: 0,
        }
    }

    /// Клиент без сессий (2026-07-28): рукопожатия нет, версия протокола —
    /// в заголовке `MCP-Protocol-Version` каждого запроса и вместе с
    /// возможностями и именем клиента `name` — в его `_meta` (SEP-2575);
    /// метод и имя вызываемого — в `Mcp-Method`/`Mcp-Name` (SEP-2243).
    #[must_use]
    pub fn stateless(url: &str, token: Option<&str>, name: &str) -> Self {
        let mut c = Self::new(url, token);
        c.protocol = Some(STATELESS_PROTOCOL.to_owned());
        c.meta = Some(json!({
            "io.modelcontextprotocol/protocolVersion": STATELESS_PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { "name": name, "version": "1" },
        }));
        c
    }

    /// Сессия, выданная рукопожатием.
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    async fn post(&mut self, body: &Value, extra: &[(&str, &str)]) -> Result<Reply, String> {
        let mut req = self
            .http
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(body.to_string());
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        if let Some(s) = &self.session {
            req = req.header("Mcp-Session-Id", s);
        }
        if let Some(p) = &self.protocol {
            req = req.header("MCP-Protocol-Version", p);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        if let Some(s) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            self.session = Some(s.to_owned());
        }
        let text = resp.text().await.map_err(|e| e.to_string())?;
        let json_text = text
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| !d.is_empty())
            .map_or_else(|| text.clone(), str::to_owned);
        let body = serde_json::from_str(&json_text).ok();
        Ok(Reply { status, body, text })
    }

    /// `initialize` + `notifications/initialized` с `clientInfo` `name`.
    ///
    /// # Errors
    /// Транспорт или ответ не `200`.
    pub async fn initialize(
        &mut self,
        name: &str,
        extra: &[(&str, &str)],
    ) -> Result<Reply, String> {
        self.next_id += 1;
        let init = json!({
            "jsonrpc": "2.0", "id": self.next_id, "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_PROTOCOL,
                "capabilities": {},
                "clientInfo": { "name": name, "version": "1" }
            }
        });
        let reply = self.post(&init, extra).await?;
        if reply.status != 200 {
            return Err(format!("initialize: HTTP {}: {}", reply.status, reply.text.trim()));
        }
        if let Some(p) = reply.body.as_ref().and_then(|b| b["result"]["protocolVersion"].as_str()) {
            self.protocol = Some(p.to_owned());
        }
        let note = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        self.post(&note, extra).await?;
        Ok(reply)
    }

    /// Запрос `method` с `params`.
    ///
    /// # Errors
    /// Транспорт.
    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
        extra: &[(&str, &str)],
    ) -> Result<Reply, String> {
        self.next_id += 1;
        let mut params = params;
        if let (Some(meta), Some(fields)) = (&self.meta, params.as_object_mut()) {
            fields.insert("_meta".to_owned(), meta.clone());
        }
        // 2026-07-28 (SEP-2243): метод — и в заголовке `Mcp-Method`; у
        // `tools/call` и `prompts/get` имя — в `Mcp-Name` (имена
        // инструментов — ASCII, Base64-обёртка не нужна).
        let name = params.get("name").and_then(Value::as_str).map(str::to_owned);
        let mut headers: Vec<(&str, &str)> = extra.to_vec();
        if self.meta.is_some() {
            headers.push(("Mcp-Method", method));
            if matches!(method, "tools/call" | "prompts/get")
                && let Some(name) = name.as_deref()
            {
                headers.push(("Mcp-Name", name));
            }
        }
        let req =
            json!({ "jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params });
        self.post(&req, &headers).await
    }

    /// `tools/call`.
    ///
    /// # Errors
    /// Транспорт.
    pub async fn tool(&mut self, name: &str, args: Value) -> Result<Reply, String> {
        self.call("tools/call", json!({ "name": name, "arguments": args }), &[]).await
    }

    /// Закрыть сессию (`DELETE`).
    pub async fn close(&mut self) {
        let Some(s) = self.session.take() else { return };
        let mut req = self.http.delete(&self.url).header("Mcp-Session-Id", s);
        if let Some(t) = &self.token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        let _ = req.send().await;
    }
}

/// Итог проверки: текст и успех.
#[derive(Debug)]
pub struct Checked {
    pub text: String,
    pub ok: bool,
}

/// Проверить сервер по `url` с токеном `token` обоими путями ([`Route::ALL`]):
/// `tools/list`, `server_info`, `images`. Строки вывода — под именем пути;
/// ответ — пути, которые отказали (пусто — всё прошло).
pub async fn probe(url: &str, token: Option<&str>, out: &mut String) -> Vec<Route> {
    let mut failed = Vec::new();
    for route in Route::ALL {
        let _ = writeln!(out, "  path {}:", route.label());
        if !probe_route(route, url, token, out).await {
            let _ = writeln!(out, "  FAIL path {}", route.label());
            failed.push(route);
        }
    }
    failed
}

/// Один путь [`probe`]: соединиться (`initialize` или ничего), затем те же
/// три вопроса. Путь без сессий — без сессии и на деле: сервер, выдавший
/// `Mcp-Session-Id`, отвечает по старому протоколу.
pub async fn probe_route(route: Route, url: &str, token: Option<&str>, out: &mut String) -> bool {
    let mut c = match route {
        Route::Stateless => RawClient::stateless(url, token, "vectre-check"),
        Route::Legacy => {
            let mut c = RawClient::new(url, token);
            if let Err(e) = c.initialize("vectre-check", &[]).await {
                let _ = writeln!(out, "  FAIL connect: {e}");
                return false;
            }
            let _ = writeln!(out, "  ok   initialize (session {})", c.session().unwrap_or("-"));
            c
        }
    };
    let mut ok = true;
    match c.call("tools/list", json!({}), &[]).await {
        Ok(r) => {
            let n = r.body.as_ref().and_then(|b| b["result"]["tools"].as_array().map(Vec::len));
            match n {
                Some(n) => {
                    let _ = writeln!(out, "  ok   tools/list: {n} tools, {} bytes", r.text.len());
                }
                None => {
                    ok = false;
                    let _ = writeln!(out, "  FAIL tools/list: HTTP {} {}", r.status, r.text.trim());
                }
            }
        }
        Err(e) => {
            ok = false;
            let _ = writeln!(out, "  FAIL tools/list: {e}");
        }
    }
    for tool in ["server_info", "images"] {
        match c.tool(tool, json!({})).await {
            Ok(r) => {
                let result = r.body.as_ref().map(|b| &b["result"]).filter(|r| r.is_object());
                // Отказ инструмента — тоже `result`, но с `isError`.
                let failed = result.is_none_or(|r| r["isError"] == true);
                let text = result
                    .and_then(|r| r["content"][0]["text"].as_str())
                    .unwrap_or_default()
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if !failed {
                    let _ = writeln!(out, "  ok   {tool}: {text}");
                } else {
                    ok = false;
                    let _ = writeln!(out, "  FAIL {tool}: HTTP {} {}", r.status, r.text.trim());
                }
            }
            Err(e) => {
                ok = false;
                let _ = writeln!(out, "  FAIL {tool}: {e}");
            }
        }
    }
    if route == Route::Stateless {
        match c.session() {
            Some(id) => {
                ok = false;
                let _ =
                    writeln!(out, "  FAIL the server issued a session ({id}) without a handshake");
            }
            None if ok => {
                let _ = writeln!(
                    out,
                    "  ok   no handshake, no session (protocol {STATELESS_PROTOCOL} per request)"
                );
            }
            None => {}
        }
    }
    c.close().await;
    ok
}

/// Итог: `CHECK OK` или `CHECK FAILED` с именами отказавших путей.
#[must_use]
pub fn verdict(failed: &[Route]) -> String {
    if failed.is_empty() {
        return "CHECK OK".to_owned();
    }
    let names: Vec<&str> = failed.iter().map(|r| r.label()).collect();
    format!("CHECK FAILED (path: {})", names.join(", "))
}

/// `--check`: GUI по файлу `discovery_path`; без GUI — отдельный сервер
/// этого бинаря на свободном порту.
pub async fn run(discovery_path: Option<&Path>) -> Checked {
    let mut out = String::new();
    let build = vect_perf::build_info();
    let _ = writeln!(out, "vectre-mcp {} ({}, {})", build.version, build.commit, build.profile);
    // APPDIR: каталог приложения и откуда он — тот же у GUI из той же папки.
    match vect_perf::app_dir::resolved() {
        Some(d) => {
            let _ = writeln!(out, "app dir: {} ({})", d.path.display(), d.origin.word());
        }
        None => {
            out.push_str("app dir: none (no VECTRE_APP_DIR, writable exe dir or %LOCALAPPDATA%)\n")
        }
    }
    // SCR-1: каталог сохранённого анализа образцов — тот же у GUI и у
    // отдельного сервера (общий `locations.txt`).
    match crate::tools::server_info::sample_store() {
        Some(s) => {
            let _ = writeln!(out, "sample store: {} ({})", s.path, s.source);
        }
        None => out.push_str("sample store: none (no app dir)\n"),
    }
    let gui: Option<GuiHost> = discovery_path.and_then(discovery::read_live);
    match discovery_path {
        Some(p) => {
            let _ = writeln!(out, "GUI discovery file: {}", p.display());
        }
        None => out.push_str("GUI discovery file: none (no app dir)\n"),
    }
    let failed = match &gui {
        Some(g) if g.url().is_some() => {
            let url = g.url().unwrap_or_default();
            let _ = writeln!(
                out,
                "GUI: running (pid {}, VectRE {}), MCP host on {url}\n`vectre-mcp --stdio` attaches \
                 to it; checking it with the bridge key:",
                g.pid, g.version
            );
            probe(&url, g.bridge_key.as_deref(), &mut out).await
        }
        Some(g) => {
            let _ = writeln!(
                out,
                "GUI: running (pid {}), MCP host OFF — turn it on in Settings → MCP → «MCP в GUI»;\n\
                 until then `vectre-mcp --stdio` serves on its own (no GUI tabs). Checking that:",
                g.pid
            );
            self_probe(&mut out).await
        }
        None => {
            out.push_str(
                "GUI: not running — `vectre-mcp --stdio` serves on its own. Checking that:\n",
            );
            self_probe(&mut out).await
        }
    };
    if let Some(path) = crate::credentials::default_path() {
        let keys = crate::credentials::Credentials::load(&path);
        let names: Vec<String> = keys.list().into_iter().map(|k| k.name).collect();
        let _ = writeln!(
            out,
            "agent keys ({}): {}",
            path.display(),
            if names.is_empty() { "none".to_owned() } else { names.join(", ") }
        );
    }
    let _ = writeln!(out, "{}", verdict(&failed));
    Checked { text: out, ok: failed.is_empty() }
}

/// Отдельный сервер этого бинаря в процессе, на свободном порту, без
/// двери (только loopback, только на время проверки).
async fn self_probe(out: &mut String) -> Vec<Route> {
    let ws = Arc::new(crate::Workspace::new());
    let server = crate::VectServer::new(ws);
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        out.push_str("  FAIL cannot bind a loopback port\n");
        return Route::ALL.to_vec();
    };
    let Ok(addr) = listener.local_addr() else { return Route::ALL.to_vec() };
    let app = crate::router(server, crate::HttpConfig { port: addr.port(), ..Default::default() });
    let serving = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let failed = probe(&format!("http://{addr}/mcp"), None, out).await;
    serving.abort();
    failed
}
