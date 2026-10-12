//! `vectre-mcp --check` (MCP-1, дизайн 2026-10-05 §4.2): самопроверка
//! подключения — то, что агент владельца выяснял сорока вызовами Bash.
//!
//! Печатает: найден ли GUI и включён ли его хост MCP, куда подключится
//! `vectre-mcp --stdio` (к GUI или отдельным сервером), годен ли ключ,
//! `tools/list` (число инструментов и размер в байтах) и пробный `images`.
//! Код возврата — 0, если сервер, к которому придёт клиент, ответил на всё.
//! Без GUI проверяется отдельный сервер этого же бинаря — в процессе, на
//! свободном порту loopback.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::discovery::{self, GuiHost};

/// Клиент MCP по сырому HTTP (рукопожатие старого протокола, как у
/// большинства клиентов): то, что видит агент, без SDK.
pub struct RawClient {
    http: reqwest::Client,
    url: String,
    token: Option<String>,
    session: Option<String>,
    protocol: Option<String>,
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
            next_id: 0,
        }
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
                "protocolVersion": "2025-06-18",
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
        let req =
            json!({ "jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params });
        self.post(&req, extra).await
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

/// Проверить сервер по `url` с токеном `token`: рукопожатие, `tools/list`,
/// `server_info`, `images`.
pub async fn probe(url: &str, token: Option<&str>, out: &mut String) -> bool {
    let mut c = RawClient::new(url, token);
    if let Err(e) = c.initialize("vectre-check", &[]).await {
        let _ = writeln!(out, "  FAIL connect: {e}");
        return false;
    }
    let _ = writeln!(out, "  ok   initialize (session {})", c.session().unwrap_or("-"));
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
                let result = r.body.as_ref().map(|b| &b["result"]);
                let text = result
                    .and_then(|r| r["content"][0]["text"].as_str())
                    .unwrap_or_default()
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if result.is_some_and(|r| r.is_object()) {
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
    c.close().await;
    ok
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
    let ok = match &gui {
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
    let _ = writeln!(out, "{}", if ok { "CHECK OK" } else { "CHECK FAILED" });
    Checked { text: out, ok }
}

/// Отдельный сервер этого бинаря в процессе, на свободном порту, без
/// двери (только loopback, только на время проверки).
async fn self_probe(out: &mut String) -> bool {
    let ws = Arc::new(crate::Workspace::new());
    let server = crate::VectServer::new(ws);
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        out.push_str("  FAIL cannot bind a loopback port\n");
        return false;
    };
    let Ok(addr) = listener.local_addr() else { return false };
    let app = crate::router(server, crate::HttpConfig { port: addr.port(), ..Default::default() });
    let serving = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ok = probe(&format!("http://{addr}/mcp"), None, out).await;
    serving.abort();
    ok
}
