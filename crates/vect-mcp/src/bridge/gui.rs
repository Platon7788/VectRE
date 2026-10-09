//! Мост → GUI-хост по HTTP: запрос, ответ (JSON или SSE), повтор
//! рукопожатия у нового хоста, `DELETE` сессии на выходе.

use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::Value;

use super::{Bridge, GuiId, Host, REPLAY_ID, lock, rpc_error};
use crate::caller::{AGENT_HEADER, BRIDGE_HEADER};

/// Куда и с чем слать: адрес, ключ, сессия и версия протокола.
struct Link {
    url: String,
    key: String,
    session: Option<String>,
    protocol: Option<String>,
}

impl Bridge {
    fn post(&self, link: &Link, body: String) -> reqwest::RequestBuilder {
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

    /// Связь маршрута `generation`, если он всё ещё GUI.
    fn link_of(&self, generation: u64) -> Option<Link> {
        let r = self.route();
        match &r.host {
            Host::Gui(id) if r.generation == generation => Some(Link {
                url: id.url.clone(),
                key: id.key.clone(),
                session: r.session.clone(),
                protocol: r.protocol.clone(),
            }),
            _ => None,
        }
    }

    /// Строку — GUI-хосту маршрута `generation`; ответы — в stdout.
    pub(super) async fn to_gui(self: &Arc<Self>, line: String, msg: Value, generation: u64) {
        let id = msg.get("id").cloned();
        let is_init = msg.get("method").and_then(Value::as_str) == Some("initialize");
        let mut generation = generation;
        let mut retried = false;
        loop {
            let Some(link) = self.link_of(generation) else {
                // Маршрут сменили, пока вызов ждал: туда, где он теперь.
                let (host, g) = self.settle(None).await;
                if host == Host::Local {
                    return self.to_local(&line, &msg).await;
                }
                generation = g;
                continue;
            };
            let sent = self.post(&link, line.clone()).send().await;
            // Запрос точно не исполнен: соединения не было, или хост не знает
            // сессию. Тогда — новый маршрут и один повтор; иначе не повторять.
            let undelivered = match &sent {
                Err(e) => e.is_connect(),
                Ok(r) => r.status() == StatusCode::NOT_FOUND && link.session.is_some(),
            };
            if undelivered && !retried {
                retried = true;
                let lost_session = sent.is_ok();
                let (host, g) = self.settle(lost_session.then_some(generation)).await;
                if g != generation {
                    if host == Host::Local {
                        return self.to_local(&line, &msg).await;
                    }
                    generation = g;
                    continue;
                }
            }
            match sent {
                Ok(resp) => {
                    self.relay(resp, id.as_ref(), is_init, generation).await;
                    // MCP-01: сессия рукопожатия есть — открыть её поток `GET`.
                    if is_init {
                        self.listen(generation);
                    }
                }
                Err(e) => {
                    if let Some(id) = &id {
                        let text = if e.is_connect() {
                            format!(
                                "the VectRE GUI at {} does not answer ({e}); its MCP host is \
                                 stopping or restarting. Retry in a moment: the next call goes to \
                                 whatever host is live then (the GUI host or, without it, a \
                                 standalone server inside this bridge)",
                                link.url
                            )
                        } else {
                            format!(
                                "the connection to the VectRE GUI at {} broke while this call was \
                                 in flight ({e}); it MAY HAVE BEEN APPLIED — check (`changes`, \
                                 `server_info`) before repeating a write. The next call goes to \
                                 whatever host is live then",
                                link.url
                            )
                        };
                        self.emit(&rpc_error(id, &text)).await;
                    }
                }
            }
            return;
        }
    }

    /// Ответ хоста → строки stdout.
    async fn relay(
        &self,
        resp: reqwest::Response,
        id: Option<&Value>,
        is_init: bool,
        generation: u64,
    ) {
        let status = resp.status();
        if is_init
            && let Some(s) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok())
        {
            let mut r = self.route();
            if r.generation == generation {
                r.session = Some(s.to_owned());
            }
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
                self.emit(&rpc_error(id, &text)).await;
            }
            return;
        }
        if !sse {
            let body = match resp.text().await {
                Ok(b) => b,
                Err(e) => {
                    if let Some(id) = id {
                        let text = format!(
                            "the VectRE GUI host stopped answering in the middle of this call \
                             ({e}); it MAY HAVE BEEN APPLIED — check (`changes`, `server_info`) \
                             before repeating a write"
                        );
                        self.emit(&rpc_error(id, &text)).await;
                    }
                    return;
                }
            };
            self.note_protocol(&body, is_init, generation);
            if !body.trim().is_empty() {
                self.emit(body.trim()).await;
            }
            return;
        }
        let mut resp = resp;
        let mut buf = String::new();
        let mut answered = false;
        let broke = loop {
            let chunk = match resp.chunk().await {
                Ok(Some(c)) => c,
                Ok(None) => break None,
                Err(e) => break Some(e),
            };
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
                answered |= answers(&data, id);
                self.note_protocol(&data, is_init, generation);
                self.emit(data.trim()).await;
            }
        };
        if let Some(id) = id
            && !answered
        {
            let why = broke.map_or_else(|| "the stream ended".to_owned(), |e| e.to_string());
            let text = format!(
                "the VectRE GUI host stopped answering in the middle of this call ({why}); it MAY \
                 HAVE BEEN APPLIED — check (`changes`, `server_info`) before repeating a write"
            );
            self.emit(&rpc_error(id, &text)).await;
        }
    }

    /// Версия протокола из ответа на `initialize`.
    fn note_protocol(&self, body: &str, is_init: bool, generation: u64) {
        if !is_init {
            return;
        }
        let v: Option<Value> = serde_json::from_str(body).ok();
        if let Some(p) = v.as_ref().and_then(|v| v["result"]["protocolVersion"].as_str()) {
            let mut r = self.route();
            if r.generation == generation {
                r.protocol = Some(p.to_owned());
            }
            drop(r);
            lock(&self.hello).answered = true;
        }
    }

    /// Новый GUI-хост: повторить у него рукопожатие клиента (если клиент
    /// его уже прошёл). Сессия и версия протокола — для маршрута.
    pub(super) async fn attach_gui(
        &self,
        id: &GuiId,
    ) -> Result<(Option<String>, Option<String>), String> {
        let (init, initialized) = {
            let h = lock(&self.hello);
            if !h.answered {
                return Ok((None, None));
            }
            (h.init.clone(), h.initialized.clone())
        };
        let Some(init) = init else { return Ok((None, None)) };
        let mut link =
            Link { url: id.url.clone(), key: id.key.clone(), session: None, protocol: None };
        let init = self.replayed(&init);
        let resp = self.post(&link, init).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        link.session =
            resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::to_owned);
        // Ответ на повтор клиенту не нужен — он его уже видел.
        let body = tokio::time::timeout(Duration::from_secs(10), resp.text())
            .await
            .map_err(|_| "no answer to initialize".to_owned())?
            .unwrap_or_default();
        let data = body
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .find(|d| !d.is_empty())
            .map_or(body.clone(), str::to_owned);
        let v: Option<Value> = serde_json::from_str(&data).ok();
        link.protocol =
            v.as_ref().and_then(|v| v["result"]["protocolVersion"].as_str()).map(str::to_owned);
        if let Some(n) = initialized {
            let _ = self.post(&link, n).send().await;
        }
        Ok((link.session, link.protocol))
    }

    /// `initialize` клиента с `id` повтора — его ответ мост проглотит.
    pub(super) fn replayed(&self, init: &str) -> String {
        let n = self.replays.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut v: Value = serde_json::from_str(init).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.insert("id".into(), Value::String(format!("{REPLAY_ID}{n}")));
        }
        v.to_string()
    }

    /// Закрыть сессию у GUI, не ждать дольше полсекунды.
    pub(super) async fn delete_session(&self, id: &GuiId, session: &str) {
        let del = self
            .http
            .delete(&id.url)
            .header("Authorization", format!("Bearer {}", id.key))
            .header("Mcp-Session-Id", session)
            .send();
        let _ = tokio::time::timeout(Duration::from_millis(500), del).await;
    }
}

impl Bridge {
    /// MCP-01: поток `GET` сессии моста у GUI-хоста маршрута `generation`
    /// — уведомления сервера (без `id` ответа) клиенту строками. Прежний
    /// поток кончается; у маршрута без сессии (протокол без сессий,
    /// встроенный сервер) потока нет — его уведомления идут в ответах.
    pub(super) fn listen(self: &Arc<Self>, generation: u64) {
        let link = self.link_of(generation).filter(|l| l.session.is_some());
        let task = link.map(|link| {
            let me = Arc::clone(self);
            tokio::spawn(async move { me.stream(&link).await })
        });
        if let Some(old) = std::mem::replace(&mut *lock(&self.listener), task) {
            old.abort();
        }
    }

    /// Читать поток `GET` до конца, пересылая события.
    async fn stream(&self, link: &Link) {
        let mut req = self
            .http
            .get(&link.url)
            .header("Authorization", format!("Bearer {}", link.key))
            .header("Accept", "text/event-stream")
            .header(BRIDGE_HEADER, std::process::id().to_string());
        if let Some(s) = &link.session {
            req = req.header("Mcp-Session-Id", s);
        }
        if let Some(p) = &link.protocol {
            req = req.header("MCP-Protocol-Version", p);
        }
        if let Some(n) = &self.name {
            req = req.header(AGENT_HEADER, n);
        }
        let Ok(mut resp) = req.send().await else { return };
        if !resp.status().is_success() {
            tracing::debug!(status = %resp.status(), "no session stream at the GUI host");
            return;
        }
        let mut buf = String::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            buf = buf.replace("\r\n", "\n");
            while let Some(end) = buf.find("\n\n") {
                let event: String = buf.drain(..end + 2).collect();
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(|d| d.strip_prefix(' ').unwrap_or(d))
                    .collect();
                let data = data.join("\n");
                if !data.trim().is_empty() {
                    self.emit(data.trim()).await;
                }
            }
        }
    }
}

/// Строка SSE — ответ на запрос `id`.
fn answers(data: &str, id: Option<&Value>) -> bool {
    let Some(id) = id else { return false };
    serde_json::from_str::<Value>(data).is_ok_and(|v| {
        v.get("id") == Some(id) && (v.get("result").is_some() || v.get("error").is_some())
    })
}
