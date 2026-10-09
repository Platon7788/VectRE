//! Сессии старых клиентов (MCP-1, дизайн 2026-10-05 §4.2): предел, простой,
//! учёт — никакого тихого роста.
//!
//! Протокол 2026-07-28 сессий не имеет, но `initialize` (протоколы до него)
//! по-прежнему заводит сессию SDK: `LocalSessionManager` без предела числа,
//! каждая живёт 5 минут простоя (`keep_alive`). Агент, говорящий скриптами
//! (`initialize`, один вызов, без `DELETE`), оставлял по сессии на скрипт —
//! их число у владельца росло. Обёртка [`BoundedSessions`]:
//! - **предел** [`MAX_SESSIONS`] живых; на пределе новая сессия вытесняет
//!   простаивающую (без вызовов в полёте): сначала одноразовую (ровно один
//!   вызов, тише [`ONE_SHOT_EVICT`]), потом самую давнюю (тише
//!   [`EVICT_IDLE`]); вытеснять
//!   некого — **отказ** `503` с `Retry-After` и текстом
//!   `too_many_sessions: …` (не молчаливый рост);
//! - **одноразовые** (не больше одного вызова после рукопожатия) закрываются
//!   после [`ONE_SHOT_IDLE`] простоя, остальные — после [`SESSION_IDLE`];
//!   активный ответ не является простоем, даже без ping клиента;
//! - **учёт** ([`SessionBook`]): кто (ключ, `clientInfo`), вызовов, в полёте,
//!   когда начата, последняя активность, когда и почему закрыта — консоль
//!   MCP GUI и `server_info`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

use futures_core::Stream;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest, ServerJsonRpcMessage};
use rmcp::transport::streamable_http_server::session::ServerSseMessage;
use rmcp::transport::streamable_http_server::session::local::{
    LocalSessionManager, LocalSessionManagerError,
};
use rmcp::transport::streamable_http_server::{SessionId, SessionManager};

use crate::caller::Authed;

#[cfg(test)]
mod tests;

/// Живых сессий не больше (дизайн §4.2).
pub const MAX_SESSIONS: usize = 32;
/// Одноразовая сессия закрывается после стольких секунд простоя.
pub const ONE_SHOT_IDLE: Duration = Duration::from_secs(30);
/// Сессия нескольких вызовов закрывается после пяти минут без активных ответов.
pub const SESSION_IDLE: Duration = Duration::from_secs(300);
/// На пределе вытесняется только сессия, простаивающая хотя бы столько.
pub const EVICT_IDLE: Duration = Duration::from_secs(1);
/// …а сделавшая ровно один вызов (скрипт) — простаивающая хотя бы столько.
pub const ONE_SHOT_EVICT: Duration = Duration::from_millis(100);
/// Закрытых сессий в учёте не больше (последние).
pub const CLOSED_KEPT: usize = 64;
/// Как часто смотреть на одноразовые сессии.
const SWEEP_EVERY: Duration = Duration::from_secs(2);

/// Почему сессия закрыта.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Клиент закрыл (`DELETE`).
    Deleted,
    /// Транспорт порвался или SDK закрыл сессию.
    Ended,
    /// Сессия нескольких вызовов простаивала [`SESSION_IDLE`].
    Idle,
    /// Одноразовая сессия простаивала [`ONE_SHOT_IDLE`].
    OneShotIdle,
    /// Вытеснена на пределе новой.
    Evicted,
    /// Сервер останавливается.
    Shutdown,
}

impl CloseReason {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Ended => "ended",
            Self::Idle => "idle",
            Self::OneShotIdle => "one_shot_idle",
            Self::Evicted => "evicted",
            Self::Shutdown => "shutdown",
        }
    }
}

/// Сессия в учёте.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// Первые 8 символов id сессии.
    pub id: String,
    /// Ключ агента, которым начата ([`Authed::key`]).
    pub key: Option<String>,
    /// Заявленное имя ([`Authed::claimed`]).
    pub claimed: Option<String>,
    /// `clientInfo` рукопожатия: имя и версия.
    pub client: Option<String>,
    pub started: SystemTime,
    pub last: SystemTime,
    /// Запросов после рукопожатия.
    pub calls: u64,
    /// Запросов в полёте.
    pub in_flight: u32,
    /// Когда и почему закрыта; `None` — жива.
    pub closed: Option<(SystemTime, CloseReason)>,
}

impl SessionRow {
    /// Подпись для людей: ключ, заявленное имя или клиент.
    #[must_use]
    pub fn who(&self) -> String {
        self.key
            .clone()
            .filter(|k| k != crate::caller::BRIDGE_KEY && k != crate::caller::DEFAULT_KEY)
            .or_else(|| self.claimed.clone())
            .or_else(|| self.client.clone())
            .unwrap_or_else(|| "unknown".to_owned())
    }
}

struct Live {
    full: SessionId,
    row: SessionRow,
    last: Instant,
}

#[derive(Default)]
struct Inner {
    live: Vec<Live>,
    closed: VecDeque<SessionRow>,
    refused: u64,
}

impl Inner {
    fn close(&mut self, id: &SessionId, reason: CloseReason) {
        let Some(i) = self.live.iter().position(|l| &l.full == id) else { return };
        let mut row = self.live.remove(i).row;
        row.closed = Some((SystemTime::now(), reason));
        row.in_flight = 0;
        self.closed.push_back(row);
        while self.closed.len() > CLOSED_KEPT {
            self.closed.pop_front();
        }
    }
}

/// Учёт сессий: общий у менеджера и тех, кто показывает (консоль GUI,
/// `server_info`).
#[derive(Default)]
pub struct SessionBook {
    inner: Mutex<Inner>,
}

/// Снимок учёта.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionsSnapshot {
    pub live: Vec<SessionRow>,
    /// Последние закрытые, новые первыми.
    pub closed: Vec<SessionRow>,
    /// Отказов новой сессии на пределе за жизнь сервера.
    pub refused: u64,
}

impl std::fmt::Debug for SessionBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner();
        f.debug_struct("SessionBook")
            .field("live", &inner.live.len())
            .field("closed", &inner.closed.len())
            .field("refused", &inner.refused)
            .finish()
    }
}

impl SessionBook {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn snapshot(&self) -> SessionsSnapshot {
        let inner = self.inner();
        SessionsSnapshot {
            live: inner.live.iter().map(|l| l.row.clone()).collect(),
            closed: inner.closed.iter().rev().cloned().collect(),
            refused: inner.refused,
        }
    }

    fn with_live(&self, id: &SessionId, f: impl FnOnce(&mut Live)) {
        let mut inner = self.inner();
        if let Some(l) = inner.live.iter_mut().find(|l| &l.full == id) {
            f(l);
        }
    }

    /// Закрыть запись (первая причина остаётся).
    fn close(&self, id: &SessionId, reason: CloseReason) {
        self.inner().close(id, reason);
    }

    // Reserve before an SDK await. Reclamation removes the book entry under
    // this same lock, so no new operation can lease a selected victim.
    fn enter(self: &Arc<Self>, id: &SessionId, call: bool) -> Result<FlightGuard, SessionsError> {
        let mut inner = self.inner();
        let l = inner
            .live
            .iter_mut()
            .find(|l| &l.full == id)
            .ok_or_else(|| LocalSessionManagerError::SessionNotFound(id.clone()))?;
        l.row.calls += u64::from(call);
        l.row.in_flight += 1;
        l.last = Instant::now();
        l.row.last = SystemTime::now();
        Ok(FlightGuard { book: Arc::clone(self), id: id.clone() })
    }
}

tokio::task_local! {
    /// Что дверь HTTP знает о запросе, идущем на этой задаче (слой в
    /// `http.rs`): кто и `DELETE` ли это; и куда положить отказ на пределе.
    pub(crate) static REQUEST: RequestInfo;
}

/// См. [`REQUEST`].
#[derive(Clone, Default)]
pub(crate) struct RequestInfo {
    pub(crate) authed: Authed,
    pub(crate) delete: bool,
    /// Текст отказа новой сессии (слой превращает ответ в `503`).
    pub(crate) refused: Arc<Mutex<Option<String>>>,
}

fn request_info() -> RequestInfo {
    REQUEST.try_with(Clone::clone).unwrap_or_default()
}

/// Ошибка менеджера сессий.
#[derive(Debug, thiserror::Error)]
pub enum SessionsError {
    #[error(transparent)]
    Inner(#[from] LocalSessionManagerError),
    /// Предел: вытеснить некого.
    #[error("{0}")]
    Full(String),
    /// Остановка окончательна: новая сессия больше не принимается.
    #[error("MCP session manager is shutting down")]
    Shutdown,
    /// Cleanup already started and cannot be cancelled by its caller.
    #[error("session cleanup task failed: {0}")]
    Cleanup(String),
}

/// Менеджер сессий с пределом и учётом (см. модуль).
pub struct BoundedSessions {
    inner: Arc<LocalSessionManager>,
    book: Arc<SessionBook>,
    max: usize,
    one_shot_idle: Duration,
    admission: Arc<tokio::sync::Mutex<()>>,
    shutdown: AtomicBool,
    sweeper: Mutex<bool>,
    me: Weak<Self>,
}

impl BoundedSessions {
    /// Менеджер с пределом `max` живых и простоем одноразовых `one_shot_idle`.
    #[must_use]
    pub fn new(book: Arc<SessionBook>, max: usize, one_shot_idle: Duration) -> Arc<Self> {
        let mut sdk = LocalSessionManager::default();
        // The SDK timer counts silence during a tool call as idle. VectRE
        // owns the bounded idle policy and knows which replies are active.
        sdk.session_config.keep_alive = None;
        Arc::new_cyclic(|me| Self {
            inner: Arc::new(sdk),
            book,
            max,
            one_shot_idle,
            admission: Arc::new(tokio::sync::Mutex::new(())),
            shutdown: AtomicBool::new(false),
            sweeper: Mutex::new(false),
            me: me.clone(),
        })
    }

    #[must_use]
    pub fn book(&self) -> &Arc<SessionBook> {
        &self.book
    }

    /// Обход одноразовых — задача на исполнителе, живёт, пока жив менеджер.
    fn ensure_sweeper(&self) {
        let mut started = self.sweeper.lock().unwrap_or_else(PoisonError::into_inner);
        if *started || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        *started = true;
        let me = self.me.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_EVERY).await;
                let Some(m) = me.upgrade() else { return };
                if m.shutdown.load(Ordering::Acquire) {
                    return;
                }
                m.sweep().await;
            }
        });
    }

    /// Закрыть простаивающие сессии, не прерывая активные ответы.
    pub async fn sweep(&self) {
        let admission = Arc::clone(&self.admission).lock_owned().await;
        let now = Instant::now();
        let idle: Vec<(SessionId, CloseReason)> = {
            let mut inner = self.book.inner();
            let idle: Vec<_> = inner
                .live
                .iter()
                .filter(|l| {
                    l.row.in_flight == 0
                        && now.duration_since(l.last)
                            >= if l.row.calls <= 1 { self.one_shot_idle } else { SESSION_IDLE }
                })
                .map(|l| {
                    (
                        l.full.clone(),
                        if l.row.calls <= 1 { CloseReason::OneShotIdle } else { CloseReason::Idle },
                    )
                })
                .collect();
            for (id, reason) in &idle {
                inner.close(id, *reason);
            }
            idle
        };
        if let Err(error) =
            self.complete_closes(admission, idle.into_iter().map(|(id, _)| id).collect()).await
        {
            tracing::warn!(%error, "MCP session sweep cleanup failed");
        }
    }

    /// Закрыть все (остановка сервера).
    pub async fn close_all(&self) {
        let admission = Arc::clone(&self.admission).lock_owned().await;
        self.shutdown.store(true, Ordering::Release);
        let ids: Vec<SessionId> = self.book.inner().live.iter().map(|l| l.full.clone()).collect();
        for id in &ids {
            self.book.close(id, CloseReason::Shutdown);
        }
        if let Err(error) = self.complete_closes(admission, ids).await {
            tracing::warn!(%error, "MCP session shutdown cleanup failed");
        }
    }

    /// Once the book detaches a row, SDK cleanup must outlive caller cancellation.
    /// Its owned admission guard prevents replacement sessions from overtaking
    /// cleanup, including while the SDK's map lock is unavailable.
    async fn complete_closes(
        &self,
        admission: tokio::sync::OwnedMutexGuard<()>,
        ids: Vec<SessionId>,
    ) -> Result<
        (tokio::sync::OwnedMutexGuard<()>, Vec<Result<(), LocalSessionManagerError>>),
        SessionsError,
    > {
        if ids.is_empty() {
            return Ok((admission, Vec::new()));
        }
        let sdk = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let mut results = Vec::with_capacity(ids.len());
            for id in ids {
                let result = sdk.close_session(&id).await;
                if let Err(error) = &result {
                    tracing::warn!(%error, "MCP SDK cleanup failed");
                }
                results.push(result);
            }
            (admission, results)
        })
        .await
        .map_err(|e| SessionsError::Cleanup(e.to_string()))
    }

    /// Место для новой сессии: вытеснить простаивающую или отказ.
    async fn make_room(
        &self,
        admission: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, SessionsError> {
        let victim = {
            let mut inner = self.book.inner();
            if inner.live.len() < self.max {
                return Ok(admission);
            }
            let now = Instant::now();
            let quiet =
                |l: &Live, d: Duration| l.row.in_flight == 0 && now.duration_since(l.last) >= d;
            // Сделавшая свой один вызов — скрипт: вытесняется почти сразу;
            // остальные — после [`EVICT_IDLE`] тишины (между рукопожатием и
            // первым вызовом клиент не теряет сессию).
            let one_shot = inner
                .live
                .iter()
                .filter(|l| l.row.calls == 1 && quiet(l, ONE_SHOT_EVICT))
                .min_by_key(|l| l.last);
            let victim = one_shot
                .or_else(|| {
                    inner.live.iter().filter(|l| quiet(l, EVICT_IDLE)).min_by_key(|l| l.last)
                })
                .map(|l| l.full.clone());
            if let Some(id) = &victim {
                inner.close(id, CloseReason::Evicted);
            }
            victim
        };
        match victim {
            Some(id) => {
                let (admission, _) = self.complete_closes(admission, vec![id]).await?;
                Ok(admission)
            }
            None => {
                let mut inner = self.book.inner();
                inner.refused += 1;
                Err(SessionsError::Full(format!(
                    "too_many_sessions: {} MCP sessions are open and busy (at most {}); retry in a \
                     second, or close sessions you do not use (HTTP DELETE /mcp)",
                    inner.live.len(),
                    self.max
                )))
            }
        }
    }
}

/// Поток ответа, держащий счёт «в полёте» своей сессии до конца.
struct Tracked<S> {
    inner: Pin<Box<S>>,
    guard: Option<FlightGuard>,
}

struct FlightGuard {
    book: Arc<SessionBook>,
    id: SessionId,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.book.with_live(&self.id, |l| {
            l.row.in_flight = l.row.in_flight.saturating_sub(1);
            l.last = Instant::now();
            l.row.last = SystemTime::now();
        });
    }
}

impl<S: Stream> Stream for Tracked<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let result = self.inner.as_mut().poll_next(cx);
        if result.is_ready() && matches!(&result, Poll::Ready(None)) {
            self.guard.take();
        }
        result
    }
}

fn client_of(message: &ClientJsonRpcMessage) -> Option<String> {
    let ClientJsonRpcMessage::Request(req) = message else { return None };
    let ClientRequest::InitializeRequest(init) = &req.request else { return None };
    let info = &init.params.client_info;
    Some(if info.version.is_empty() {
        info.name.clone()
    } else {
        format!("{} {}", info.name, info.version)
    })
}

impl SessionManager for BoundedSessions {
    type Error = SessionsError;
    type Transport = <LocalSessionManager as SessionManager>::Transport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let admission = Arc::clone(&self.admission).lock_owned().await;
        if self.shutdown.load(Ordering::Acquire) {
            return Err(SessionsError::Shutdown);
        }
        self.ensure_sweeper();
        let _admission = match self.make_room(admission).await {
            Ok(admission) => admission,
            Err(e) => {
                if matches!(&e, SessionsError::Full(_))
                    && let Ok(slot) = REQUEST.try_with(|r| Arc::clone(&r.refused))
                {
                    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(e.to_string());
                }
                return Err(e);
            }
        };
        let (id, transport) = self.inner.create_session().await?;
        let info = request_info();
        let now = SystemTime::now();
        let row = SessionRow {
            id: id.chars().take(8).collect(),
            key: info.authed.key.clone(),
            claimed: info.authed.claimed.clone(),
            client: None,
            started: now,
            last: now,
            calls: 0,
            in_flight: 0,
            closed: None,
        };
        self.book.inner().live.push(Live { full: id.clone(), row, last: Instant::now() });
        Ok((id, transport))
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        let _guard = self.book.enter(id, false)?;
        let client = client_of(&message);
        self.book.with_live(id, |l| l.row.client = client);
        Ok(self.inner.initialize_session(id, message).await?)
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        if !self.book.inner().live.iter().any(|l| &l.full == id) {
            return Ok(false);
        }
        Ok(self.inner.has_session(id).await?)
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        let admission = Arc::clone(&self.admission).lock_owned().await;
        let reason = if request_info().delete { CloseReason::Deleted } else { CloseReason::Ended };
        self.book.close(id, reason);
        let (_, results) = self.complete_closes(admission, vec![id.clone()]).await?;
        for result in results {
            result?;
        }
        Ok(())
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        let guard = self.book.enter(id, true)?;
        let stream = self.inner.create_stream(id, message).await?;
        Ok(Tracked { inner: Box::pin(stream), guard: Some(guard) })
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        let _guard = self.book.enter(id, false)?;
        Ok(self.inner.accept_message(id, message).await?)
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.create_standalone_stream(id).await?)
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.resume(id, last_event_id).await?)
    }
}
