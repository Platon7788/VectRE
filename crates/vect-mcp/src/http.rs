//! HTTP: Streamable HTTP под `/mcp`, дверь (токен, ключи агентов, ключ
//! моста) и предел сессий.
//!
//! Сервер слушает только `127.0.0.1` (это проверяет `main`, а не этот
//! модуль). `allowed_hosts` — значение SDK по умолчанию (loopback);
//! `allowed_origins` — два loopback-origin с портом сервера: защита от DNS
//! rebinding из браузера, по спеку MCP. `Origin: null` (страница с `file://`
//! или из песочницы) не в списке: ни один клиент этой стадии его не шлёт, а
//! пускать по нему значило бы пускать любую локальную страницу. Запрос без
//! `Origin` (не браузер) SDK пропускает. `json_response = true`: простые
//! ответы — `application/json`, SDK сам переходит на SSE, если инструмент
//! шлёт уведомления. Токен остановки транспорта — дочерний от токена
//! сервера ([`VectServer::shutdown_token`]): Ctrl-C в `main` гасит оба.
//!
//! **Дверь (MCP-1).** Запрос проходит, если `Authorization: Bearer` — общий
//! токен хоста (`--token`, токен GUI из Настроек), секрет именованного ключа
//! агента ([`Credentials`]) или ключ моста `vectre-mcp --stdio` (GUI-хост,
//! файл обнаружения); без всего этого — только явное «без токена». Что
//! доказано — в расширениях запроса ([`Authed`]), оттуда — идентичность
//! агента ([`crate::caller`]). Заявленное имя ([`crate::caller::AGENT_HEADER`])
//! верится только прошедшему дверь.
//!
//! **Сессии (MCP-1).** `initialize` старых протоколов заводит сессию SDK —
//! здесь под пределом и учётом ([`BoundedSessions`]); на пределе, когда
//! вытеснить некого, — `503` с `Retry-After: 1` и текстом
//! `too_many_sessions: …`, а не тихий рост.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};

use crate::VectServer;
use crate::caller::{AGENT_HEADER, Authed, BRIDGE_HEADER, BRIDGE_KEY, DEFAULT_KEY, clean_name};
use crate::credentials::{Credentials, KeyGeneration};
use crate::sessions::{
    BoundedSessions, MAX_SESSIONS, ONE_SHOT_IDLE, REQUEST, RequestInfo, SessionBook,
};

/// Настройки HTTP-слоя.
#[derive(Debug, Clone, Default)]
pub struct HttpConfig {
    /// Общий токен `Authorization: Bearer <token>`; `None` — без общего
    /// токена. Токен, который не проходит [`check_token`] (пустой, с
    /// пробелом), не открывает дверь никому.
    pub token: Option<String>,
    /// Порт, на котором слушает сервер, — только ради `allowed_origins`.
    pub port: u16,
    /// Ключи агентов (MCP-1): секрет любого — проход, имя ключа —
    /// идентичность агента. `None` — ключей нет.
    pub keys: Option<Arc<Credentials>>,
    /// Ключ моста `vectre-mcp --stdio` (GUI-хост; пишется в файл
    /// обнаружения). `None` — моста нет.
    pub bridge_key: Option<String>,
    /// Учёт сессий: общий с тем, кто его показывает (консоль GUI,
    /// `server_info`); `None` — свой.
    pub sessions: Option<Arc<SessionBook>>,
    /// Предел живых сессий; 0 — [`MAX_SESSIONS`].
    pub max_sessions: usize,
    /// Простой одноразовой сессии до закрытия; `None` — [`ONE_SHOT_IDLE`].
    pub one_shot_idle: Option<Duration>,
}

impl HttpConfig {
    /// Дверь открыта всем на loopback (ни токена, ни ключей, ни моста).
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.token.is_none()
            && self.keys.as_ref().is_none_or(|k| k.is_empty())
            && self.bridge_key.is_none()
    }
}

/// Дверь: что сверяется с `Authorization`.
struct Door {
    token: Option<String>,
    keys: Option<Arc<Credentials>>,
    bridge: Option<String>,
    open: bool,
}

/// Маршрутизатор axum: `/mcp` → `StreamableHttpService` над клонами
/// `server`, сессии — под пределом ([`BoundedSessions`]), дверь — слой
/// поверх всего.
pub fn router(server: VectServer, cfg: HttpConfig) -> Router {
    let port = cfg.port;
    let shutdown = server.shutdown_token().child_token();
    let book = cfg.sessions.clone().unwrap_or_default();
    let max = if cfg.max_sessions == 0 { MAX_SESSIONS } else { cfg.max_sessions };
    let sessions = BoundedSessions::new(book, max, cfg.one_shot_idle.unwrap_or(ONE_SHOT_IDLE));
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        sessions,
        StreamableHttpServerConfig::default()
            .with_json_response(true)
            .with_cancellation_token(shutdown)
            .with_allowed_origins(vec![
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
            ]),
    );
    let open = cfg.is_open();
    let door = Arc::new(Door { token: cfg.token, keys: cfg.keys, bridge: cfg.bridge_key, open });
    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(door, require_auth))
}

/// Годится ли строка в токен: не пустая, без пробелов и управляющих
/// символов (RV-H 35). Пустой токен прежде выключал проверку тихо:
/// `Authorization: Bearer ` совпадал с ним. Пробел в начале
/// `bearer_token` срезает — токен с пробелами не предъявить. Текст
/// ошибки — для `--token`.
pub fn check_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("the token is empty: pass a non-empty --token, or --no-token to turn the \
                    check off explicitly"
            .to_owned());
    }
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the token contains whitespace or control characters".to_owned());
    }
    Ok(())
}

/// Новый токен: 128 бит из системного генератора, в hex (32 символа).
/// GUI-хост при первом включении (спек MG §13), ключи агентов, ключ моста.
pub fn fresh_token() -> String {
    rand::random::<[u8; 16]>().iter().map(|b| format!("{b:02x}")).collect()
}

/// Пускать ли запрос с заголовком `Authorization` `header` к серверу с
/// токеном `token`. Негодный токен сервера ([`check_token`]) не совпадает
/// ни с чем — дверь закрыта, а не открыта.
fn admits(token: &str, header: Option<&str>) -> bool {
    check_token(token).is_ok()
        && header
            .and_then(bearer_token)
            .is_some_and(|t| same_secret(t.as_bytes(), token.as_bytes()))
}

#[derive(Default)]
struct Admission {
    key: Option<String>,
    generation: Option<KeyGeneration>,
}

/// Кто вошёл (см. модуль); `None` — дверь закрыта для этого запроса.
fn admit(door: &Door, header: Option<&str>) -> Option<Admission> {
    if door.open {
        return Some(Admission::default());
    }
    if door.token.as_deref().is_some_and(|t| admits(t, header)) {
        return Some(Admission::default());
    }
    if door.bridge.as_deref().is_some_and(|t| admits(t, header)) {
        return Some(Admission { key: Some(BRIDGE_KEY.to_owned()), generation: None });
    }
    let presented = header.and_then(bearer_token).filter(|t| check_token(t).is_ok())?;
    let generation = door.keys.as_ref()?.verify_generation(presented)?;
    let key = generation.name().to_owned();
    Some(Admission { key: Some(key), generation: Some(generation) })
}

/// Имена именованных ключей, которых запрос не предъявил: вошёл общим
/// токеном, ключом `default` или без двери. Ключ моста — свой путь
/// пользователя (его `--name` в команде, выданной GUI, может совпадать с
/// именем ключа) — ему запретов нет, как и именованному ключу.
fn reserved_names(door: &Door, key: Option<&str>) -> Vec<String> {
    if key.is_some_and(|k| k != DEFAULT_KEY) {
        return Vec::new();
    }
    door.keys.as_ref().map_or_else(Vec::new, |keys| {
        keys.list().into_iter().map(|k| k.name).filter(|n| n != DEFAULT_KEY).collect()
    })
}

async fn require_auth(State(door): State<Arc<Door>>, mut req: Request, next: Next) -> Response {
    // Заимствования запроса — в блоке: `&Request` (тело не `Sync`) через
    // `await` сделал бы будущее слоя не `Send`.
    let authed = {
        let headers = req.headers();
        let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let Some(Admission { key, generation: key_generation }) = admit(&door, presented) else {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
                "unauthorized",
            )
                .into_response();
        };
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let authed = Authed {
            claimed: text(AGENT_HEADER).as_deref().and_then(clean_name),
            bridge_pid: text(BRIDGE_HEADER).and_then(|p| p.trim().parse().ok()),
            reserved: reserved_names(&door, key.as_deref()),
            shared_token: !door.open && key.is_none(),
            key,
            key_generation,
        };
        // Общим токеном не назваться именем чужого ключа: подпись
        // `agent:<имя>` и `undo_origin` его правок — только с его секретом.
        if let Some(name) = authed.claimed.as_deref().filter(|c| authed.is_reserved(c)) {
            return (
                StatusCode::FORBIDDEN,
                format!(
                    "{AGENT_HEADER}: {name:?} is the name of an agent key; only a request with that key's secret (Authorization: Bearer <secret>) may act as it — drop the header or pick another name"
                ),
            )
                .into_response();
        }
        authed
    };
    req.extensions_mut().insert(authed.clone());
    let refused = Arc::new(Mutex::new(None));
    let info = RequestInfo {
        authed,
        delete: req.method() == Method::DELETE,
        refused: Arc::clone(&refused),
    };
    let response = REQUEST.scope(info, next.run(req)).await;
    // Предел сессий: SDK отвечает на отказ менеджера `500` — здесь он
    // становится тем, что он есть: `503`, повторить позже.
    let refusal = refused.lock().unwrap_or_else(PoisonError::into_inner).take();
    match refusal {
        Some(text) => {
            (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "1")], text).into_response()
        }
        None => response,
    }
}

/// Токен из `Authorization`: схема `Bearer` без учёта регистра (RFC 7235
/// §2.1), сам токен — как есть.
fn bearer_token(header: &str) -> Option<&str> {
    let (scheme, rest) = header.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim_start_matches(' '))
}

/// Сравнение без ранних выходов по содержимому: длина — единственное, что
/// видно по времени.
pub(crate) fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::{admits, bearer_token, check_token, same_secret};

    /// RV-H 35: пустой токен не выключает проверку — ни при старте
    /// (`check_token`), ни в слое, если его всё же дали в `HttpConfig`.
    #[test]
    fn an_empty_or_blank_token_opens_nothing() {
        assert!(check_token("").is_err());
        assert!(check_token(" ").is_err());
        assert!(check_token("a b").is_err());
        assert!(check_token("a\n").is_err());
        assert!(check_token("3f1c").is_ok());
        for header in [Some("Bearer "), Some("Bearer"), Some(""), None, Some("Bearer  ")] {
            assert!(!admits("", header), "{header:?}");
        }
        assert!(admits("t", Some("Bearer t")));
        assert!(!admits("t", Some("Bearer ")));
    }

    #[test]
    fn bearer_scheme_is_case_insensitive_and_the_token_is_not() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer abc"), Some("abc"));
        assert_eq!(bearer_token("BEARER  abc"), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer"), None);
        assert!(!same_secret(b"ABC", b"abc"));
    }

    #[test]
    fn same_secret_compares_whole_strings() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(!same_secret(b"abc", b"abd"));
        assert!(!same_secret(b"abc", b"ab"));
        assert!(!same_secret(b"", b"a"));
        assert!(same_secret(b"", b""));
    }

    #[test]
    fn a_named_key_or_the_bridge_key_opens_the_door_and_names_the_caller() {
        let path = std::env::temp_dir()
            .join(format!("vect-mcp-door-{}", std::process::id()))
            .join("credentials.json");
        let keys = std::sync::Arc::new(crate::credentials::Credentials::load(&path));
        let secret = keys.add("revr").unwrap();
        let door = super::Door {
            token: Some("shared".into()),
            keys: Some(keys),
            bridge: Some("bridge-secret".into()),
            open: false,
        };
        let shared = super::admit(&door, Some("Bearer shared")).unwrap();
        assert!(shared.key.is_none() && shared.generation.is_none());
        let bridge = super::admit(&door, Some("Bearer bridge-secret")).unwrap();
        assert_eq!(bridge.key.as_deref(), Some("bridge"));
        assert!(bridge.generation.is_none());
        let named = super::admit(&door, Some(&format!("Bearer {secret}"))).unwrap();
        assert_eq!(named.key.as_deref(), Some("revr"));
        assert_eq!(named.generation.unwrap().name(), "revr");
        assert!(super::admit(&door, Some("Bearer wrong")).is_none());
        assert!(super::admit(&door, None).is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
