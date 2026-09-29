//! HTTP: Streamable HTTP под `/mcp` и слой с токеном.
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

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};

use crate::VectServer;

/// Настройки HTTP-слоя.
#[derive(Debug, Clone, Default)]
pub struct HttpConfig {
    /// Токен `Authorization: Bearer <token>`; `None` — без проверки
    /// (`--no-token`, только явно). Токен, который не проходит
    /// [`check_token`] (пустой, с пробелом), не открывает дверь никому:
    /// слой закрыт для всех, а не распахнут.
    pub token: Option<String>,
    /// Порт, на котором слушает сервер, — только ради `allowed_origins`.
    pub port: u16,
}

/// Маршрутизатор axum: `/mcp` → `StreamableHttpService` над клонами
/// `server`, и, если задан токен, слой проверки `Bearer` поверх всего.
pub fn router(server: VectServer, cfg: HttpConfig) -> Router {
    let port = cfg.port;
    let shutdown = server.shutdown_token().child_token();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default()
            .with_json_response(true)
            .with_cancellation_token(shutdown)
            .with_allowed_origins(vec![
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
            ]),
    );
    let app = Router::new().nest_service("/mcp", service);
    match cfg.token {
        Some(token) => {
            app.layer(middleware::from_fn_with_state(Arc::<str>::from(token), require_bearer))
        }
        None => app,
    }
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
/// `vectre-mcp` без `--token` и GUI-хост при первом включении (спек MG §13).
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

async fn require_bearer(State(token): State<Arc<str>>, req: Request, next: Next) -> Response {
    let presented = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if admits(&token, presented) {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized")
            .into_response()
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
fn same_secret(a: &[u8], b: &[u8]) -> bool {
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
}
