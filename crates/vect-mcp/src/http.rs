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
    /// Токен `Authorization: Bearer <token>`; `None` — без проверки.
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

async fn require_bearer(State(token): State<Arc<str>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token);
    if presented.is_some_and(|t| same_secret(t.as_bytes(), token.as_bytes())) {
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
    use super::{bearer_token, same_secret};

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
