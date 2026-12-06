//! Кто зовёт (MCP-1, дизайн 2026-10-05 §4.2): идентичность агента для
//! происхождения записей, журнала, пределов и отмены по агенту.
//!
//! Протокол 2026-07-28 сессий не имеет — «кто» складывается из того, что
//! есть у запроса:
//! 1. **ключ агента** (`Authorization: Bearer <секрет>` именованного ключа из
//!    `credentials.json`, [`crate::credentials`]) — имя ключа; надёжно, это
//!    и есть идентичность;
//! 2. **заявленное имя** — заголовок [`AGENT_HEADER`] от моста
//!    `vectre-mcp --stdio --name <имя>` или клиента без ключа; верится только
//!    запросу, который прошёл дверь (общий токен, ключ моста, `--no-token`);
//! 3. **`clientInfo.name`** из `_meta` запроса (SEP-2575) или рукопожатия
//!    старой сессии;
//! 4. иначе — `agent`.
//!
//! Слой HTTP кладёт то, что доказал, в расширения запроса ([`Authed`]);
//! `call_tool` собирает [`Caller`] и держит его в области вызова
//! ([`with_caller`]) — записи и журнал читают [`current`].

use rmcp::RoleServer;
use rmcp::service::RequestContext;

/// Заголовок с именем агента (мост `--name`, клиент без ключа).
pub const AGENT_HEADER: &str = "x-vectre-agent";
/// Заголовок моста `vectre-mcp --stdio`: pid моста (для `server_info`).
pub const BRIDGE_HEADER: &str = "x-vectre-bridge";

/// Длиннее имя агента не бывает (символов); длиннее — урезается.
pub const NAME_MAX: usize = 64;

/// Что доказала дверь HTTP — в расширениях запроса.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authed {
    /// Имя ключа агента, которым вошёл запрос; `None` — общий токен или
    /// дверь без токена. `bridge` — ключ моста `vectre-mcp --stdio`.
    pub key: Option<String>,
    /// The exact named record, not provided for the shared or bridge door.
    pub key_generation: Option<crate::credentials::KeyGeneration>,
    /// The listener verified its shared bearer token (not an anonymous door).
    pub shared_token: bool,
    /// Заявленное имя ([`AGENT_HEADER`]), очищенное ([`clean_name`]).
    pub claimed: Option<String>,
    /// Pid моста ([`BRIDGE_HEADER`]).
    pub bridge_pid: Option<u32>,
    /// Имена именованных ключей агентов, которых этот запрос не предъявил
    /// (вошёл общим токеном, ключом `default` или без двери): назваться ими
    /// нельзя — ни заголовком (дверь отвечает `403`), ни `clientInfo`.
    pub reserved: Vec<String>,
}

impl Authed {
    /// `name` — имя чужого именованного ключа ([`Self::reserved`]).
    #[must_use]
    pub fn is_reserved(&self, name: &str) -> bool {
        self.reserved.iter().any(|r| r.eq_ignore_ascii_case(name))
    }
}

/// Ключ моста — не имя агента: агент за мостом называется сам.
pub const BRIDGE_KEY: &str = "bridge";
/// Ключ по умолчанию отдельного сервера — общий, не имя агента.
pub const DEFAULT_KEY: &str = "default";

/// Кто зовёт.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// Ключ, которым вошёл запрос (см. [`Authed::key`]).
    pub key: Option<String>,
    /// Имя агента для людей и происхождения.
    pub label: String,
    /// `clientInfo.name` / `version` клиента, если он назвался.
    pub client: Option<String>,
    /// Через мост `vectre-mcp --stdio` (pid моста).
    pub bridge_pid: Option<u32>,
}

impl Caller {
    /// Происхождение записей этого агента (`agent:<имя>`,
    /// [`vect_project::origin::agent`]).
    #[must_use]
    pub fn origin(&self) -> String {
        vect_project::origin::agent(&self.label)
    }

    /// Собрать из того, что есть: ключ, заявленное имя, `clientInfo`,
    /// имя по умолчанию хоста (`--name` моста в режиме stdio без GUI).
    #[must_use]
    pub fn of(
        authed: Option<&Authed>,
        client: Option<(&str, &str)>,
        fallback: Option<&str>,
    ) -> Self {
        let key = authed.and_then(|a| a.key.clone());
        let named_key = key.as_deref().filter(|k| *k != BRIDGE_KEY && *k != DEFAULT_KEY);
        // Имя чужого именованного ключа — не подпись: его не доказали.
        let free = |n: &String| !authed.is_some_and(|a| a.is_reserved(n));
        let claimed = authed
            .and_then(|a| a.claimed.as_deref())
            .filter(|c| !authed.is_some_and(|a| a.is_reserved(c)));
        let client_name = client.map(|(n, _)| n).and_then(clean_name).filter(free);
        let label = named_key
            .map(str::to_owned)
            .or_else(|| claimed.map(str::to_owned))
            .or_else(|| fallback.and_then(clean_name).filter(free))
            .or_else(|| client_name.clone())
            .unwrap_or_else(|| "agent".to_owned());
        let client =
            client.map(|(n, v)| if v.is_empty() { n.to_owned() } else { format!("{n} {v}") });
        Self { key, label, client, bridge_pid: authed.and_then(|a| a.bridge_pid) }
    }

    /// Из запроса MCP: расширения HTTP ([`Authed`] в `http::request::Parts`)
    /// и `clientInfo`.
    #[must_use]
    pub fn of_request(ctx: &RequestContext<RoleServer>, fallback: Option<&str>) -> Self {
        let authed = ctx
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|p| p.extensions.get::<Authed>())
            .cloned();
        let info = ctx.client_info();
        let client = info.as_ref().map(|i| (i.name.as_str(), i.version.as_str()));
        Self::of(authed.as_ref(), client, fallback)
    }
}

/// Имя агента без управляющих символов, обрезков и пробелов по краям, не
/// длиннее [`NAME_MAX`]; пустое — `None`.
#[must_use]
pub fn clean_name(raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(NAME_MAX)
        .collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

tokio::task_local! {
    static CALLER: Caller;
}

/// Исполнить будущее вызова от имени `caller`.
pub async fn with_caller<F: std::future::Future>(caller: Caller, f: F) -> F::Output {
    CALLER.scope(caller, f).await
}

/// Кто зовёт сейчас (вне вызова — `agent` без ключа).
#[must_use]
pub fn current() -> Caller {
    CALLER.try_with(Clone::clone).unwrap_or_else(|_| Caller::of(None, None, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_named_key_wins_then_the_claim_then_the_client() {
        let key = Authed {
            key: Some("claude-revr".into()),
            claimed: Some("x".into()),
            ..Authed::default()
        };
        assert_eq!(Caller::of(Some(&key), Some(("claude-code", "2.1")), None).label, "claude-revr");
        let bridge = Authed {
            key: Some(BRIDGE_KEY.into()),
            claimed: Some("revr".into()),
            bridge_pid: Some(7),
            ..Authed::default()
        };
        let c = Caller::of(Some(&bridge), Some(("claude-code", "2.1")), None);
        assert_eq!((c.label.as_str(), c.bridge_pid), ("revr", Some(7)));
        assert_eq!(c.client.as_deref(), Some("claude-code 2.1"));
        let shared = Authed { key: Some(DEFAULT_KEY.into()), ..Authed::default() };
        assert_eq!(Caller::of(Some(&shared), Some(("cursor", "")), None).label, "cursor");
        assert_eq!(Caller::of(None, None, Some("stdio-name")).label, "stdio-name");
        assert_eq!(Caller::of(None, None, None).label, "agent");
        assert_eq!(Caller::of(None, None, None).origin(), "agent:agent");
    }

    /// Общим токеном нельзя назваться именем чужого ключа: ни `clientInfo`,
    /// ни заявкой (её дверь отвергает раньше, здесь — второй ремень).
    #[test]
    fn a_shared_door_cannot_take_the_name_of_an_agent_key() {
        let shared = Authed {
            claimed: Some("Claude-Revr".into()),
            reserved: vec!["claude-revr".into()],
            ..Authed::default()
        };
        assert!(shared.is_reserved("CLAUDE-REVR"));
        let c = Caller::of(Some(&shared), Some(("claude-revr", "1")), Some("claude-revr"));
        assert_eq!(c.label, "agent");
        assert_eq!(c.origin(), "agent:agent");
        let other = Authed { claimed: Some("helper".into()), ..shared };
        assert_eq!(Caller::of(Some(&other), None, None).label, "helper");
    }

    #[test]
    fn names_are_cleaned_and_bounded() {
        assert_eq!(clean_name("  a\u{7}b\tc  ").as_deref(), Some("ab c"));
        assert_eq!(clean_name(" \n ").as_deref(), None);
        assert_eq!(clean_name(&"x".repeat(200)).map(|s| s.len()), Some(NAME_MAX));
    }
}
