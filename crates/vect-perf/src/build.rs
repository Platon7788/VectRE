//! Какая сборка написала отчёт: версия, коммит, профиль. Ставит бинарь при
//! запуске ([`set_build`]) — коммит известен только его build-скрипту
//! ([`crate::stamp`]); библиотеки его не знают, иначе каждый коммит
//! пересобирал бы весь граф.

use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    /// Версия пакета (`CARGO_PKG_VERSION` бинаря).
    pub version: String,
    /// Короткий хеш коммита, из которого собран бинарь; `unknown` — вне git
    /// или бинарь его не поставил (тесты библиотек).
    pub commit: String,
    /// `release` или `debug` (по `debug_assertions` бинаря; `dist` — тоже
    /// `release`).
    pub profile: &'static str,
    /// MCP-2: отпечаток исходников сборки (`VECTRE_SOURCE`,
    /// [`crate::stamp::source_fingerprint`]); `unknown` — не поставлен.
    pub source: String,
    /// MCP-2: дерево было с незакоммиченными правками (`VECTRE_DIRTY`);
    /// `None` — неизвестно (`git` не ответил).
    pub dirty: Option<bool>,
}

impl BuildInfo {
    /// Сборка по значениям бинаря: `version` — `env!("CARGO_PKG_VERSION")`,
    /// `commit` — `option_env!("VECTRE_COMMIT")` от [`crate::stamp::emit`].
    #[must_use]
    pub fn new(version: &str, commit: Option<&str>, debug_assertions: bool) -> Self {
        Self {
            version: version.to_owned(),
            commit: commit.filter(|c| !c.is_empty()).unwrap_or("unknown").to_owned(),
            profile: if debug_assertions { "debug" } else { "release" },
            source: "unknown".to_owned(),
            dirty: None,
        }
    }

    /// С отпечатком исходников и признаком грязного дерева — значения
    /// `option_env!("VECTRE_SOURCE")` и `option_env!("VECTRE_DIRTY")`.
    #[must_use]
    pub fn with_source(mut self, source: Option<&str>, dirty: Option<&str>) -> Self {
        if let Some(s) = source.filter(|s| !s.is_empty()) {
            s.clone_into(&mut self.source);
        }
        self.dirty = match dirty {
            Some("1") => Some(true),
            Some("0") => Some(false),
            _ => None,
        };
        self
    }

    /// Метка сборки для людей и агентов: коммит; дерево с правками —
    /// `<коммит>+dirty.<отпечаток>`; неизвестно, чистое ли, —
    /// `<коммит>+src.<отпечаток>` (MCP-2: метка HEAD одна не отличает
    /// две сборки одного коммита).
    #[must_use]
    pub fn label(&self) -> String {
        let short = &self.source[..self.source.len().min(8)];
        match self.dirty {
            Some(false) => self.commit.clone(),
            Some(true) => format!("{}+dirty.{short}", self.commit),
            None if self.source == "unknown" => self.commit.clone(),
            None => format!("{}+src.{short}", self.commit),
        }
    }
}

static BUILD: OnceLock<BuildInfo> = OnceLock::new();

/// Поставить сборку процесса; второй вызов ничего не меняет.
pub fn set_build(info: BuildInfo) {
    let _ = BUILD.set(info);
}

/// Сборка процесса; не поставлена — версия этого крейта, коммит `unknown`.
#[must_use]
pub fn build_info() -> BuildInfo {
    BUILD
        .get()
        .cloned()
        .unwrap_or_else(|| BuildInfo::new(env!("CARGO_PKG_VERSION"), None, cfg!(debug_assertions)))
}

/// [`set_build`] из бинаря одной строкой: версия, коммит build-скрипта и
/// профиль берутся в крейте вызова.
#[macro_export]
macro_rules! set_build_from_env {
    () => {
        $crate::set_build(
            $crate::BuildInfo::new(
                env!("CARGO_PKG_VERSION"),
                option_env!("VECTRE_COMMIT"),
                cfg!(debug_assertions),
            )
            .with_source(option_env!("VECTRE_SOURCE"), option_env!("VECTRE_DIRTY")),
        )
    };
}
