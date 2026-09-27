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
        $crate::set_build($crate::BuildInfo::new(
            env!("CARGO_PKG_VERSION"),
            option_env!("VECTRE_COMMIT"),
            cfg!(debug_assertions),
        ))
    };
}
