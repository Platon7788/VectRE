//! Typed settings model and its mapping to/from the `.app` [`Document`].
//! Schema 1: `[meta]` + `[application]` (nav, language, dirs, recent) +
//! optional `[tiles]`. No `[proxy]`. Additive keys load with defaults.

use std::path::{Path, PathBuf};

use crate::i18n::Locale;
use crate::nav::NavVisibility;
use crate::settings::format::{Document, Value};

/// Current config schema version, written under `[meta]`.
pub const SCHEMA: i64 = 1;

/// Cap for remembered `.vectre` paths in Settings.
pub const RECENT_PROJECTS_CAP: usize = 8;

/// All persisted settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub application: ApplicationSettings,
    pub tiles: TilesSettings,
    pub mcp: McpSettings,
}

/// `[application]` — general app preferences.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplicationSettings {
    pub nav_visibility: NavVisibility,
    /// UI language. Default [`Locale::Ru`].
    pub language: Locale,
    /// Directory for new `.vectre` files. Empty → [`default_projects_dir`].
    pub projects_dir: String,
    /// Scratch / no-project artifact directory. Empty → [`default_artifacts_dir`].
    pub artifacts_dir: String,
    /// Absolute paths to recently opened `.vectre` files (newest first).
    pub recent_projects: Vec<String>,
    /// Persist function index into `.vectre` when discovery finishes.
    pub autosave_functions_after_discover: bool,
    /// Persist function index when autoanalyze queue for an image drains.
    pub autosave_functions_after_autoanalyze: bool,
    /// Append console ring to `program/logs/DD_MM_YYYY_HH_MM_SS.log`.
    pub autosave_logs: bool,
}

impl Default for ApplicationSettings {
    fn default() -> Self {
        Self {
            nav_visibility: NavVisibility::default(),
            language: Locale::default(),
            projects_dir: String::new(),
            artifacts_dir: String::new(),
            recent_projects: Vec::new(),
            autosave_functions_after_discover: true,
            autosave_functions_after_autoanalyze: true,
            autosave_logs: false,
        }
    }
}

/// `[tiles]` — serialized `egui_tiles` workspace tree.
///
/// Empty `layout` means "use the default listing|graph / C|hex split".
/// Corrupt JSON is kept here (load of the `.app` file never fails) and
/// interpreted as default by [`crate::tiles::load`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TilesSettings {
    pub layout: String,
}

/// `[mcp]` — how the GUI describes / prefers `vectre-mcp`.
///
/// The shell does not spawn the server yet; these fields drive copy-paste
/// snippets and a future Start/Stop control.
#[derive(Debug, Clone, PartialEq)]
pub struct McpSettings {
    /// Operator wants MCP available (preference flag).
    pub enabled: bool,
    /// Loopback HTTP port. Default 7391.
    pub port: u16,
    /// When true, generated snippets use `--no-token`.
    pub no_token: bool,
    /// Optional fixed Bearer token; empty → snippet says "auto-generated".
    pub token: String,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self { enabled: false, port: 7391, no_token: false, token: String::new() }
    }
}

impl McpSettings {
    /// `http://127.0.0.1:{port}/mcp`
    #[must_use]
    pub fn http_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// Cursor-style mcp.json fragment (HTTP).
    #[must_use]
    pub fn cursor_mcp_json(&self) -> String {
        let url = self.http_endpoint();
        if self.no_token {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"vectre\": {{\n      \"url\": \"{url}\"\n    }}\n  }}\n}}\n"
            )
        } else if self.token.is_empty() {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"vectre\": {{\n      \"url\": \"{url}\",\n      \"headers\": {{\n        \"Authorization\": \"Bearer <token-from-vectre-mcp-stderr>\"\n      }}\n    }}\n  }}\n}}\n"
            )
        } else {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"vectre\": {{\n      \"url\": \"{url}\",\n      \"headers\": {{\n        \"Authorization\": \"Bearer {}\"\n      }}\n    }}\n  }}\n}}\n",
                self.token
            )
        }
    }

    /// CLI example to start the server with these prefs.
    #[must_use]
    pub fn launch_command(&self) -> String {
        let mut cmd = format!("vectre-mcp --listen 127.0.0.1:{}", self.port);
        if self.no_token {
            cmd.push_str(" --no-token");
        } else if !self.token.is_empty() {
            cmd.push_str(&format!(" --token {}", self.token));
        }
        cmd
    }
}

/// Default folder for new projects: Documents/VectRE/Projects.
#[must_use]
pub fn default_projects_dir() -> PathBuf {
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join("Documents").join("VectRE").join("Projects");
    }
    PathBuf::from("VectRE").join("Projects")
}

/// Default scratch artifacts folder: LocalAppData/VectRE/scratch (or home).
#[must_use]
pub fn default_artifacts_dir() -> PathBuf {
    if let Ok(base) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(base).join("VectRE").join("scratch");
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join(".local").join("share").join("VectRE").join("scratch");
    }
    PathBuf::from("VectRE").join("scratch")
}

impl Settings {
    /// Resolved projects directory (config or default).
    #[must_use]
    pub fn resolved_projects_dir(&self) -> PathBuf {
        let raw = self.application.projects_dir.trim();
        if raw.is_empty() { default_projects_dir() } else { PathBuf::from(raw) }
    }

    /// Resolved scratch/artifacts directory (config or default).
    #[must_use]
    pub fn resolved_artifacts_dir(&self) -> PathBuf {
        let raw = self.application.artifacts_dir.trim();
        if raw.is_empty() { default_artifacts_dir() } else { PathBuf::from(raw) }
    }

    /// Remember a `.vectre` path (dedupe, newest first, cap [`RECENT_PROJECTS_CAP`]).
    pub fn remember_project(&mut self, path: &Path) {
        let shown = path.to_string_lossy().into_owned();
        self.application.recent_projects.retain(|p| p != &shown);
        self.application.recent_projects.insert(0, shown);
        self.application.recent_projects.truncate(RECENT_PROJECTS_CAP);
    }

    /// Read settings from a document, tolerating missing/invalid fields by
    /// falling back to defaults (never fails).
    #[must_use]
    pub fn from_document(doc: &Document) -> Self {
        if let Some(schema) = doc.get_int("meta", "schema")
            && schema != SCHEMA
        {
            tracing::warn!(schema, "VectRE.app schema is not 1; loading known keys");
        }
        let nav_visibility = doc
            .get_str("application", "nav_visibility")
            .and_then(NavVisibility::from_code)
            .unwrap_or_default();
        let language =
            doc.get_str("application", "language").and_then(Locale::from_code).unwrap_or_default();
        let projects_dir = doc.get_str("application", "projects_dir").unwrap_or("").to_owned();
        let artifacts_dir = doc.get_str("application", "artifacts_dir").unwrap_or("").to_owned();
        let recent_projects =
            doc.get_str("application", "recent_projects").map(parse_recent).unwrap_or_default();
        let autosave_functions_after_discover =
            doc.get_bool("application", "autosave_functions_after_discover").unwrap_or(true);
        let autosave_functions_after_autoanalyze =
            doc.get_bool("application", "autosave_functions_after_autoanalyze").unwrap_or(true);
        let autosave_logs =
            doc.get_bool("application", "autosave_logs").unwrap_or(false);
        let layout = doc.get_str("tiles", "layout").unwrap_or("").to_owned();
        let mcp_enabled = doc.get_bool("mcp", "enabled").unwrap_or(false);
        let mcp_port = doc.get_int("mcp", "port").unwrap_or(7391).clamp(1, 65535) as u16;
        let mcp_no_token = doc.get_bool("mcp", "no_token").unwrap_or(false);
        let mcp_token = doc.get_str("mcp", "token").unwrap_or("").to_owned();
        Self {
            application: ApplicationSettings {
                nav_visibility,
                language,
                projects_dir,
                artifacts_dir,
                recent_projects,
                autosave_functions_after_discover,
                autosave_functions_after_autoanalyze,
                autosave_logs,
            },
            tiles: TilesSettings { layout },
            mcp: McpSettings {
                enabled: mcp_enabled,
                port: mcp_port,
                no_token: mcp_no_token,
                token: mcp_token,
            },
        }
    }

    /// Serialize the known schema: `[meta]`, `[application]`, and `[tiles]`
    /// when a layout JSON is present.
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("meta", "schema", Value::Int(SCHEMA));
        doc.set(
            "application",
            "nav_visibility",
            Value::Str(self.application.nav_visibility.code().to_owned()),
        );
        doc.set("application", "language", Value::Str(self.application.language.code().to_owned()));
        if !self.application.projects_dir.is_empty() {
            doc.set(
                "application",
                "projects_dir",
                Value::Str(self.application.projects_dir.clone()),
            );
        }
        if !self.application.artifacts_dir.is_empty() {
            doc.set(
                "application",
                "artifacts_dir",
                Value::Str(self.application.artifacts_dir.clone()),
            );
        }
        if !self.application.recent_projects.is_empty() {
            doc.set(
                "application",
                "recent_projects",
                Value::Str(self.application.recent_projects.join("|")),
            );
        }
        doc.set(
            "application",
            "autosave_functions_after_discover",
            Value::Bool(self.application.autosave_functions_after_discover),
        );
        doc.set(
            "application",
            "autosave_functions_after_autoanalyze",
            Value::Bool(self.application.autosave_functions_after_autoanalyze),
        );
        doc.set(
            "application",
            "autosave_logs",
            Value::Bool(self.application.autosave_logs),
        );
        if !self.tiles.layout.is_empty() {
            doc.set("tiles", "layout", Value::Str(self.tiles.layout.clone()));
        }
        if self.mcp.enabled
            || self.mcp.port != 7391
            || self.mcp.no_token
            || !self.mcp.token.is_empty()
        {
            doc.set("mcp", "enabled", Value::Bool(self.mcp.enabled));
            doc.set("mcp", "port", Value::Int(i64::from(self.mcp.port)));
            doc.set("mcp", "no_token", Value::Bool(self.mcp.no_token));
            if !self.mcp.token.is_empty() {
                doc.set("mcp", "token", Value::Str(self.mcp.token.clone()));
            }
        }
        doc
    }
}

fn parse_recent(raw: &str) -> Vec<String> {
    raw.split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(RECENT_PROJECTS_CAP)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_manual_nav() {
        let s = Settings::default();
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.application.projects_dir.is_empty());
        assert!(s.application.artifacts_dir.is_empty());
        assert!(s.application.recent_projects.is_empty());
        assert!(s.tiles.layout.is_empty());
    }

    #[test]
    fn document_roundtrip_including_nav_visibility_and_language() {
        let s = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AlwaysVisible,
                language: Locale::En,
                ..Default::default()
            },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
        assert_eq!(back.application.language, Locale::En);
    }

    #[test]
    fn document_roundtrip_including_dirs_and_recent() {
        let s = Settings {
            application: ApplicationSettings {
                projects_dir: r"D:\data\projects".into(),
                artifacts_dir: r"D:\data\scratch".into(),
                recent_projects: vec![r"D:\a.vectre".into(), r"D:\b.vectre".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
    }

    #[test]
    fn remember_project_dedupes_and_caps() {
        let mut s = Settings::default();
        for i in 0..12 {
            s.remember_project(Path::new(&format!("/tmp/p{i}.vectre")));
        }
        assert_eq!(s.application.recent_projects.len(), RECENT_PROJECTS_CAP);
        assert_eq!(s.application.recent_projects[0], "/tmp/p11.vectre");
        s.remember_project(Path::new("/tmp/p5.vectre"));
        assert_eq!(s.application.recent_projects[0], "/tmp/p5.vectre");
        assert_eq!(
            s.application.recent_projects.iter().filter(|p| *p == "/tmp/p5.vectre").count(),
            1
        );
    }

    #[test]
    fn document_roundtrip_including_tiles_json() {
        let s = Settings {
            tiles: TilesSettings { layout: r#"{"root":1,"note":"a\"b"}"#.into() },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
        let text = crate::settings::format::serialize(&s.to_document());
        assert!(text.contains("[tiles]"));
        assert!(text.contains("layout = "));
    }

    #[test]
    fn to_document_has_meta_schema_and_no_proxy() {
        let doc = Settings::default().to_document();
        assert_eq!(doc.get_int("meta", "schema"), Some(SCHEMA));
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("manual"));
        assert_eq!(doc.get_str("application", "language"), Some("ru"));
        assert!(doc.get_str("tiles", "layout").is_none());
        let text = crate::settings::format::serialize(&doc);
        assert!(!text.contains("[proxy]"));
        assert_eq!(
            text,
            "[meta]\nschema = 1\n\n[application]\nnav_visibility = \"manual\"\nlanguage = \"ru\"\nautosave_functions_after_discover = true\nautosave_functions_after_autoanalyze = true\nautosave_logs = false\n"
        );
    }

    #[test]
    fn unknown_or_missing_fields_fall_back_to_defaults() {
        let doc =
            crate::settings::format::parse("[application]\nnav_visibility = \"bogus\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.tiles.layout.is_empty());

        let empty = crate::settings::format::parse("[meta]\nschema = 1\n").unwrap();
        let s = Settings::from_document(&empty);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.tiles.layout.is_empty());

        let bogus_lang =
            crate::settings::format::parse("[application]\nlanguage = \"de\"\n").unwrap();
        let s = Settings::from_document(&bogus_lang);
        assert_eq!(s.application.language, Locale::Ru);
    }

    #[test]
    fn corrupt_tiles_layout_is_kept_on_the_model() {
        let doc = crate::settings::format::parse("[tiles]\nlayout = \"{\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.tiles.layout, "{");
    }

    #[test]
    fn resolved_dirs_use_defaults_when_empty() {
        let s = Settings::default();
        assert_eq!(s.resolved_projects_dir(), default_projects_dir());
        assert_eq!(s.resolved_artifacts_dir(), default_artifacts_dir());
        let s = Settings {
            application: ApplicationSettings {
                projects_dir: "/custom/p".into(),
                artifacts_dir: "/custom/a".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(s.resolved_projects_dir(), PathBuf::from("/custom/p"));
        assert_eq!(s.resolved_artifacts_dir(), PathBuf::from("/custom/a"));
    }
}
