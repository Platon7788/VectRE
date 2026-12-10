//! Typed settings model and its mapping to/from the `.app` [`Document`].
//! Schema 1: `[meta]` + `[application]` (nav, language, dirs, recent) +
//! optional `[layout]` (main panel sizes), `[mcp]`, `[windows]` (UI-7,
//! `settings::windows`). No `[proxy]`. Additive keys load
//! with defaults; keys of dropped sections (`[tiles]` before UI-2) are
//! ignored on load and not written back.

use std::path::{Path, PathBuf};

use crate::i18n::Locale;
use crate::nav::NavVisibility;
use crate::settings::format::{Document, Value};

/// Current config schema version, written under `[meta]`.
pub const SCHEMA: i64 = 1;

/// MEM-1b: наибольший потолок памяти, который настройка вообще держит
/// (ГиБ); у машины — свой предел `0,9 × RAM` при применении.
pub const MEMORY_CEILING_MAX_GIB: u32 = 4096;

/// CAS-1: наибольший предел кэша анализа, который настройка держит (ГиБ).
pub const ANALYSIS_CACHE_MAX_GIB: u32 = 4096;

/// Cap for remembered `.vectre` paths in Settings.
pub const RECENT_PROJECTS_CAP: usize = 8;

/// All persisted settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub application: ApplicationSettings,
    pub layout: LayoutSettings,
    pub mcp: McpSettings,
    /// UI-7 (UIA-2): `[windows]` — геометрия окон уровня программы.
    pub windows: crate::settings::windows::WindowsSettings,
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
    ///
    /// SCR-1: the truth is the shared `locations.txt` in the app dir
    /// (`vect_perf::locations`, read by `vectre-mcp` and `vectre` too) —
    /// [`Settings::adopt_shared_locations`] reads it at start,
    /// [`Settings::publish_shared_locations`] writes it on save. `VectRE.app`
    /// keeps no copy (an old one is read once to seed the shared file).
    pub artifacts_dir: String,
    /// Absolute paths to recently opened `.vectre` files (newest first).
    pub recent_projects: Vec<String>,
    /// Persist function index into `.vectre` when discovery finishes.
    pub autosave_functions_after_discover: bool,
    /// Persist function index when autoanalyze queue for an image drains.
    pub autosave_functions_after_autoanalyze: bool,
    /// Append console ring to `program/logs/DD_MM_YYYY_HH_MM_SS.log`.
    pub autosave_logs: bool,
    /// LST-1: how C++ names are shown (`names`: `short` / `full` / `mangled`).
    pub name_display: vect_db::NameDisplay,
    /// LST-2: frame names in operands and the XREF cap
    /// (`listing_frame_names`, `listing_xrefs`).
    pub listing: crate::listing_look::ListingLook,
    /// MEM-1b: потолок частной памяти процесса в ГиБ (`memory_ceiling_gib`)
    /// — сторож и Job Object; `0` — по умолчанию для этой машины
    /// (`vect_perf::governor::Ceiling::default_for`).
    pub memory_ceiling_gib: u32,
    /// CAS-1: кэш производного анализа (`analysis_cache`) — повторное
    /// открытие образца без пересчёта; корень — `<каталог артефактов>\cache`.
    pub analysis_cache: bool,
    /// CAS-1: предел кэша в ГиБ (`analysis_cache_gib`); `0` — min(10 ГБ,
    /// 5 % тома).
    pub analysis_cache_gib: u32,
    /// Файлы модулей дампа с диска (`module_files`): по умолчанию ищутся;
    /// `false` — офлайн (`vect_image::set_module_files`).
    pub module_files: bool,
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
            name_display: vect_db::NameDisplay::Short,
            listing: crate::listing_look::ListingLook::default(),
            memory_ceiling_gib: 0,
            analysis_cache: true,
            analysis_cache_gib: 0,
            module_files: true,
        }
    }
}

/// `[layout]` — sizes of the main panels the user dragged (UI-2), outer px
/// of the egui panel (block plus its half of the splitter gap). `0` — never
/// dragged: the shell's default. Out-of-range values are clamped by the
/// panel's own minimum and the window, never refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LayoutSettings {
    /// Left column (Сегменты + Функции) width (`left_width`).
    pub left_width: u32,
    /// Сегменты block height inside the column (`segments_height`).
    pub segments_height: u32,
    /// SET-1: share of the project hub's width given to the «Проекты» tree,
    /// per mille of the width both lists share (`hub_split`); the rest is
    /// «Свободные семплы». `0` — never dragged: the hub's default.
    pub hub_split: u16,
}

/// Upper bound for a remembered panel size, px — a corrupt file never
/// asks for a panel wider than any screen.
pub const LAYOUT_MAX_PX: u32 = 16_384;

/// Upper bound for a per-mille share (`[layout] hub_split`).
pub const PER_MILLE: u16 = 1000;

/// `[mcp]` — MCP: GUI-хост внутри этого процесса (стадия MG, спек MG §14)
/// и описание отдельного `vectre-mcp` для сниппета запуска.
///
/// Никогда не настраиваются (спек MG §14): адрес (только `127.0.0.1`),
/// проверки Origin / Host, правило токена (пустой не открывает никого),
/// доля агента в пуле, `patch` в GUI-хосте.
#[derive(Debug, Clone, PartialEq)]
pub struct McpSettings {
    /// GUI-хост MCP включён (`gui`). По умолчанию **выкл.**: сетевой
    /// слушатель — только по явному согласию.
    pub gui: bool,
    /// Порт GUI-хоста на `127.0.0.1` (`gui_port`). По умолчанию 7392 (7391
    /// — у `vectre-mcp`: оба могут работать рядом).
    pub gui_port: u16,
    /// Токен GUI-хоста (`gui_token`): генерируется при первом включении,
    /// «Сгенерировать заново» — новый (старый перестаёт действовать сразу).
    pub gui_token: String,
    /// Без токена (`gui_no_token`) — явная настройка с предупреждением.
    pub gui_no_token: bool,
    /// Записи агента (`agent_writes`): `direct` или `paused` — политика
    /// шлюза записей агента (MG-4, `App::agent_write`), действует сразу.
    pub agent_writes: WritePolicy,
    /// Аргументы в журнале вызовов (`journal_args`): сводка или полный JSON
    /// до 2 КиБ (канал «MCP» консоли, MG-6).
    pub journal_args: JournalArgs,
    /// MCP-1: агенты могут перезаписывать имена и комментарии, поставленные
    /// человеком (`agents_may_overwrite_human`). По умолчанию **выкл.**:
    /// такая запись агента — отказ `human_owned`.
    pub agents_may_overwrite_human: bool,
    /// Порт отдельного `vectre-mcp` для сниппета запуска. Default 7391.
    pub port: u16,
    /// Сниппет `vectre-mcp` — с `--no-token`.
    pub no_token: bool,
    /// Токен сниппета `vectre-mcp`; пусто — «сгенерированный, из stderr».
    pub token: String,
}

/// Политика шлюза записей агента в GUI-хосте (спек MG §12): `Direct` —
/// запись идёт путём пользователя, `Paused` — отказ «agent writes are paused
/// in the GUI», вид не тронут. RX-6 добавит `Propose` в ту же точку.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WritePolicy {
    #[default]
    Direct,
    Paused,
}

impl WritePolicy {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Paused => "paused",
        }
    }

    #[must_use]
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "paused" => Some(Self::Paused),
            _ => None,
        }
    }
}

/// Аргументы вызова в журнале MCP (спек MG §9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JournalArgs {
    #[default]
    Summary,
    Full,
}

impl JournalArgs {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Full => "full",
        }
    }

    #[must_use]
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "summary" => Some(Self::Summary),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Порт GUI-хоста по умолчанию.
pub const GUI_PORT: u16 = 7392;
/// Порт `vectre-mcp` по умолчанию.
pub const SERVER_PORT: u16 = 7391;

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            gui: false,
            gui_port: GUI_PORT,
            gui_token: String::new(),
            gui_no_token: false,
            agent_writes: WritePolicy::Direct,
            journal_args: JournalArgs::Summary,
            agents_may_overwrite_human: false,
            port: SERVER_PORT,
            no_token: false,
            token: String::new(),
        }
    }
}

impl McpSettings {
    /// URL GUI-хоста: `http://127.0.0.1:{gui_port}/mcp`.
    #[must_use]
    pub fn gui_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.gui_port)
    }

    /// Подключение Claude Code к GUI-хосту (спек MG §13): клиент
    /// `vectre-gui`, токен — в заголовке.
    #[must_use]
    pub fn claude_add_command(&self) -> String {
        let mut cmd = format!(
            "claude mcp add --transport http --scope user vectre-gui {}",
            self.gui_endpoint()
        );
        if !self.gui_no_token {
            cmd.push_str(&format!(" --header \"Authorization: Bearer {}\"", self.gui_token));
        }
        cmd
    }

    /// Запись `.mcp.json` проекта для GUI-хоста: токен — из переменной
    /// окружения `VECTRE_GUI_TOKEN`, в репозиторий он не попадает.
    #[must_use]
    pub fn gui_mcp_json(&self) -> String {
        let url = self.gui_endpoint();
        if self.gui_no_token {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"vectre-gui\": {{\n      \"type\": \"http\",\n      \"url\": \"{url}\"\n    }}\n  }}\n}}\n"
            )
        } else {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"vectre-gui\": {{\n      \"type\": \"http\",\n      \"url\": \"{url}\",\n      \"headers\": {{\n        \"Authorization\": \"Bearer ${{VECTRE_GUI_TOKEN}}\"\n      }}\n    }}\n  }}\n}}\n"
            )
        }
    }

    /// Первое включение GUI-хоста: токена ещё нет — сгенерировать.
    /// `true` — токен появился (настройки надо записать).
    pub fn ensure_gui_token(&mut self, fresh: impl FnOnce() -> String) -> bool {
        if self.gui && !self.gui_no_token && self.gui_token.is_empty() {
            self.gui_token = fresh();
            return true;
        }
        false
    }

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

/// Default scratch artifacts folder: `<app dir>/scratch` (APPDIR-1:
/// `VECTRE_APP_DIR` or LocalAppData/VectRE, [`vect_perf::app_dir`]), else
/// under home.
#[must_use]
pub fn default_artifacts_dir() -> PathBuf {
    if let Some(app) = vect_perf::app_dir::app_dir() {
        return app.join("scratch");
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

    /// SCR-1: take the artifacts dir from the shared `locations.txt` (one
    /// source for every host). No entry there and an old `VectRE.app` value
    /// here — seed the shared file with it once.
    pub fn adopt_shared_locations(&mut self) {
        match vect_perf::locations::configured_artifacts_dir() {
            Some(dir) => self.application.artifacts_dir = dir.display().to_string(),
            None => {
                let old = self.application.artifacts_dir.trim().to_owned();
                if !old.is_empty()
                    && let Err(e) = vect_perf::locations::set_artifacts_dir(Some(Path::new(&old)))
                {
                    tracing::warn!("artifacts dir not moved to locations.txt: {e}");
                }
            }
        }
    }

    /// SCR-1: write the artifacts dir to the shared `locations.txt` when it
    /// differs from what is there (empty — remove the entry: default).
    ///
    /// # Errors
    /// No app dir, write failed.
    pub fn publish_shared_locations(&self) -> std::io::Result<()> {
        let want = self.application.artifacts_dir.trim();
        let want = (!want.is_empty()).then(|| PathBuf::from(want));
        if vect_perf::locations::configured_artifacts_dir() == want {
            return Ok(());
        }
        vect_perf::locations::set_artifacts_dir(want.as_deref())
    }

    /// Per-sample stores (SCR-1): `<artifacts dir>/samples`.
    #[must_use]
    pub fn resolved_samples_dir(&self) -> PathBuf {
        self.resolved_artifacts_dir().join(vect_perf::locations::SAMPLES_SUBDIR)
    }

    /// CAS-1: корень кэша производного анализа — `<каталог артефактов>\cache`.
    pub fn resolved_cache_dir(&self) -> PathBuf {
        self.resolved_artifacts_dir().join(vect_perf::locations::CACHE_SUBDIR)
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
        let autosave_logs = doc.get_bool("application", "autosave_logs").unwrap_or(false);
        let name_display = doc
            .get_str("application", "names")
            .and_then(vect_db::NameDisplay::from_key)
            .unwrap_or_default();
        let listing = crate::listing_look::ListingLook {
            frame_names: doc.get_bool("application", "listing_frame_names").unwrap_or(true),
            xref_cap: doc
                .get_int("application", "listing_xrefs")
                .map_or(crate::listing_look::XREF_CAP_DEFAULT, |n| {
                    n.clamp(1, i64::from(crate::listing_look::XREF_CAP_MAX)) as u8
                }),
        };
        let memory_ceiling_gib = doc
            .get_int("application", "memory_ceiling_gib")
            .map_or(0, |n| n.clamp(0, i64::from(MEMORY_CEILING_MAX_GIB)) as u32);
        let analysis_cache = doc.get_bool("application", "analysis_cache").unwrap_or(true);
        let module_files = doc.get_bool("application", "module_files").unwrap_or(true);
        let analysis_cache_gib = doc
            .get_int("application", "analysis_cache_gib")
            .map_or(0, |n| n.clamp(0, i64::from(ANALYSIS_CACHE_MAX_GIB)) as u32);
        let px = |key: &str| {
            doc.get_int("layout", key).map_or(0, |n| n.clamp(0, i64::from(LAYOUT_MAX_PX)) as u32)
        };
        let hub_split = doc
            .get_int("layout", "hub_split")
            .map_or(0, |n| n.clamp(0, i64::from(PER_MILLE)) as u16);
        let layout = LayoutSettings {
            left_width: px("left_width"),
            segments_height: px("segments_height"),
            hub_split,
        };
        let port = |key: &str, default: u16| {
            doc.get_int("mcp", key).unwrap_or(i64::from(default)).clamp(1, 65535) as u16
        };
        let mcp_port = port("port", SERVER_PORT);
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
                name_display,
                listing,
                memory_ceiling_gib,
                analysis_cache,
                analysis_cache_gib,
                module_files,
            },
            layout,
            mcp: McpSettings {
                gui: doc.get_bool("mcp", "gui").unwrap_or(false),
                gui_port: port("gui_port", GUI_PORT),
                gui_token: doc.get_str("mcp", "gui_token").unwrap_or("").to_owned(),
                gui_no_token: doc.get_bool("mcp", "gui_no_token").unwrap_or(false),
                agent_writes: doc
                    .get_str("mcp", "agent_writes")
                    .and_then(WritePolicy::from_code)
                    .unwrap_or_default(),
                journal_args: doc
                    .get_str("mcp", "journal_args")
                    .and_then(JournalArgs::from_code)
                    .unwrap_or_default(),
                agents_may_overwrite_human: doc
                    .get_bool("mcp", "agents_may_overwrite_human")
                    .unwrap_or(false),
                port: mcp_port,
                no_token: mcp_no_token,
                token: mcp_token,
            },
            windows: crate::settings::windows::WindowsSettings::from_document(doc),
        }
    }

    /// Serialize the known schema: `[meta]`, `[application]`, and `[layout]`
    /// when a panel was dragged.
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
        doc.set("application", "autosave_logs", Value::Bool(self.application.autosave_logs));
        doc.set("application", "names", Value::Str(self.application.name_display.key().to_owned()));
        let look = self.application.listing;
        doc.set("application", "listing_frame_names", Value::Bool(look.frame_names));
        doc.set("application", "listing_xrefs", Value::Int(i64::from(look.xref_cap)));
        if self.application.memory_ceiling_gib != 0 {
            let gib = i64::from(self.application.memory_ceiling_gib);
            doc.set("application", "memory_ceiling_gib", Value::Int(gib));
        }
        if !self.application.analysis_cache {
            doc.set("application", "analysis_cache", Value::Bool(false));
        }
        if !self.application.module_files {
            doc.set("application", "module_files", Value::Bool(false));
        }
        if self.application.analysis_cache_gib != 0 {
            let gib = i64::from(self.application.analysis_cache_gib);
            doc.set("application", "analysis_cache_gib", Value::Int(gib));
        }
        if self.layout != LayoutSettings::default() {
            let l = self.layout;
            doc.set("layout", "left_width", Value::Int(i64::from(l.left_width)));
            doc.set("layout", "segments_height", Value::Int(i64::from(l.segments_height)));
            doc.set("layout", "hub_split", Value::Int(i64::from(l.hub_split)));
        }
        if self.mcp != McpSettings::default() {
            let m = &self.mcp;
            doc.set("mcp", "gui", Value::Bool(m.gui));
            doc.set("mcp", "gui_port", Value::Int(i64::from(m.gui_port)));
            if !m.gui_token.is_empty() {
                doc.set("mcp", "gui_token", Value::Str(m.gui_token.clone()));
            }
            doc.set("mcp", "gui_no_token", Value::Bool(m.gui_no_token));
            doc.set("mcp", "agent_writes", Value::Str(m.agent_writes.code().to_owned()));
            doc.set("mcp", "journal_args", Value::Str(m.journal_args.code().to_owned()));
            doc.set("mcp", "agents_may_overwrite_human", Value::Bool(m.agents_may_overwrite_human));
            doc.set("mcp", "port", Value::Int(i64::from(self.mcp.port)));
            doc.set("mcp", "no_token", Value::Bool(self.mcp.no_token));
            if !self.mcp.token.is_empty() {
                doc.set("mcp", "token", Value::Str(self.mcp.token.clone()));
            }
        }
        self.windows.write(&mut doc);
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
    fn default_is_always_visible_nav() {
        // Макет владельца (2026-09-18): на рейле четыре иконки и ничего больше.
        let s = Settings::default();
        assert_eq!(s.application.nav_visibility, NavVisibility::AlwaysVisible);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.application.projects_dir.is_empty());
        assert!(s.application.artifacts_dir.is_empty());
        assert!(s.application.recent_projects.is_empty());
        assert_eq!(s.layout, LayoutSettings::default());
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
    fn document_roundtrip_including_panel_sizes() {
        let s = Settings {
            layout: LayoutSettings { left_width: 512, segments_height: 230, hub_split: 640 },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
        let text = crate::settings::format::serialize(&s.to_document());
        assert!(text.contains("[layout]"));
        assert!(text.contains("left_width = 512"));
        assert!(text.contains("hub_split = 640"));
        let plain = crate::settings::format::serialize(&Settings::default().to_document());
        assert!(!plain.contains("[layout]"));
    }

    #[test]
    fn to_document_has_meta_schema_and_no_proxy() {
        let doc = Settings::default().to_document();
        assert_eq!(doc.get_int("meta", "schema"), Some(SCHEMA));
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("always-visible"));
        assert_eq!(doc.get_str("application", "language"), Some("ru"));
        assert!(doc.get_str("tiles", "layout").is_none());
        let text = crate::settings::format::serialize(&doc);
        assert!(!text.contains("[proxy]"));
        assert_eq!(
            text,
            "[meta]\nschema = 1\n\n[application]\nnav_visibility = \"always-visible\"\nlanguage = \"ru\"\nautosave_functions_after_discover = true\nautosave_functions_after_autoanalyze = true\nautosave_logs = false\nnames = \"short\"\nlisting_frame_names = true\nlisting_xrefs = 8\n"
        );
    }

    /// LST-1: режим имён — в `[application] names`, незнакомое слово —
    /// умолчание (короткие).
    #[test]
    fn name_display_round_trips_and_defaults_to_short() {
        let mut s = Settings::default();
        assert_eq!(s.application.name_display, vect_db::NameDisplay::Short);
        s.application.name_display = vect_db::NameDisplay::Mangled;
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back.application.name_display, vect_db::NameDisplay::Mangled);
        let bogus = crate::settings::format::parse("[application]\nnames = \"pretty\"\n").unwrap();
        assert_eq!(
            Settings::from_document(&bogus).application.name_display,
            vect_db::NameDisplay::Short
        );
    }

    /// LST-2: вид листинга — `listing_frame_names`, `listing_xrefs`; предел
    /// вне 1…64 прижимается к границе.
    #[test]
    fn listing_look_round_trips_and_clamps_the_cap() {
        let mut s = Settings::default();
        assert_eq!(s.application.listing, crate::listing_look::ListingLook::default());
        s.application.listing.frame_names = false;
        s.application.listing.xref_cap = 2;
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back.application.listing, s.application.listing);
        let wide = crate::settings::format::parse("[application]\nlisting_xrefs = 1000\n").unwrap();
        assert_eq!(Settings::from_document(&wide).application.listing.xref_cap, 64);
        let zero = crate::settings::format::parse("[application]\nlisting_xrefs = 0\n").unwrap();
        assert_eq!(Settings::from_document(&zero).application.listing.xref_cap, 1);
    }

    /// CAS-1: кэш анализа включён по умолчанию; выключенный и свой предел
    /// переживают запись, умолчания не пишутся.
    #[test]
    fn analysis_cache_settings_round_trip() {
        let s = Settings::default();
        assert!(s.application.analysis_cache);
        let text = crate::settings::format::serialize(&s.to_document());
        assert!(!text.contains("analysis_cache"), "{text}");
        let mut s = s;
        s.application.analysis_cache = false;
        s.application.analysis_cache_gib = 3;
        let back = Settings::from_document(&s.to_document());
        assert!(!back.application.analysis_cache);
        assert_eq!(back.application.analysis_cache_gib, 3);
        assert!(s.resolved_cache_dir().ends_with("cache"));
    }

    /// MEM-1b: потолок памяти — `memory_ceiling_gib`; `0` (по умолчанию
    /// машины) не пишется, отрицательное — умолчание.
    #[test]
    fn memory_ceiling_round_trips_and_auto_is_not_written() {
        let mut s = Settings::default();
        assert_eq!(s.application.memory_ceiling_gib, 0);
        assert!(!format!("{:?}", s.to_document()).contains("memory_ceiling"));
        s.application.memory_ceiling_gib = 24;
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back.application.memory_ceiling_gib, 24);
        let bad =
            crate::settings::format::parse("[application]\nmemory_ceiling_gib = -3\n").unwrap();
        assert_eq!(Settings::from_document(&bad).application.memory_ceiling_gib, 0);
    }

    #[test]
    fn unknown_or_missing_fields_fall_back_to_defaults() {
        let doc =
            crate::settings::format::parse("[application]\nnav_visibility = \"bogus\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.application.nav_visibility, NavVisibility::AlwaysVisible);
        assert_eq!(s.application.language, Locale::Ru);
        assert_eq!(s.layout, LayoutSettings::default());

        let empty = crate::settings::format::parse("[meta]\nschema = 1\n").unwrap();
        let s = Settings::from_document(&empty);
        assert_eq!(s.application.nav_visibility, NavVisibility::AlwaysVisible);
        assert_eq!(s.application.language, Locale::Ru);
        assert_eq!(s.layout, LayoutSettings::default());

        let bogus_lang =
            crate::settings::format::parse("[application]\nlanguage = \"de\"\n").unwrap();
        let s = Settings::from_document(&bogus_lang);
        assert_eq!(s.application.language, Locale::Ru);
    }

    #[test]
    fn mcp_gui_host_is_off_by_default_and_round_trips() {
        let s = Settings::default();
        assert!(!s.mcp.gui, "the GUI host listens only after an explicit opt-in");
        assert_eq!(s.mcp.gui_port, 7392);
        assert!(s.mcp.gui_token.is_empty());
        let text = crate::settings::format::serialize(&s.to_document());
        assert!(!text.contains("[mcp]"), "defaults write no [mcp] section");

        let mcp = McpSettings {
            gui: true,
            gui_port: 7400,
            gui_token: "3f1c".into(),
            gui_no_token: true,
            agent_writes: WritePolicy::Paused,
            journal_args: JournalArgs::Full,
            agents_may_overwrite_human: true,
            ..McpSettings::default()
        };
        let s = Settings { mcp, ..Default::default() };
        assert_eq!(Settings::from_document(&s.to_document()), s);
        // The removed `enabled` preference is ignored, not an error.
        let doc = crate::settings::format::parse("[mcp]\nenabled = true\n").unwrap();
        assert_eq!(Settings::from_document(&doc).mcp, McpSettings::default());
    }

    #[test]
    fn the_first_enable_generates_a_token_once() {
        let mut m = McpSettings::default();
        assert!(!m.ensure_gui_token(|| "t1".into()), "off: no token");
        m.gui = true;
        assert!(m.ensure_gui_token(|| "t1".into()));
        assert!(!m.ensure_gui_token(|| "t2".into()));
        assert_eq!(m.gui_token, "t1");
        let mut m = McpSettings { gui: true, gui_no_token: true, ..McpSettings::default() };
        assert!(!m.ensure_gui_token(|| "t".into()), "no token asked for");
    }

    #[test]
    fn claude_code_snippets_name_the_gui_host() {
        let m = McpSettings { gui_token: "abc".into(), ..McpSettings::default() };
        assert_eq!(
            m.claude_add_command(),
            "claude mcp add --transport http --scope user vectre-gui \
             http://127.0.0.1:7392/mcp --header \"Authorization: Bearer abc\""
        );
        let json = m.gui_mcp_json();
        assert!(json.contains("\"vectre-gui\""), "{json}");
        assert!(json.contains("Bearer ${VECTRE_GUI_TOKEN}"), "the token stays out of the repo");
        assert!(!json.contains("abc"));
        let open = McpSettings { gui_no_token: true, ..m };
        assert!(!open.claude_add_command().contains("Authorization"));
        assert!(!open.gui_mcp_json().contains("Authorization"));
        let _: serde_json::Value = serde_json::from_str(&open.gui_mcp_json()).unwrap();
        let _: serde_json::Value = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn an_old_tiles_section_is_ignored_and_not_written_back() {
        // UI-2: the egui_tiles dock is gone; a `VectRE.app` from before keeps
        // loading, its `[tiles]` key is dropped on the next save.
        let text = "[application]\nlanguage = \"en\"\n[tiles]\nlayout = \"{}\"\n";
        let s = Settings::from_document(&crate::settings::format::parse(text).unwrap());
        assert_eq!(s.application.language, Locale::En);
        assert_eq!(s.layout, LayoutSettings::default());
        assert!(!crate::settings::format::serialize(&s.to_document()).contains("tiles"));
    }

    #[test]
    fn panel_sizes_out_of_range_are_clamped() {
        let text = "[layout]\nleft_width = -5\nsegments_height = 999999999\nhub_split = 4000\n";
        let s = Settings::from_document(&crate::settings::format::parse(text).unwrap());
        let clamped =
            LayoutSettings { left_width: 0, segments_height: LAYOUT_MAX_PX, hub_split: PER_MILLE };
        assert_eq!(s.layout, clamped);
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
