//! `server_info` (MCP-1, дизайн 2026-10-05 §4.2): «к какому серверу я
//! подключён» одним вызовом — главная причина, по которой агенты уходили в
//! скрипты: агент не знал, GUI-хост перед ним или отдельный сервер, видит ли
//! он вкладки пользователя и почему нет.
//!
//! Без аргументов, у обоих хостов. Структура и тот же текст: хост, версия и
//! сборка, транспорт и дверь, видит ли вкладки GUI, что известно о GUI (у
//! отдельного сервера — по файлу обнаружения: запущен ли, включён ли хост),
//! проект, образы (идентификатор и путь), память (частные байты, потолок,
//! ступень давления), пределы, сессии и вызовы в полёте, кто зовёт, прошлый
//! запуск, кончившийся посреди работы (крошка сторожа памяти, MEM-1b), и
//! подсказка, что делать дальше.

use std::fmt::Write as _;

use rmcp::handler::server::common::schema_for_type;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::both;
use crate::VectServer;
use crate::discovery::GuiHost;

/// GUI глазами сервера.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiOut {
    /// GUI VectRE запущен (у GUI-хоста — всегда).
    pub running: bool,
    /// В нём включён хост MCP («MCP в GUI» в Настройках).
    pub host_enabled: bool,
    /// Порт хоста на 127.0.0.1, когда он слушает.
    pub port: Option<u16>,
    /// Pid процесса GUI.
    pub pid: Option<u32>,
}

/// Образ: идентификатор и путь.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImageRefOut {
    pub image: String,
    pub path: String,
    /// MP-3: проект образа (путь `.vectre`); `null` — без проекта.
    pub project: Option<String>,
}

/// Память процесса сервера.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct MemoryOut {
    /// Частные байты процесса сейчас.
    pub private_bytes: Option<u64>,
    /// Потолок сторожа памяти (MEM-1b).
    pub ceiling_bytes: Option<u64>,
    /// Ступень давления: `normal`, `shrink`, `shed`, `trip` (MEM-2).
    pub pressure: String,
}

/// Пределы сервера.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct LimitsOut {
    /// Живых сессий старых протоколов не больше.
    pub sessions_max: usize,
    /// Одноразовая сессия закрывается после стольких секунд простоя.
    pub one_shot_idle_s: u64,
    /// Вызовов в полёте на агента не больше.
    pub in_flight_per_agent: usize,
    /// Вызовов в полёте всего не больше.
    pub in_flight_total: usize,
}

/// Кто зовёт.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CallerOut {
    /// Имя агента — подпись его записей и строк журнала.
    pub agent: String,
    /// Ключ агента, которым вошёл вызов (`null` — общий токен или без двери).
    pub key: Option<String>,
    /// `clientInfo` клиента.
    pub client: Option<String>,
    /// Вызов пришёл через мост `vectre-mcp --stdio` (pid моста).
    pub bridge_pid: Option<u32>,
}

/// Из чего собран бинарь (MCP-2).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct BuildSourceOut {
    /// Короткий коммит HEAD при сборке (`unknown` вне git).
    pub commit: String,
    /// Отпечаток исходников (FNV-1a 64 по `crates/**.rs|toml`, `Cargo.toml`,
    /// `Cargo.lock`), hex; `unknown` — не поставлен.
    pub fingerprint: String,
    /// Дерево было с незакоммиченными правками; `null` — неизвестно.
    pub dirty: Option<bool>,
}

/// SCR-1: где лежит сохранённый анализ образцов без проекта — общий
/// каталог всех хостов (`vect_perf::locations`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SampleStoreOut {
    /// Каталог хранилищ образцов (`<каталог артефактов>\samples`).
    pub path: String,
    /// Откуда путь: `locations.txt` (файл в каталоге приложения) или
    /// `default`.
    pub source: String,
}

/// CAS-1: кэш производного анализа этого процесса.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AnalysisCacheOut {
    /// Корень (`<каталог артефактов>\cache`).
    pub path: String,
    /// `on` — образы, открытые этим процессом, берут ответы из кэша; `off` —
    /// выключен (`VECTRE_CACHE=off`, нет каталога); `low space` — на томе
    /// меньше 2 ГБ свободно, кэш не пишется.
    pub state: String,
}

/// Ответ `server_info`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ServerInfoOut {
    /// `vectre-gui` — хост внутри GUI; `vectre-mcp` — отдельный сервер.
    pub server: String,
    /// `gui` или `headless`.
    pub host: String,
    pub version: String,
    /// Сборка: короткий коммит; собрано из дерева с незакоммиченными
    /// правками — `<коммит>+dirty.<отпечаток исходников>` (MCP-2).
    pub build: String,
    /// MCP-2: из чего собрано — коммит, отпечаток исходников, грязное ли дерево.
    pub build_source: BuildSourceOut,
    /// `release` или `debug`.
    pub profile: String,
    /// Версия протокола MCP этого вызова.
    pub protocol: Option<String>,
    /// `http` или `stdio`.
    pub transport: String,
    /// Адрес прослушивания (HTTP).
    pub listen: Option<String>,
    /// Дверь: `token`, `keys`, `token+keys`, `no-token`, `stdio`.
    pub door: String,
    /// Агент видит вкладки пользователя GUI (только у GUI-хоста).
    pub sees_gui_tabs: bool,
    /// Что известно о GUI; `null` — GUI не запущен.
    pub gui: Option<GuiOut>,
    /// Открытый проект `.vectre` (у GUI-хоста — активный: проект текущей
    /// вкладки, иначе выбранный последним).
    pub project: Option<String>,
    /// MP-3: все открытые проекты (у GUI-хоста их бывает несколько; запись
    /// идёт в проект образа, `undo_origin` — в названный).
    pub projects: Vec<String>,
    /// SCR-1: каталог хранилищ образцов; `null` — нет каталога приложения.
    pub sample_store: Option<SampleStoreOut>,
    /// CAS-1: кэш производного анализа; `null` — у GUI-хоста (кэш ведёт
    /// GUI, его состояние — в строке состояния окна).
    pub analysis_cache: Option<AnalysisCacheOut>,
    /// Открытые образы (у GUI-хоста — вкладки со слотом).
    pub images: Vec<ImageRefOut>,
    pub memory: MemoryOut,
    pub limits: LimitsOut,
    /// Живых сессий старых протоколов.
    pub sessions_live: usize,
    /// Отказов новой сессии на пределе.
    pub sessions_refused: u64,
    /// Вызовов в полёте всего.
    pub in_flight: usize,
    pub caller: CallerOut,
    /// Прошлые запуски, кончившиеся посреди работы (крошки сторожа памяти).
    pub last_crash: Vec<String>,
    /// Что делать дальше.
    pub hint: String,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

fn pressure_word(p: vect_perf::governor::Pressure) -> &'static str {
    use vect_perf::governor::Pressure as P;
    match p {
        P::Normal => "normal",
        P::Shrink => "shrink",
        P::Shed => "shed",
        P::Trip => "trip",
    }
}

fn gib(b: u64) -> f64 {
    b as f64 / vect_perf::governor::GIB as f64
}

impl VectServer {
    /// GUI глазами этого хоста: у GUI-хоста — он сам; у отдельного —
    /// файл обнаружения.
    fn gui_seen(&self) -> Option<GuiOut> {
        if self.ws.is_gui() {
            let port = self.host.listen.map(|a| a.port());
            return Some(GuiOut {
                running: true,
                host_enabled: true,
                port,
                pid: Some(std::process::id()),
            });
        }
        let path = self.host.discovery.as_deref()?;
        let g: GuiHost = crate::discovery::read_live(path)?;
        Some(GuiOut { running: true, host_enabled: g.host_enabled, port: g.port, pid: Some(g.pid) })
    }

    fn hint(&self, gui: Option<&GuiOut>) -> String {
        if self.ws.is_gui() {
            return "This is the MCP host inside the running VectRE GUI: images are the user's \
                    tabs (`images`, `gui_context`), writes go through the GUI and the user sees \
                    them; `gui_goto` suggests a place to the user without moving their view."
                .to_owned();
        }
        match gui {
            Some(g) if g.host_enabled => format!(
                "This is the standalone vectre-mcp: it does NOT see the GUI tabs. A VectRE GUI is \
                 running with its MCP host on 127.0.0.1:{} — connect to it through \
                 `vectre-mcp --stdio` (it attaches to the GUI by itself) or to \
                 http://127.0.0.1:{}/mcp.",
                g.port.unwrap_or(7392),
                g.port.unwrap_or(7392)
            ),
            Some(_) => "This is the standalone vectre-mcp: it does NOT see the GUI tabs. A \
                        VectRE GUI is running but its MCP host is off — the user turns it on in \
                        Settings → MCP → «MCP в GUI», then `vectre-mcp --stdio` attaches to it."
                .to_owned(),
            None => "This is the standalone vectre-mcp (no VectRE GUI is running): `open(path)` \
                     loads an image into this server; images, patches and the project here are \
                     its own."
                .to_owned(),
        }
    }
}

#[tool_router(router = server_info_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "server_info",
        description = "Какой это сервер: GUI-хост внутри запущенного VectRE (видит вкладки пользователя) или отдельный `vectre-mcp` (свои образы); версия, транспорт, запущен ли GUI и включён ли в нём хост, проект (`project` — активный, `projects` — все открытые: в GUI их бывает несколько), открытые образы (идентификатор, путь и проект), память и ступень давления, пределы, кто зовёт, прошлый запуск, кончившийся посреди работы, и подсказка. Зови первым, когда не знаешь, куда подключён (например, «видишь ли ты GUI?»). Ничего не меняет.",
        output_schema = schema_for_type::<ServerInfoOut>()
    )]
    async fn server_info(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let gui_host = self.ws.is_gui();
        let build = vect_perf::build_info();
        let gui = self.gui_seen();
        let caller = crate::caller::current();
        let images: Vec<ImageRefOut> = self
            .ws
            .list()
            .into_iter()
            .map(|(id, slot)| ImageRefOut {
                project: self.ws.image_project(&slot).map(|p| p.display().to_string()),
                image: id.0,
                path: slot.path.clone(),
            })
            .collect();
        let gov = vect_perf::governor::global();
        let pressure = pressure_word(vect_perf::governor::current_pressure()).to_owned();
        let memory = MemoryOut {
            private_bytes: vect_perf::governor::private_now(),
            ceiling_bytes: gov.map(|g| g.ceiling().hard),
            pressure,
        };
        let (per_agent, total) = self.inflight.limits();
        let sessions = self.host.sessions.as_ref().map(|b| b.snapshot()).unwrap_or_default();
        let limits = LimitsOut {
            sessions_max: self.host.sessions_max,
            one_shot_idle_s: crate::sessions::ONE_SHOT_IDLE.as_secs(),
            in_flight_per_agent: per_agent,
            in_flight_total: total,
        };
        let last_crash: Vec<String> = gov
            .map(|g| g.previous_runs().iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let hint = self.hint(gui.as_ref());
        let out = ServerInfoOut {
            server: if gui_host { "vectre-gui" } else { "vectre-mcp" }.to_owned(),
            host: if gui_host { "gui" } else { "headless" }.to_owned(),
            version: build.version.clone(),
            build: build.label(),
            build_source: BuildSourceOut {
                commit: build.commit.clone(),
                fingerprint: build.source.clone(),
                dirty: build.dirty,
            },
            profile: build.profile.to_owned(),
            protocol: ctx.protocol_version().map(|v| v.as_str().to_owned()),
            transport: self.host.transport.to_owned(),
            listen: self.host.listen.map(|a| a.to_string()),
            door: self.host.door.to_owned(),
            sees_gui_tabs: gui_host,
            gui,
            project: self.ws.project_path().map(|p| p.display().to_string()),
            projects: self.ws.project_paths().iter().map(|p| p.display().to_string()).collect(),
            sample_store: sample_store(),
            analysis_cache: self.workspace().analysis_cache().map(|(root, low)| AnalysisCacheOut {
                path: root.display().to_string(),
                state: if low { "low space" } else { "on" }.to_owned(),
            }),
            images,
            memory,
            limits,
            sessions_live: sessions.live.len(),
            sessions_refused: sessions.refused,
            in_flight: self.inflight.snapshot().1,
            caller: CallerOut {
                agent: caller.label.clone(),
                key: caller.key.clone(),
                client: caller.client.clone(),
                bridge_pid: caller.bridge_pid,
            },
            last_crash,
            hint,
            text: String::new(),
        };
        let text = info_text(&out);
        let out = ServerInfoOut { text, ..out };
        both(out.text.clone(), &out)
    }
}

/// Каталог хранилищ образцов, как его видят все хосты.
pub(crate) fn sample_store() -> Option<SampleStoreOut> {
    vect_perf::locations::samples_dir().map(|l| SampleStoreOut {
        path: l.path.display().to_string(),
        source: l.source.word().to_owned(),
    })
}

fn info_text(o: &ServerInfoOut) -> String {
    let mut t = format!(
        "{}: {} host, VectRE {} ({}, {})\n",
        o.server, o.host, o.version, o.build, o.profile
    );
    let _ = writeln!(
        t,
        "transport: {}{}, door: {}, protocol {}",
        o.transport,
        o.listen.as_deref().map(|l| format!(" on {l}")).unwrap_or_default(),
        o.door,
        o.protocol.as_deref().unwrap_or("?")
    );
    let _ = writeln!(t, "sees the GUI tabs: {}", if o.sees_gui_tabs { "yes" } else { "no" });
    match &o.gui {
        None => t.push_str("GUI: not running\n"),
        Some(g) => {
            let host = match (g.host_enabled, g.port) {
                (true, Some(p)) => format!("MCP host on 127.0.0.1:{p}"),
                (true, None) => "MCP host on".to_owned(),
                (false, _) => "MCP host off".to_owned(),
            };
            let _ = writeln!(t, "GUI: running (pid {}), {host}", g.pid.unwrap_or(0));
        }
    }
    let _ = writeln!(t, "project: {}", o.project.as_deref().unwrap_or("none"));
    if o.projects.len() > 1 {
        let _ = writeln!(t, "open projects: {}", o.projects.join(", "));
    }
    match &o.sample_store {
        Some(s) => {
            let _ = writeln!(t, "sample store: {} ({})", s.path, s.source);
        }
        None => t.push_str("sample store: none (no app dir)\n"),
    }
    if let Some(c) = &o.analysis_cache {
        let _ = writeln!(t, "analysis cache: {} ({})", c.path, c.state);
    }
    let _ = writeln!(t, "images: {}", o.images.len());
    for i in &o.images {
        let project = i.project.as_deref().map(|p| format!("  (project {p})")).unwrap_or_default();
        let _ = writeln!(t, "  {}  {}{project}", i.image, i.path);
    }
    let m = &o.memory;
    let _ = writeln!(
        t,
        "memory: {} private of a {} ceiling, pressure {}",
        m.private_bytes.map_or_else(|| "?".to_owned(), |b| format!("{:.2} GiB", gib(b))),
        m.ceiling_bytes.map_or_else(|| "?".to_owned(), |b| format!("{:.1} GiB", gib(b))),
        m.pressure
    );
    let l = &o.limits;
    let _ = writeln!(
        t,
        "limits: {} sessions (one-shot idle {} s), {} calls in flight per agent, {} in all; now {} \
         sessions, {} in flight, {} refused sessions",
        l.sessions_max,
        l.one_shot_idle_s,
        l.in_flight_per_agent,
        l.in_flight_total,
        o.sessions_live,
        o.in_flight,
        o.sessions_refused
    );
    let c = &o.caller;
    let _ = writeln!(
        t,
        "caller: {}{}{}{}",
        c.agent,
        c.key.as_deref().map(|k| format!(", key {k}")).unwrap_or_default(),
        c.client.as_deref().map(|k| format!(", client {k}")).unwrap_or_default(),
        c.bridge_pid.map(|p| format!(", via the stdio bridge (pid {p})")).unwrap_or_default()
    );
    for crash in &o.last_crash {
        let _ = writeln!(t, "last crash: {crash}");
    }
    let _ = writeln!(t, "hint: {}", o.hint);
    t
}
