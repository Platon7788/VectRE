//! Отчёт о фазе анализа образа и его машинная строка.
//!
//! Машинная строка — `perf v=5 key=value …`: префикс, версия схемы, ключи в
//! постоянном порядке, у каждой фазы свой набор, и каждый ключ набора есть
//! всегда (неизвестное — `-`). Так строки разных версий программы можно
//! сравнивать `grep`-ом и разбирать по пробелам. Переименовать или убрать
//! ключ — новая версия схемы ([`SCHEMA_VERSION`]); тест
//! `machine_keys_are_frozen` ловит случайную правку.

use std::fmt::Write as _;
use std::time::Duration;

use crate::build::{BuildInfo, build_info};

/// Версия схемы машинной строки (`v=`).
pub const SCHEMA_VERSION: u32 = 5;

/// Первое слово машинной строки.
pub const LINE_PREFIX: &str = "perf";

/// Фаза анализа образа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Чтение и разбор файла (PE или дамп).
    Open,
    /// Поиск функций (или загрузка их списка из индекса проекта).
    Discovery,
    /// Автоанализ UI: лёгкий снимок каждой функции.
    Autoanalyze,
    /// Перепись лифтера по всему образу (CLI, MCP).
    Census,
    /// Перепись SSA по всему образу (CLI, MCP).
    SsaCensus,
    /// Итог вкладки UI при её закрытии.
    Session,
}

impl Phase {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Discovery => "discovery",
            Self::Autoanalyze => "autoanalyze",
            Self::Census => "census",
            Self::SsaCensus => "ssa_census",
            Self::Session => "session",
        }
    }
}

/// Чем кончилась фаза.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Completed,
    Failed,
    /// Остановлена (запрос отменён, клиент ушёл).
    Cancelled,
    /// Вкладку закрыли (или сменили проект) посреди фазы.
    TabClosed,
    /// Программа выходит посреди фазы.
    AppExit,
    /// Тот же образ начал фазу заново (новый автоанализ поверх старого).
    Restarted,
}

impl Outcome {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TabClosed => "tab_closed",
            Self::AppExit => "app_exit",
            Self::Restarted => "restarted",
        }
    }
}

/// Чей CPU в отчёте.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CpuScope {
    /// Поток, на котором шла фаза.
    Thread,
    /// Потоки пула заданий UI за время фазы.
    Pool,
    /// Весь процесс.
    Process,
}

impl CpuScope {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Thread => "thread",
            Self::Pool => "pool",
            Self::Process => "process",
        }
    }
}

/// CPU фазы и чей он.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cpu {
    pub time: Duration,
    pub scope: CpuScope,
}

/// Вид образа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageKind {
    Pe,
    Dump,
}

impl ImageKind {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Dump => "dump",
        }
    }
}

/// Открытие: размер файла и, если разбор удался, что прочитано.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenStats {
    /// `None` — `stat` файла не удался.
    pub file_size: Option<u64>,
    /// `None` — образ не разобран (ошибка, отмена).
    pub parsed: Option<ParsedStats>,
}

/// Разобранный образ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStats {
    pub kind: ImageKind,
    pub bits: u32,
    /// Секции PE или регионы памяти дампа.
    pub sections: usize,
    /// Модули (у PE — один).
    pub modules: usize,
    /// Модули дампа, чей образ прочитан с диска (`MiniDumpNormal`).
    pub disk_modules: usize,
}

/// Найденные функции по источнику, давшему каждой её начало: раскладка
/// (каждая функция — ровно в одном ряду; сумма — все найденные). Порядок
/// рядов — порядок доверия: `.pdata`, экспорт, вход, таблицы загрузчика,
/// пользователь, слоты указателей; остальное нашёл обход (вызовы).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceCounts {
    pub pdata: usize,
    pub pdb: usize,
    pub exports: usize,
    pub entry: usize,
    pub loader: usize,
    pub user: usize,
    pub pointers: usize,
    /// Тела помощников CRT, сертифицированные rdex (R22, F30c).
    pub crt: usize,
    /// Начала, которые доказывает карта функций rdex и не выводит наш обход
    /// (цели переходников, обработчики `UNWIND_INFO`).
    pub map: usize,
    /// Начала по прологу в коде без единой затравки (DUMP-SEED).
    pub scan: usize,
    /// Начала по строгому прологу, до которых обход не дошёл (F24,
    /// `hole_prologue`), и то, что видно лишь из них.
    pub holes: usize,
    pub calls: usize,
}

impl SourceCounts {
    #[must_use]
    pub fn total(&self) -> usize {
        self.pdata
            + self.pdb
            + self.exports
            + self.entry
            + self.loader
            + self.user
            + self.pointers
            + self.crt
            + self.map
            + self.scan
            + self.holes
            + self.calls
    }

    /// Ряды с ключами — для обеих печатей.
    #[must_use]
    pub fn rows(&self) -> [(SourceKey, usize); 12] {
        [
            (SourceKey::Pdata, self.pdata),
            (SourceKey::Exports, self.exports),
            (SourceKey::Entry, self.entry),
            (SourceKey::Loader, self.loader),
            (SourceKey::User, self.user),
            (SourceKey::Pdb, self.pdb),
            (SourceKey::Crt, self.crt),
            (SourceKey::Map, self.map),
            (SourceKey::Pointers, self.pointers),
            (SourceKey::Scan, self.scan),
            (SourceKey::Holes, self.holes),
            (SourceKey::Calls, self.calls),
        ]
    }
}

/// Источник начала функции.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKey {
    Pdata,
    Pdb,
    Exports,
    Entry,
    Loader,
    User,
    Pointers,
    Crt,
    Map,
    Scan,
    Holes,
    Calls,
}

impl SourceKey {
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Pdata => "pdata",
            Self::Pdb => "pdb",
            Self::Exports => "exports",
            Self::Entry => "entry",
            Self::Loader => "loader",
            Self::User => "user",
            Self::Pointers => "pointers",
            Self::Crt => "crt",
            Self::Map => "map",
            Self::Scan => "scan",
            Self::Holes => "holes",
            Self::Calls => "calls",
        }
    }
}

/// Поиск функций.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryStats {
    pub functions: usize,
    /// Список взят из сохранённого индекса проекта, поиска не было.
    pub cached: bool,
    /// `None` — раскладки нет (кэш, отмена).
    pub sources: Option<SourceCounts>,
}

/// Обход функций образа (автоанализ, переписи).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkStats {
    /// Пауза внутри стены (в скорость не входит).
    pub paused: Duration,
    pub done: usize,
    pub failed: usize,
    /// Не сделано, потому что фаза остановлена.
    pub cancelled: usize,
    pub total: usize,
}

/// Итог вкладки UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub open: Option<Duration>,
    pub discovery: Option<Duration>,
    pub functions: Option<usize>,
    pub autoanalyze_runs: usize,
    pub autoanalyzed: usize,
    /// Активное (без пауз) время автоанализа всех прогонов.
    pub autoanalyze_active: Duration,
    pub pool_cpu: Option<Duration>,
}

/// Подробности фазы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    Open(OpenStats),
    Discovery(DiscoveryStats),
    Walk(WalkStats),
    Session(SessionStats),
}

/// Отчёт о фазе анализа одного образа.
#[derive(Debug, Clone, PartialEq)]
pub struct PerfReport {
    pub phase: Phase,
    /// Имя файла образа (без каталога).
    pub image: String,
    /// Первые 16 шестнадцатеричных цифр SHA-256 файла, если фронт его уже
    /// посчитал (UI — всегда; CLI — с `--perf`; сервер — нет).
    pub sha: Option<String>,
    pub outcome: Outcome,
    pub wall: Duration,
    pub cpu: Option<Cpu>,
    /// Пик частных байт процесса за фазу.
    pub peak_private: Option<u64>,
    pub detail: Detail,
}

/// Ключи машинной строки по фазам — после общих. Порядок — порядок в строке.
pub const HEAD_KEYS: [&str; 6] = ["v", "phase", "image", "sha", "outcome", "wall_ms"];
pub const OPEN_KEYS: [&str; 9] = [
    "size",
    "kind",
    "bits",
    "sections",
    "modules",
    "disk_modules",
    "cpu_ms",
    "cpu_scope",
    "peak_private_mib",
];
pub const DISCOVERY_KEYS: [&str; 17] = [
    "functions",
    "cached",
    "src_pdata",
    "src_exports",
    "src_entry",
    "src_loader",
    "src_user",
    "src_pdb",
    "src_crt",
    "src_map",
    "src_pointers",
    "src_scan",
    "src_holes",
    "src_calls",
    "cpu_ms",
    "cpu_scope",
    "peak_private_mib",
];
pub const WALK_KEYS: [&str; 10] = [
    "paused_ms",
    "active_ms",
    "done",
    "failed",
    "cancelled",
    "total",
    "fn_per_s",
    "cpu_ms",
    "cpu_scope",
    "peak_private_mib",
];
pub const SESSION_KEYS: [&str; 8] = [
    "open_ms",
    "discovery_ms",
    "functions",
    "aa_runs",
    "aa_done",
    "aa_active_ms",
    "pool_cpu_ms",
    "peak_private_mib",
];
pub const TAIL_KEYS: [&str; 3] = ["ver", "build", "profile"];

fn ms(d: Duration) -> String {
    d.as_millis().to_string()
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

fn mib(bytes: u64) -> String {
    // Округление к ближайшему: 1,6 МиБ → 2.
    ((bytes + (1 << 19)) >> 20).to_string()
}

/// Значение машинной строки: без пробелов, `=` и кавычек — как есть; иначе в
/// кавычках с `\"` и `\\`. Пустое — `""`.
#[must_use]
pub fn quote(v: &str) -> String {
    let plain =
        !v.is_empty() && !v.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '=' | '\\'));
    if plain {
        return v.to_owned();
    }
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl PerfReport {
    /// Активное время обхода — стена без пауз; у других фаз — стена.
    #[must_use]
    pub fn active(&self) -> Duration {
        match &self.detail {
            Detail::Walk(w) => self.wall.saturating_sub(w.paused),
            _ => self.wall,
        }
    }

    /// Функций в секунду активного времени — у обхода.
    #[must_use]
    pub fn fn_per_s(&self) -> Option<f64> {
        match &self.detail {
            Detail::Walk(w) => crate::meter::per_second(w.done + w.failed, self.active()),
            _ => None,
        }
    }

    /// Пары ключ — значение машинной строки (без префикса).
    #[must_use]
    pub fn machine_fields(&self, build: &BuildInfo) -> Vec<(&'static str, String)> {
        let mut f: Vec<(&'static str, String)> = vec![
            ("v", SCHEMA_VERSION.to_string()),
            ("phase", self.phase.key().to_owned()),
            ("image", quote(&self.image)),
            ("sha", self.sha.as_deref().map_or_else(|| "-".to_owned(), quote)),
            ("outcome", self.outcome.key().to_owned()),
            ("wall_ms", ms(self.wall)),
        ];
        let cpu_ms = opt(self.cpu.map(|c| c.time.as_millis()));
        let cpu_scope = opt(self.cpu.map(|c| c.scope.key()));
        let peak = self.peak_private.map_or_else(|| "-".to_owned(), mib);
        match &self.detail {
            Detail::Open(o) => f.extend([
                ("size", opt(o.file_size)),
                ("kind", opt(o.parsed.as_ref().map(|p| p.kind.key()))),
                ("bits", opt(o.parsed.as_ref().map(|p| p.bits))),
                ("sections", opt(o.parsed.as_ref().map(|p| p.sections))),
                ("modules", opt(o.parsed.as_ref().map(|p| p.modules))),
                ("disk_modules", opt(o.parsed.as_ref().map(|p| p.disk_modules))),
                ("cpu_ms", cpu_ms),
                ("cpu_scope", cpu_scope),
                ("peak_private_mib", peak),
            ]),
            Detail::Discovery(d) => {
                let src = |k: SourceKey| {
                    opt(d.sources.map(|s| {
                        s.rows().into_iter().find(|(key, _)| *key == k).map_or(0, |(_, n)| n)
                    }))
                };
                f.extend([
                    ("functions", d.functions.to_string()),
                    ("cached", u8::from(d.cached).to_string()),
                    ("src_pdata", src(SourceKey::Pdata)),
                    ("src_exports", src(SourceKey::Exports)),
                    ("src_entry", src(SourceKey::Entry)),
                    ("src_loader", src(SourceKey::Loader)),
                    ("src_user", src(SourceKey::User)),
                    ("src_pdb", src(SourceKey::Pdb)),
                    ("src_crt", src(SourceKey::Crt)),
                    ("src_map", src(SourceKey::Map)),
                    ("src_pointers", src(SourceKey::Pointers)),
                    ("src_scan", src(SourceKey::Scan)),
                    ("src_holes", src(SourceKey::Holes)),
                    ("src_calls", src(SourceKey::Calls)),
                    ("cpu_ms", cpu_ms),
                    ("cpu_scope", cpu_scope),
                    ("peak_private_mib", peak),
                ]);
            }
            Detail::Walk(w) => f.extend([
                ("paused_ms", ms(w.paused)),
                ("active_ms", ms(self.active())),
                ("done", w.done.to_string()),
                ("failed", w.failed.to_string()),
                ("cancelled", w.cancelled.to_string()),
                ("total", w.total.to_string()),
                ("fn_per_s", opt(self.fn_per_s().map(|v| format!("{v:.1}")))),
                ("cpu_ms", cpu_ms),
                ("cpu_scope", cpu_scope),
                ("peak_private_mib", peak),
            ]),
            Detail::Session(s) => f.extend([
                ("open_ms", opt(s.open.map(|d| d.as_millis()))),
                ("discovery_ms", opt(s.discovery.map(|d| d.as_millis()))),
                ("functions", opt(s.functions)),
                ("aa_runs", s.autoanalyze_runs.to_string()),
                ("aa_done", s.autoanalyzed.to_string()),
                ("aa_active_ms", ms(s.autoanalyze_active)),
                ("pool_cpu_ms", opt(s.pool_cpu.map(|d| d.as_millis()))),
                ("peak_private_mib", peak),
            ]),
        }
        f.extend([
            ("ver", quote(&build.version)),
            ("build", quote(&build.commit)),
            ("profile", build.profile.to_owned()),
        ]);
        f
    }

    /// Машинная строка со сборкой процесса ([`crate::set_build`]).
    #[must_use]
    pub fn machine_line(&self) -> String {
        self.machine_line_with(&build_info())
    }

    /// Машинная строка с данной сборкой (тесты — постоянная).
    #[must_use]
    pub fn machine_line_with(&self, build: &BuildInfo) -> String {
        let mut line = String::from(LINE_PREFIX);
        for (k, v) in self.machine_fields(build) {
            let _ = write!(line, " {k}={v}");
        }
        line
    }
}

/// Ключи машинной строки фазы — все, по порядку.
#[must_use]
pub fn keys_of(phase: Phase) -> Vec<&'static str> {
    let body: &[&str] = match phase {
        Phase::Open => &OPEN_KEYS,
        Phase::Discovery => &DISCOVERY_KEYS,
        Phase::Autoanalyze | Phase::Census | Phase::SsaCensus => &WALK_KEYS,
        Phase::Session => &SESSION_KEYS,
    };
    HEAD_KEYS.iter().chain(body).chain(TAIL_KEYS.iter()).copied().collect()
}
