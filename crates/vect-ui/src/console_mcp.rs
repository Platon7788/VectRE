//! MG-6: канал «MCP» консоли (спек MG §9.4) — журнал вызовов GUI-хоста.
//!
//! Таблица вызовов ([`egui_vtable::virtual_table`], как канал «Журнал»):
//! время, инструмент, аргументы (сводка или полные — настройка
//! `journal_args`), образ, мс (очередь + работа — в подсказке), итог
//! (цвет как у уровня журнала), размер ответа, запись. Фильтр — по
//! инструменту, итогу и «только записи». Клик по строке — подробности под
//! таблицей: аргументы, полный текст ошибки, было → стало у записи агента,
//! строки `perf`. Над таблицей — сворачиваемая таблица метрик по
//! инструментам ([`McpJournal::metrics`]: вызовы, не ok, p50 / p95 / max,
//! за 60 с, средний размер) с «Сбросить». «Очистить», «Экспорт» (TSV
//! показанных строк), выключатели «Пауза записей агента» (`agent_writes`)
//! и «Полные аргументы» (`journal_args`).
//!
//! ## Цена
//!
//! Снимок кольца и строки таблицы перестраиваются, только когда сменилась
//! ревизия журнала или фильтр; метрики (сортировка длительностей) — только
//! пока таблица метрик развёрнута: по ревизии и раз в секунду (колонка «за
//! 60 с» стареет и без вызовов). Закрытая консоль сюда не заходит вовсе.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use egui::{Align, Color32, Layout, RichText, Ui};
use egui_vtable::{
    Align as ColAlign, Borders, CellStyle, ColumnDef, Selection, TableConfig, TableRow, TableState,
    virtual_table,
};
use vect_mcp::journal::{CallKind, CallRecord, Outcome};
use vect_theme::Tokens;

use crate::console::{ROW_H, format_ts, level_palette};
use crate::i18n::{Key, Locale};
use crate::logs::LogLevel;
use crate::mcp_host::McpJournal;
use crate::mcp_host::journal::ToolMetrics;
use crate::settings::model::{JournalArgs, McpSettings, WritePolicy};
use crate::theme::table_theme;

const COL_TIME: usize = 0;
const COL_TOOL: usize = 1;
const COL_ARGS: usize = 2;
const COL_IMAGE: usize = 3;
const COL_MS: usize = 4;
const COL_OUTCOME: usize = 5;
const COL_SIZE: usize = 6;
const COL_WRITE: usize = 7;

const M_TOOL: usize = 0;
const M_CALLS: usize = 1;
const M_ERRORS: usize = 2;
const M_P50: usize = 3;
const M_P95: usize = 4;
const M_MAX: usize = 5;
const M_MINUTE: usize = 6;
const M_AVG: usize = 7;

/// Строк метрик без прокрутки (дальше — прокрутка внутри таблицы).
const METRICS_ROWS: usize = 6;

/// Высота панели подробностей вызова.
const DETAILS_H: f32 = 104.0;

/// Метрики пересчитываются не чаще (колонка «за 60 с» стареет со временем).
const METRICS_EVERY: Duration = Duration::from_secs(1);

/// Длинный опрос (`gui_context` с ожиданием): его время — ожидание.
const POLL_TOOL: &str = "gui_context";

const DLG_EXPORT: &str = "console.mcp_export";

/// Что канал получает от `App`.
pub(crate) struct McpChannel<'a> {
    pub(crate) journal: &'a McpJournal,
    /// Адрес запущенного GUI-хоста; `None` — выключен или не запущен.
    pub(crate) host: Option<std::net::SocketAddr>,
    /// `agent_writes`, `journal_args` — выключатели канала.
    pub(crate) settings: &'a mut McpSettings,
}

impl McpChannel<'_> {
    /// Канал виден, пока хост запущен или в кольце есть записи (спек §9.4).
    pub(crate) fn visible(&self) -> bool {
        self.host.is_some() || !self.journal.is_empty()
    }
}

/// Фильтр итога.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OutcomeFilter {
    #[default]
    All,
    Ok,
    NotOk,
    Refused,
    Invalid,
    Internal,
    Cancelled,
}

impl OutcomeFilter {
    const EVERY: [Self; 7] = [
        Self::All,
        Self::Ok,
        Self::NotOk,
        Self::Refused,
        Self::Invalid,
        Self::Internal,
        Self::Cancelled,
    ];

    fn matches(self, o: Outcome) -> bool {
        match self {
            Self::All => true,
            Self::Ok => o == Outcome::Ok,
            Self::NotOk => o != Outcome::Ok,
            Self::Refused => o == Outcome::Refused,
            Self::Invalid => o == Outcome::Invalid,
            Self::Internal => o == Outcome::Internal,
            Self::Cancelled => o == Outcome::Cancelled,
        }
    }

    fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::All => locale.t(Key::McpOutcomeAll),
            Self::Ok => Outcome::Ok.key(),
            Self::NotOk => locale.t(Key::McpOutcomeNotOk),
            Self::Refused => Outcome::Refused.key(),
            Self::Invalid => Outcome::Invalid.key(),
            Self::Internal => Outcome::Internal.key(),
            Self::Cancelled => Outcome::Cancelled.key(),
        }
    }
}

/// Фильтр строк канала.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct McpFilter {
    /// `None` — все инструменты.
    pub(crate) tool: Option<String>,
    pub(crate) outcome: OutcomeFilter,
    pub(crate) writes_only: bool,
}

impl McpFilter {
    fn matches(&self, r: &CallRecord) -> bool {
        self.tool.as_deref().is_none_or(|t| t == r.name)
            && self.outcome.matches(r.outcome)
            && (!self.writes_only || r.write)
    }
}

/// Состояние канала — живёт в `ConsoleState`.
pub(crate) struct McpConsoleState {
    /// Снимок кольца и номер его первой записи в журнале.
    cached: Vec<Arc<CallRecord>>,
    first_ordinal: u64,
    cached_rev: Option<u64>,
    pub(crate) filter: McpFilter,
    filtered_for: Option<McpFilter>,
    /// Инструменты снимка — для выбора в фильтре (по имени).
    tools: Vec<String>,
    rows: Vec<McpRow>,
    rows_version: u64,
    table: TableState,
    pub(crate) metrics_open: bool,
    metrics: Vec<MetricsRow>,
    metrics_at: Option<(u64, Instant)>,
    metrics_version: u64,
    metrics_table: TableState,
}

impl Default for McpConsoleState {
    fn default() -> Self {
        Self {
            cached: Vec::new(),
            first_ordinal: 1,
            cached_rev: None,
            filter: McpFilter::default(),
            filtered_for: None,
            tools: Vec::new(),
            rows: Vec::new(),
            rows_version: 0,
            table: TableState::new(),
            metrics_open: false,
            metrics: Vec::new(),
            metrics_at: None,
            metrics_version: 0,
            metrics_table: TableState::new(),
        }
    }
}

/// Цвета строки, снятые с токенов один раз при сборке строк.
#[derive(Clone, Copy)]
struct McpPalette {
    muted: Color32,
    ink: Color32,
    ink_dim: Color32,
    accent: Color32,
}

impl McpPalette {
    fn of(tokens: &Tokens) -> Self {
        Self {
            muted: tokens.muted.to_color32(),
            ink: tokens.ink.to_color32(),
            ink_dim: tokens.ink_dim.to_color32(),
            accent: tokens.accent.to_color32(),
        }
    }
}

/// Цвет итога — как у уровня журнала (спек §9.4): ok — ink, refused —
/// warn, invalid / internal — error, cancelled — muted.
fn outcome_style(o: Outcome, pal: McpPalette) -> CellStyle {
    match o {
        Outcome::Ok => CellStyle { fg: Some(pal.ink), bg: None },
        Outcome::Refused => {
            let (fg, bg) = level_palette(LogLevel::Warn);
            CellStyle { fg: Some(fg), bg: Some(bg) }
        }
        Outcome::Invalid | Outcome::Internal => {
            let (fg, bg) = level_palette(LogLevel::Error);
            CellStyle { fg: Some(fg), bg: Some(bg) }
        }
        Outcome::Cancelled => CellStyle { fg: Some(pal.muted), bg: None },
    }
}

fn unix_ms(r: &CallRecord) -> u64 {
    r.at.duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// Миллисекунды: до 10 — с десятой, дальше — целые.
pub(crate) fn fmt_ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1e3;
    if ms < 10.0 { format!("{ms:.1}") } else { format!("{ms:.0}") }
}

/// Размер: байты, КБ, МБ (по 1024).
pub(crate) fn fmt_bytes(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f < K {
        format!("{n} B")
    } else if f < K * K {
        format!("{:.1} KB", f / K)
    } else {
        format!("{:.1} MB", f / (K * K))
    }
}

/// Работа вызова — стена без ожидания в очереди.
fn work(r: &CallRecord) -> Duration {
    r.wall.saturating_sub(r.queued)
}

/// Строка таблицы вызовов.
struct McpRow {
    rec: Arc<CallRecord>,
    /// Номер записи в журнале — ключ выделения.
    ordinal: u64,
    pal: McpPalette,
    locale: Locale,
}

impl TableRow for McpRow {
    fn cell(&self, col: usize, out: &mut String) {
        use std::fmt::Write as _;
        out.clear();
        let r = &self.rec;
        match col {
            COL_TIME => out.push_str(&format_ts(unix_ms(r))),
            COL_TOOL => {
                out.push_str(&r.name);
                if r.kind != CallKind::Tool {
                    let _ = write!(out, " [{}]", r.kind.key());
                }
            }
            COL_ARGS => out.push_str(&r.args),
            COL_IMAGE => out.push_str(r.image.as_deref().unwrap_or("—")),
            COL_MS => out.push_str(&fmt_ms(r.wall)),
            COL_OUTCOME => out.push_str(r.outcome.key()),
            COL_SIZE => {
                if r.result_bytes > 0 {
                    out.push_str(&fmt_bytes(r.result_bytes as u64));
                }
            }
            COL_WRITE => {
                if r.write {
                    out.push('✎');
                }
            }
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        let fg = |c| Some(CellStyle { fg: Some(c), bg: None });
        match col {
            COL_TIME | COL_SIZE => fg(self.pal.muted),
            COL_TOOL => fg(self.pal.ink),
            COL_ARGS | COL_IMAGE | COL_MS => fg(self.pal.ink_dim),
            COL_OUTCOME => Some(outcome_style(self.rec.outcome, self.pal)),
            COL_WRITE => fg(self.pal.accent),
            _ => None,
        }
    }

    fn compare(&self, other: &Self, col: usize) -> std::cmp::Ordering {
        let (a, b) = (&self.rec, &other.rec);
        match col {
            COL_TOOL => a.name.cmp(&b.name).then(self.ordinal.cmp(&other.ordinal)),
            COL_ARGS => a.args.cmp(&b.args).then(self.ordinal.cmp(&other.ordinal)),
            COL_IMAGE => a.image.cmp(&b.image).then(self.ordinal.cmp(&other.ordinal)),
            COL_MS => a.wall.cmp(&b.wall).then(self.ordinal.cmp(&other.ordinal)),
            COL_OUTCOME => {
                a.outcome.key().cmp(b.outcome.key()).then(self.ordinal.cmp(&other.ordinal))
            }
            COL_SIZE => a.result_bytes.cmp(&b.result_bytes).then(self.ordinal.cmp(&other.ordinal)),
            COL_WRITE => a.write.cmp(&b.write).then(self.ordinal.cmp(&other.ordinal)),
            _ => self.ordinal.cmp(&other.ordinal),
        }
    }

    fn matches(&self, _needle: &str) -> bool {
        // Фильтр — внешний (инструмент / итог / записи), до таблицы.
        true
    }

    fn key(&self) -> Option<u64> {
        Some(self.ordinal)
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        let r = &self.rec;
        match col {
            COL_MS => Some(
                self.locale
                    .t(Key::McpMsHint)
                    .replace("{q}", &fmt_ms(r.queued))
                    .replace("{w}", &fmt_ms(work(r))),
            ),
            COL_OUTCOME if !r.error.is_empty() => Some(r.error.clone()),
            // У обрезанных аргументов подсказку даёт сам виджет.
            COL_ARGS => None,
            _ => {
                let mut s = r.args.clone();
                for line in &r.perf {
                    s.push('\n');
                    s.push_str(line);
                }
                (!s.is_empty()).then_some(s)
            }
        }
    }
}

/// Строка таблицы метрик.
struct MetricsRow {
    m: ToolMetrics,
    locale: Locale,
    pal: McpPalette,
}

impl TableRow for MetricsRow {
    fn cell(&self, col: usize, out: &mut String) {
        use std::fmt::Write as _;
        out.clear();
        let m = &self.m;
        let _ = match col {
            M_TOOL => {
                out.push_str(&m.name);
                if m.name == POLL_TOOL {
                    out.push_str(self.locale.t(Key::McpPollNote));
                }
                Ok(())
            }
            M_CALLS => write!(out, "{}", m.calls),
            M_ERRORS => write!(out, "{}", m.errors()),
            M_P50 => write!(out, "{}", fmt_ms(m.p50)),
            M_P95 => write!(out, "{}", fmt_ms(m.p95)),
            M_MAX => write!(out, "{}", fmt_ms(m.max)),
            M_MINUTE => write!(out, "{}", m.last_minute),
            M_AVG => write!(out, "{}", fmt_bytes(m.avg_bytes())),
            _ => Ok(()),
        };
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        let fg = match col {
            M_TOOL => self.pal.ink,
            M_ERRORS if self.m.internal + self.m.invalid > 0 => level_palette(LogLevel::Error).0,
            M_ERRORS if self.m.errors() > 0 => level_palette(LogLevel::Warn).0,
            _ => self.pal.ink_dim,
        };
        Some(CellStyle { fg: Some(fg), bg: None })
    }

    fn compare(&self, other: &Self, col: usize) -> std::cmp::Ordering {
        let (a, b) = (&self.m, &other.m);
        let by = match col {
            M_CALLS => a.calls.cmp(&b.calls),
            M_ERRORS => a.errors().cmp(&b.errors()),
            M_P50 => a.p50.cmp(&b.p50),
            M_P95 => a.p95.cmp(&b.p95),
            M_MAX => a.max.cmp(&b.max),
            M_MINUTE => a.last_minute.cmp(&b.last_minute),
            M_AVG => a.avg_bytes().cmp(&b.avg_bytes()),
            _ => std::cmp::Ordering::Equal,
        };
        by.then_with(|| a.name.cmp(&b.name))
    }

    fn matches(&self, _needle: &str) -> bool {
        true
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        let m = &self.m;
        match col {
            M_TOOL if m.name == POLL_TOOL => Some(self.locale.t(Key::McpPollHint).to_owned()),
            M_ERRORS => Some(format!(
                "refused {} · invalid {} · internal {} · cancelled {}",
                m.refused, m.invalid, m.internal, m.cancelled
            )),
            M_CALLS if m.writes > 0 => Some(format!("✎ {}", m.writes)),
            _ => None,
        }
    }
}

fn mcp_columns(locale: Locale) -> [ColumnDef; 8] {
    [
        ColumnDef::new(locale.t(Key::ColTime)).min(96.0).hideable(true),
        ColumnDef::new(locale.t(Key::McpColTool)).min(110.0).hideable(false),
        ColumnDef::new(locale.t(Key::McpColArgs)).stretch(1.0).min(140.0).hideable(false),
        ColumnDef::new(locale.t(Key::McpColImage)).min(52.0).hideable(true),
        ColumnDef::new(locale.t(Key::McpColMs)).min(56.0).align(ColAlign::Right).hideable(true),
        ColumnDef::new(locale.t(Key::McpColOutcome)).min(72.0).hideable(false),
        ColumnDef::new(locale.t(Key::ColSize)).min(64.0).align(ColAlign::Right).hideable(true),
        ColumnDef::new(locale.t(Key::McpColWrite)).min(36.0).hideable(true),
    ]
}

fn metrics_columns(locale: Locale) -> [ColumnDef; 8] {
    let num = |k| ColumnDef::new(locale.t(k)).min(64.0).align(ColAlign::Right).hideable(true);
    [
        ColumnDef::new(locale.t(Key::McpColTool)).stretch(1.0).min(130.0).hideable(false),
        num(Key::McpColCalls),
        num(Key::McpColErrors),
        num(Key::McpColP50),
        num(Key::McpColP95),
        num(Key::McpColMax),
        num(Key::McpColLastMinute),
        num(Key::McpColAvgSize),
    ]
}

impl McpConsoleState {
    /// Снимок кольца — только по смене ревизии. `true` — сменился.
    fn refresh_snapshot(&mut self, journal: &McpJournal) -> bool {
        let rev = journal.revision();
        if self.cached_rev == Some(rev) {
            return false;
        }
        (self.first_ordinal, self.cached) = journal.snapshot();
        self.cached_rev = Some(rev);
        let mut tools: Vec<String> = self.cached.iter().map(|r| r.name.clone()).collect();
        tools.sort_unstable();
        tools.dedup();
        self.tools = tools;
        true
    }

    /// Строки таблицы — по смене снимка или фильтра. `true` — пересобраны.
    fn refresh_rows(&mut self, changed: bool, tokens: &Tokens, locale: Locale) -> bool {
        if !changed && self.filtered_for.as_ref() == Some(&self.filter) {
            return false;
        }
        let pal = McpPalette::of(tokens);
        let first = self.first_ordinal;
        self.rows = self
            .cached
            .iter()
            .enumerate()
            .filter(|(_, r)| self.filter.matches(r))
            .map(|(i, r)| McpRow { rec: Arc::clone(r), ordinal: first + i as u64, pal, locale })
            .collect();
        self.filtered_for = Some(self.filter.clone());
        self.rows_version = self.rows_version.wrapping_add(1);
        true
    }

    /// Метрики — по смене ревизии или раз в [`METRICS_EVERY`].
    fn refresh_metrics(&mut self, journal: &McpJournal, tokens: &Tokens, locale: Locale) {
        let rev = journal.revision();
        let fresh = self.metrics_at.is_some_and(|(r, at)| r == rev && at.elapsed() < METRICS_EVERY);
        if fresh {
            return;
        }
        let pal = McpPalette::of(tokens);
        self.metrics =
            journal.metrics().into_iter().map(|m| MetricsRow { m, locale, pal }).collect();
        self.metrics_at = Some((rev, Instant::now()));
        self.metrics_version = self.metrics_version.wrapping_add(1);
    }

    /// Выбранная строка таблицы.
    fn selected(&self) -> Option<&McpRow> {
        self.table.selected().next().and_then(|i| self.rows.get(i))
    }

    /// TSV показанных строк (с заголовком).
    pub(crate) fn export_tsv(&self) -> String {
        let mut out = String::from(
            "time\tordinal\tseq\tkind\ttool\timage\toutcome\twall_ms\tqueued_ms\tbytes\twrite\targs\terror\tbefore\tafter\tperf\n",
        );
        for row in &self.rows {
            let r = &row.rec;
            let (before, after) =
                r.change.as_ref().map_or(("", ""), |c| (c.before.as_str(), c.after.as_str()));
            let fields = [
                format_ts(unix_ms(r)),
                row.ordinal.to_string(),
                r.seq.to_string(),
                r.kind.key().to_owned(),
                r.name.clone(),
                r.image.clone().unwrap_or_default(),
                r.outcome.key().to_owned(),
                format!("{:.3}", r.wall.as_secs_f64() * 1e3),
                format!("{:.3}", r.queued.as_secs_f64() * 1e3),
                r.result_bytes.to_string(),
                if r.write { "1" } else { "0" }.to_owned(),
                r.args.clone(),
                r.error.clone(),
                before.to_owned(),
                after.to_owned(),
                r.perf.join(" | "),
            ];
            let line: Vec<String> = fields.iter().map(|f| tsv_field(f)).collect();
            out.push_str(&line.join("\t"));
            out.push('\n');
        }
        out
    }
}

/// Поле TSV: табуляция, переводы строк и обратная косая — экранированы.
fn tsv_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

/// Строка автосохранения консоли для записи журнала (`mcp …`, одна строка).
pub(crate) fn autosave_line(r: &CallRecord) -> String {
    use std::fmt::Write as _;
    let mut s = format!(
        "{} MCP mcp {} {} {} {}ms queued={}ms bytes={}",
        format_ts(unix_ms(r)),
        r.kind.key(),
        r.name,
        r.outcome.key(),
        fmt_ms(r.wall),
        fmt_ms(r.queued),
        r.result_bytes
    );
    if let Some(image) = &r.image {
        let _ = write!(s, " image={image}");
    }
    if r.write {
        s.push_str(" write");
    }
    if !r.args.is_empty() {
        let _ = write!(s, " args={}", tsv_field(&r.args));
    }
    if !r.error.is_empty() {
        let _ = write!(s, " error={}", tsv_field(&r.error));
    }
    if let Some(c) = &r.change {
        let _ = write!(s, " change={:?} -> {:?}", c.before, c.after);
    }
    s
}

/// Подробности выбранного вызова (полный текст, выделяемый).
fn details_text(row: &McpRow, locale: Locale) -> String {
    use std::fmt::Write as _;
    let r = &row.rec;
    let mut s = format!(
        "#{} · {} {} · {} · {}",
        row.ordinal,
        r.kind.key(),
        r.name,
        r.image.as_deref().unwrap_or("—"),
        r.outcome.key()
    );
    let time = locale
        .t(Key::McpDetTime)
        .replace("{w}", &fmt_ms(r.wall))
        .replace("{q}", &fmt_ms(r.queued))
        .replace("{b}", &fmt_bytes(r.result_bytes as u64));
    let _ = write!(s, "\n{time}");
    if !r.error.is_empty() {
        let _ = write!(s, "\n{}: {}", locale.t(Key::McpDetError), r.error);
    }
    if let Some(c) = &r.change {
        let shown = |v: &str| if v.is_empty() { "—".to_owned() } else { format!("{v:?}") };
        let _ = write!(
            s,
            "\n{}: {} → {}",
            locale.t(Key::McpDetChange),
            shown(&c.before),
            shown(&c.after)
        );
    }
    let _ = write!(s, "\n{}: {}", locale.t(Key::McpDetArgs), r.args);
    for line in &r.perf {
        let _ = write!(s, "\n{line}");
    }
    s
}

/// Переключатель каналов «Журнал | MCP» — в начале строки инструментов
/// обоих каналов.
pub(crate) fn channel_switch(ui: &mut Ui, mcp: &mut bool, locale: Locale) {
    if ui.selectable_label(!*mcp, locale.t(Key::ConsoleChannelLog)).clicked() {
        *mcp = false;
    }
    if ui.selectable_label(*mcp, locale.t(Key::ConsoleChannelMcp)).clicked() {
        *mcp = true;
    }
    ui.separator();
}

/// Канал MCP (под общей полосой заголовка окна консоли). `mcp_channel` —
/// переключатель каналов. Возвращает `true`, если изменились настройки
/// (`agent_writes`, `journal_args`) — их сохраняет `App`.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut McpConsoleState,
    ch: &mut McpChannel<'_>,
    mcp_channel: &mut bool,
    locale: Locale,
) -> bool {
    // Новая запись будит кадр, пока канал на экране.
    ch.journal.wake_on_record(true);
    let mut settings_changed = false;

    let snap_changed = state.refresh_snapshot(ch.journal);
    // Инструмент фильтра пропал из кольца («Очистить») — фильтр снят.
    if snap_changed
        && let Some(tool) = &state.filter.tool
        && !state.tools.contains(tool)
        && ch.journal.is_empty()
    {
        state.filter.tool = None;
    }

    toolbar(ui, tokens, state, ch, mcp_channel, locale);
    settings_changed |= toolbar_second(ui, tokens, state, ch, locale);
    if let Some(Some(path)) = crate::dialogs::take_one(DLG_EXPORT) {
        export(state.export_tsv(), path);
    }
    ui.add_space(2.0);
    ui.separator();

    // Выделение переносится по ключу строки (номер записи) самим виджетом.
    state.refresh_rows(snap_changed, tokens, locale);

    if state.metrics_open {
        state.refresh_metrics(ch.journal, tokens, locale);
        metrics_table(ui, state, ch.journal, locale);
        // Колонка «за 60 с» стареет и без вызовов.
        ui.ctx().request_repaint_after(METRICS_EVERY);
    }

    if state.rows.is_empty() {
        empty(ui, tokens, ch.host.is_some(), locale);
        return settings_changed;
    }

    let details_h = DETAILS_H.min(ui.available_height() * 0.4).max(ROW_H * 2.0);
    let table_h = (ui.available_height() - details_h - 6.0).max(ROW_H * 2.0);
    let width = ui.available_width();
    let cfg = TableConfig {
        row_h: ROW_H,
        header: true,
        borders: Borders::default(),
        row_bg: true,
        selection: Selection::Single,
        resizable: true,
        hover: true,
        keyboard_nav: true,
        copy_to_clipboard: true,
        text_editable: false,
        auto_scroll_on_append: true,
        snap_scroll: true,
        columns_menu_title: locale.t(Key::ConsoleColumnsMenu),
        ..Default::default()
    };
    let theme = table_theme();
    let cols = mcp_columns(locale);
    ui.allocate_ui(egui::vec2(width, table_h), |ui| {
        let _ = virtual_table(
            ui,
            egui::Id::new("vect_console_mcp_v1"),
            &state.rows,
            state.rows_version,
            &cols,
            &cfg,
            &theme,
            &mut state.table,
        );
    });
    ui.separator();
    egui::ScrollArea::vertical().id_salt("vect_console_mcp_details").max_height(details_h).show(
        ui,
        |ui| match state.selected() {
            Some(row) => {
                ui.add(
                    egui::Label::new(
                        RichText::new(details_text(row, locale))
                            .monospace()
                            .color(tokens.ink.to_color32()),
                    )
                    .wrap()
                    .selectable(true),
                );
            }
            None => {
                ui.label(
                    RichText::new(locale.t(Key::McpSelectHint)).color(tokens.ink_dim.to_color32()),
                );
            }
        },
    );
    settings_changed
}

fn toolbar(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut McpConsoleState,
    ch: &McpChannel<'_>,
    mcp_channel: &mut bool,
    locale: Locale,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        channel_switch(ui, mcp_channel, locale);
        let all = locale.t(Key::McpAllTools);
        egui::ComboBox::from_id_salt("vect_console_mcp_tool")
            .width(140.0)
            .selected_text(state.filter.tool.as_deref().unwrap_or(all))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut state.filter.tool, None, all);
                for t in &state.tools {
                    ui.selectable_value(&mut state.filter.tool, Some(t.clone()), t.as_str());
                }
            });
        egui::ComboBox::from_id_salt("vect_console_mcp_outcome")
            .width(96.0)
            .selected_text(state.filter.outcome.label(locale))
            .show_ui(ui, |ui| {
                for o in OutcomeFilter::EVERY {
                    ui.selectable_value(&mut state.filter.outcome, o, o.label(locale));
                }
            });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if ui.button(locale.t(Key::ConsoleClear)).clicked() {
                ch.journal.clear();
                state.table.clear_selection();
            }
            if ui
                .button(locale.t(Key::ConsoleExport))
                .on_hover_text(locale.t(Key::McpExportHint))
                .clicked()
            {
                crate::dialogs::spawn(
                    ui.ctx(),
                    DLG_EXPORT,
                    crate::dialogs::Kind::Save,
                    rfd::FileDialog::new()
                        .set_file_name(export_name())
                        .add_filter("TSV", &["tsv", "txt"]),
                );
            }
            let total = state.cached.len();
            let shown = state.rows.len();
            let label = if shown == total {
                locale.console_entries(total)
            } else {
                format!("{shown} / {}", locale.console_entries(total))
            };
            ui.label(RichText::new(label).color(tokens.ink_dim.to_color32()));
        });
    });
}

/// Вторая строка: метрики, «только записи», выключатели, состояние хоста.
fn toolbar_second(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut McpConsoleState,
    ch: &mut McpChannel<'_>,
    locale: Locale,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let arrow = if state.metrics_open { "▾" } else { "▸" };
        if ui
            .selectable_label(state.metrics_open, format!("{arrow} {}", locale.t(Key::McpMetrics)))
            .clicked()
        {
            state.metrics_open = !state.metrics_open;
            state.metrics_at = None;
        }
        ui.checkbox(&mut state.filter.writes_only, locale.t(Key::McpOnlyWrites));
        // MG-4 → MG-6: тот же выключатель, что в Настройках → MCP; шлюз
        // записей читает его на каждой записи.
        let mut paused = ch.settings.agent_writes == WritePolicy::Paused;
        if ui
            .checkbox(&mut paused, locale.t(Key::SettingsMcpAgentWritesPaused))
            .on_hover_text(locale.t(Key::SettingsMcpAgentWritesHint))
            .changed()
        {
            ch.settings.agent_writes =
                if paused { WritePolicy::Paused } else { WritePolicy::Direct };
            changed = true;
        }
        let mut full = ch.settings.journal_args == JournalArgs::Full;
        if ui
            .checkbox(&mut full, locale.t(Key::McpFullArgs))
            .on_hover_text(locale.t(Key::McpFullArgsHint))
            .changed()
        {
            ch.settings.journal_args = if full { JournalArgs::Full } else { JournalArgs::Summary };
            ch.journal.set_args_full(full);
            changed = true;
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (text, color) = match ch.host {
                Some(addr) => (
                    locale.t(Key::McpHostOn).replace("{addr}", &addr.to_string()),
                    tokens.ok.to_color32(),
                ),
                None => (locale.t(Key::McpHostOff).to_owned(), tokens.muted.to_color32()),
            };
            ui.label(RichText::new(text).color(color));
        });
    });
    changed
}

fn metrics_table(ui: &mut Ui, state: &mut McpConsoleState, journal: &McpJournal, locale: Locale) {
    ui.horizontal(|ui| {
        if ui
            .small_button(locale.t(Key::McpMetricsReset))
            .on_hover_text(locale.t(Key::McpMetricsResetHint))
            .clicked()
        {
            // Ревизия журнала растёт — метрики пересчитываются ниже.
            journal.reset_metrics();
            state.metrics_at = None;
        }
    });
    let shown = state.metrics.len().clamp(1, METRICS_ROWS);
    let h = ROW_H * (shown as f32 + 1.0) + 4.0;
    let cfg = TableConfig {
        row_h: ROW_H,
        header: true,
        borders: Borders::default(),
        row_bg: true,
        selection: Selection::None,
        resizable: true,
        hover: true,
        keyboard_nav: false,
        copy_to_clipboard: true,
        text_editable: false,
        auto_scroll_on_append: false,
        snap_scroll: true,
        columns_menu_title: locale.t(Key::ConsoleColumnsMenu),
        ..Default::default()
    };
    let theme = table_theme();
    let cols = metrics_columns(locale);
    let width = ui.available_width();
    ui.allocate_ui(egui::vec2(width, h), |ui| {
        let _ = virtual_table(
            ui,
            egui::Id::new("vect_console_mcp_metrics_v1"),
            &state.metrics,
            state.metrics_version,
            &cols,
            &cfg,
            &theme,
            &mut state.metrics_table,
        );
    });
    ui.separator();
}

fn empty(ui: &mut Ui, tokens: &Tokens, host_on: bool, locale: Locale) {
    let size = ui.available_size().max(egui::vec2(1.0, 1.0));
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let mut text = locale.t(Key::McpEmpty).to_owned();
    if !host_on {
        text.push('\n');
        text.push_str(locale.t(Key::McpHostOff));
    }
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(14.0),
        tokens.ink_dim.to_color32(),
    );
}

fn export_name() -> String {
    let secs =
        std::time::SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (y, mo, d, h, mi, s) = crate::logs::civil_utc(secs);
    format!("mcp_{d:02}_{mo:02}_{y:04}_{h:02}_{mi:02}_{s:02}.tsv")
}

/// Экспорт — запись файла не на UI-потоке (как экспорт журнала).
fn export(tsv: String, path: PathBuf) {
    let spawned = std::thread::Builder::new().name("vect-ui-mcp-export".into()).spawn(move || {
        let lines = tsv.lines().count().saturating_sub(1);
        match std::fs::write(&path, tsv) {
            Ok(()) => tracing::info!(path = %path.display(), calls = lines, "MCP journal exported"),
            Err(err) => {
                tracing::error!(error = %err, path = %path.display(), "MCP journal export failed");
            }
        }
    });
    if let Err(err) = spawned {
        tracing::error!(%err, "MCP export thread not started");
    }
}

#[cfg(test)]
mod tests {
    use vect_mcp::journal::{CallSink as _, WriteChange};

    use super::*;
    use crate::console::{ConsoleState, MIN_SIZE};
    use crate::mcp_host::journal::JournalSink;
    use crate::mcp_host::journal::tests::record;

    fn journal_with_calls() -> Arc<McpJournal> {
        let sink = JournalSink(Arc::new(McpJournal::new()));
        sink.record(record("images", Outcome::Ok, 1));
        sink.record(CallRecord {
            args: "image=\"img1\" addr=0x10".into(),
            error: "0x10 is not code\tin a.exe".into(),
            ..record("cfg", Outcome::Refused, 12)
        });
        sink.record(CallRecord {
            write: true,
            change: Some(WriteChange::new("sub_401000", "parse_header")),
            queued: Duration::from_millis(2),
            perf: vec!["perf v=1 rename".into()],
            ..record("rename", Outcome::Ok, 5)
        });
        sink.record(CallRecord {
            error: "no such image: img9".into(),
            ..record("entry", Outcome::Invalid, 0)
        });
        sink.0
    }

    fn rows(state: &mut McpConsoleState, journal: &McpJournal) -> Vec<String> {
        let changed = state.refresh_snapshot(journal);
        state.refresh_rows(changed, &vect_theme::NXT_DARK, Locale::En);
        state.rows.iter().map(|r| r.rec.name.clone()).collect()
    }

    #[test]
    fn filters_by_tool_outcome_and_writes() {
        let j = journal_with_calls();
        let mut s = McpConsoleState::default();
        assert_eq!(rows(&mut s, &j), ["images", "cfg", "rename", "entry"]);
        assert_eq!(s.tools, ["cfg", "entry", "images", "rename"]);
        s.filter.outcome = OutcomeFilter::NotOk;
        assert_eq!(rows(&mut s, &j), ["cfg", "entry"]);
        s.filter.outcome = OutcomeFilter::Invalid;
        assert_eq!(rows(&mut s, &j), ["entry"]);
        s.filter = McpFilter { writes_only: true, ..McpFilter::default() };
        assert_eq!(rows(&mut s, &j), ["rename"]);
        s.filter = McpFilter { tool: Some("cfg".into()), ..McpFilter::default() };
        assert_eq!(rows(&mut s, &j), ["cfg"]);
        // Ключ строки — номер записи в журнале, не номер в фильтре.
        assert_eq!(s.rows[0].ordinal, 2);
        let v = s.rows_version;
        assert!(!s.refresh_rows(false, &vect_theme::NXT_DARK, Locale::En), "nothing changed");
        assert_eq!(s.rows_version, v);
    }

    #[test]
    fn exports_the_shown_rows_as_tsv() {
        let j = journal_with_calls();
        let mut s = McpConsoleState::default();
        s.filter.outcome = OutcomeFilter::All;
        rows(&mut s, &j);
        let tsv = s.export_tsv();
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines.len(), 5, "{tsv}");
        let header: Vec<&str> = lines[0].split('\t').collect();
        assert_eq!(header.len(), 16);
        for line in &lines[1..] {
            assert_eq!(line.split('\t').count(), 16, "{line}");
        }
        // Таб внутри поля — `\t` текстом, иначе он сдвинул бы колонки.
        assert!(lines[2].contains("0x10 is not code\\tin a.exe"), "tabs escaped: {}", lines[2]);
        assert!(lines[3].contains("\tsub_401000\tparse_header\t"), "{}", lines[3]);
        assert!(lines[3].contains("\t5.000\t2.000\t"), "wall and queue: {}", lines[3]);
    }

    #[test]
    fn details_and_autosave_lines_carry_the_error_and_the_change() {
        let j = journal_with_calls();
        let mut s = McpConsoleState::default();
        rows(&mut s, &j);
        let rename = &s.rows[2];
        let d = details_text(rename, Locale::En);
        assert!(d.contains("before → after: \"sub_401000\" → \"parse_header\""), "{d}");
        assert!(d.contains("wall 5.0 ms (queue 2.0 ms)"), "{d}");
        assert!(d.contains("perf v=1 rename"), "{d}");
        let d = details_text(&s.rows[1], Locale::Ru);
        assert!(d.contains("ошибка: 0x10 is not code\tin a.exe"), "{d}");
        let line = autosave_line(&s.rows[2].rec);
        assert!(line.contains("mcp tool rename ok 5.0ms queued=2.0ms"), "{line}");
        assert!(
            line.contains("write") && line.contains("change=\"sub_401000\" -> \"parse_header\"")
        );
        assert!(!autosave_line(&s.rows[1].rec).contains('\t'), "one line, no raw tabs");
        assert_eq!(
            (fmt_ms(Duration::from_micros(2_500)), fmt_ms(Duration::from_millis(250))),
            ("2.5".into(), "250".into())
        );
        assert_eq!(
            (fmt_bytes(512), fmt_bytes(2048), fmt_bytes(3 << 20)),
            ("512 B".into(), "2.0 KB".into(), "3.0 MB".into())
        );
    }

    /// Канал рисуется без окна на минимальном и широком размере: строки,
    /// метрики, подробности выбранной строки; выключатели меняют настройки.
    #[test]
    fn paints_at_min_and_wide_sizes_without_a_window() {
        let j = journal_with_calls();
        let mut settings = crate::settings::model::McpSettings::default();
        let mut state = ConsoleState::default();
        state.mcp_channel = true;
        state.mcp.metrics_open = true;
        let ctx = egui::Context::default();
        for size in [egui::vec2(MIN_SIZE[0], MIN_SIZE[1]), egui::vec2(1100.0, 560.0)] {
            for _ in 0..2 {
                ctx.run_ui(egui::RawInput::default(), |ui| {
                    ui.set_min_size(size);
                    ui.set_max_size(size);
                    let mut ch = McpChannel {
                        journal: &j,
                        host: Some(([127, 0, 0, 1], 7392).into()),
                        settings: &mut settings,
                    };
                    crate::console::show(
                        ui,
                        &vect_theme::NXT_DARK,
                        &mut state,
                        Locale::Ru,
                        Some(&mut ch),
                    );
                })
                .drop_without_applying_deltas();
                state.mcp.table.select(2);
            }
        }
        assert!(state.mcp_channel);
        assert_eq!(state.mcp.rows.len(), 4);
        assert_eq!(state.mcp.metrics.len(), 4, "a metrics row per tool");
        assert_eq!(state.mcp.selected().map(|r| r.rec.name.as_str()), Some("rename"));
    }

    /// Хост выключен и журнал пуст — канала нет, консоль на «Журнале».
    #[test]
    fn the_channel_hides_without_a_host_and_records() {
        let j = McpJournal::new();
        let mut settings = crate::settings::model::McpSettings::default();
        let mut state = ConsoleState::default();
        state.mcp_channel = true;
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let mut ch = McpChannel { journal: &j, host: None, settings: &mut settings };
            assert!(!ch.visible());
            crate::console::show(ui, &vect_theme::NXT_DARK, &mut state, Locale::En, Some(&mut ch));
        })
        .drop_without_applying_deltas();
        assert!(!state.mcp_channel);
        let sink = JournalSink(Arc::new(McpJournal::new()));
        sink.record(record("images", Outcome::Ok, 1));
        let ch = McpChannel { journal: &sink.0, host: None, settings: &mut settings };
        assert!(ch.visible(), "records keep the channel after the host stops");
    }
}
