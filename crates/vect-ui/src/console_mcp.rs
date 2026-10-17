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

mod rows;
pub(crate) mod sessions;
mod toolbar;

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use egui_vtable::{Borders, Selection, TableConfig, TableState, virtual_table};
use vect_mcp::journal::{CallRecord, Outcome};
use vect_theme::Tokens;

use crate::console::{ROW_H, format_ts};
use crate::i18n::{Key, Locale};
use crate::mcp_host::McpJournal;
use crate::mcp_host::journal::ToolMetrics;
use crate::settings::model::McpSettings;
use crate::theme::table_theme;
use rows::{McpPalette, mcp_columns, unix_ms};
pub(crate) use toolbar::{autosave_line, channel_switch};
use toolbar::{details_text, empty, export, metrics_table, toolbar, toolbar_second, tsv_field};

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
    /// MCP-1: учёт сессий хоста.
    pub(crate) sessions: Option<vect_mcp::sessions::SessionsSnapshot>,
    /// MCP-1: нажато «Отменить всё агента» — подпись агента и проект
    /// (MP-3: выбранный в меню кнопки при нескольких открытых).
    pub(crate) undo_agent: Option<(String, Option<std::path::PathBuf>)>,
    /// MP-3: открытые проекты — пункты меню «Отменить всё агента».
    pub(crate) projects: Vec<std::path::PathBuf>,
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
    /// UI-4: агенты снимка — раз на ревизию.
    agents: sessions::AgentsSeen,
    /// UI-4: таблица сессий.
    sessions: sessions::SessionsView,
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
            agents: sessions::AgentsSeen::default(),
            sessions: sessions::SessionsView::default(),
        }
    }
}

/// Строка таблицы вызовов.
struct McpRow {
    rec: Arc<CallRecord>,
    /// Номер записи в журнале — ключ выделения.
    ordinal: u64,
    pal: McpPalette,
    locale: Locale,
}

/// Строка таблицы метрик.
struct MetricsRow {
    m: ToolMetrics,
    locale: Locale,
    pal: McpPalette,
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
            "time\tordinal\tseq\tkind\ttool\timage\toutcome\twall_ms\tqueued_ms\tbytes\twrite\targs\terror\tbefore\tafter\tperf\twho\n",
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
                r.origin.clone(),
            ];
            let line: Vec<String> = fields.iter().map(|f| tsv_field(f)).collect();
            out.push_str(&line.join("\t"));
            out.push('\n');
        }
        out
    }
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
    // MCP-1: кто подключён и чьи правки — сессии и агенты.
    egui::CollapsingHeader::new(locale.t(Key::ConsoleMcpSessions))
        .id_salt("vect_console_mcp_sessions")
        .show(ui, |ui| {
            // Агенты — из снимка, который канал уже держит (ревизия та же).
            let rev = state.cached_rev.unwrap_or(0);
            let cached = &state.cached;
            let agents = state.agents.of(rev, || cached.clone());
            sessions::panel(
                ui,
                tokens,
                ch.sessions.as_ref(),
                agents,
                &mut state.sessions,
                &mut ch.undo_agent,
                &ch.projects,
                locale,
            );
            ui.ctx().request_repaint_after(METRICS_EVERY);
        });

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
        copy_overflow: crate::vtable::COPY_OVERFLOW,
        text_editable: false,
        auto_scroll_on_append: true,
        snap_scroll: true,
        columns_menu_title: locale.t(Key::ConsoleColumnsMenu),
        ..Default::default()
    };
    let theme = table_theme();
    let cols = mcp_columns(locale);
    ui.allocate_ui(egui::vec2(width, table_h), |ui| {
        let events = virtual_table(
            ui,
            egui::Id::unique("vect_console_mcp_v1"),
            &state.rows,
            state.rows_version,
            &cols,
            &cfg,
            theme,
            &mut state.table,
        );
        crate::notice::table_events(ui.ctx(), crate::notice::Surface::McpJournal, &events);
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

#[cfg(test)]
mod tests;
