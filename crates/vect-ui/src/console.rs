//! Console — scrollable table of log entries on [`egui_vtable::virtual_table`]
//! with follow-tail streaming (`TableConfig::auto_scroll_on_append = true`).
//!
//! Filtered at the source (`event_loop::init_tracing`) to `vect_*` crates and
//! then per-level through the checkboxes above the table. Toggled by `` ` ``,
//! rendered inside [`crate::windows::tool_window`].
//!
//! ## Level column visual
//!
//! egui-vtable has no `CellKind::Badge` (see egui-custom-mods VECTRE-FEEDBACK
//! backlog); the level column uses [`egui_vtable::CellStyle`] with both `fg`
//! and `bg` — the whole cell is tinted in the level's colour and the tag text
//! (`INFO` / `WARN` / …) is drawn in its bright variant. Same palette as the
//! old hand-painted badge, minus the rounded pill.
//!
//! ## Channels
//!
//! MG-6: «Журнал | MCP» — переключатель в начале строки инструментов; канал
//! «MCP» ([`crate::console_mcp`]) виден, пока GUI-хост MCP запущен или в его
//! журнале есть записи. Новая запись будит кадр только у канала на экране.
//!
//! ## Idle cost
//!
//! One atomic load per repaint (`LogRing::revision`). The visible-row window
//! is served by `virtual_table`; the `Vec<LogTableRow>` we build per frame is
//! reference-only (`&LogEntry` + `&Tokens`), no heap for the rows themselves.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use egui::{Align2, FontId, RichText, Sense, Ui};
use egui_vtable::{
    Borders, CellStyle, ColumnDef, Selection, TableConfig, TableRow, TableState, virtual_table,
};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::logs::{self, LogEntry, LogLevel};
use crate::theme::table_theme;

/// Row height that matches the other tables in the shell (same as
/// [`crate::vtable::VT_ROW_H`]).
pub(crate) const ROW_H: f32 = 20.0;
pub(crate) const DEFAULT_POS: [f32; 2] = [80.0, 60.0];
pub(crate) const DEFAULT_SIZE: [f32; 2] = [760.0, 420.0];
/// Hard floor — window cannot shrink below this (channel switch, filters and
/// actions on one row; MG-6: the MCP channel adds a second row, metrics and
/// the details pane).
pub(crate) const MIN_SIZE: [f32; 2] = [700.0, 300.0];
/// Hard ceiling — window cannot grow past this.
pub(crate) const MAX_SIZE: [f32; 2] = [1200.0, 600.0];

const COL_TIME: usize = 0;
const COL_LEVEL: usize = 1;
const COL_TARGET: usize = 2;
const COL_MESSAGE: usize = 3;

/// Console UI state — kept alive across frames by the app.
pub struct ConsoleState {
    filter: LevelFilter,
    cached: Vec<Arc<LogEntry>>,
    cached_revision: u64,
    filtered: Vec<u32>,
    filtered_for: Option<LevelFilter>,
    /// Bumps on any change to [`Self::filtered`] — either the level filter
    /// changed or the log ring produced new entries. Passed as
    /// `rows_version` to `virtual_table`, which uses it to invalidate its
    /// internal sort/filter caches.
    filtered_version: u64,
    /// Selection / scroll / sort / column widths — owned by the widget.
    table: TableState,
    /// Session autosave file (created on first write when enabled).
    autosave_path: Option<PathBuf>,
    autosave_written_rev: u64,
    /// UI-C-15: фоновый писатель автосохранения (дописывает в конец файла).
    autosave: Option<AutosaveWriter>,
    /// Автосохранение отключено после ошибки записи — до перезапуска.
    autosave_failed: bool,
    /// Строки таблицы для `filtered_version` (UI-C-24).
    rows: Vec<LogTableRow>,
    rows_version: Option<u64>,
    /// MG-6: на экране канал «MCP».
    pub(crate) mcp_channel: bool,
    pub(crate) mcp: crate::console_mcp::McpConsoleState,
    /// Счёт записей журнала MCP, уже дописанных автосохранением.
    autosave_mcp_pushed: u64,
}

impl Default for ConsoleState {
    fn default() -> Self {
        Self {
            filter: LevelFilter::default(),
            cached: Vec::new(),
            cached_revision: 0,
            filtered: Vec::new(),
            filtered_for: None,
            filtered_version: 0,
            table: TableState::new(),
            autosave_path: None,
            autosave_written_rev: 0,
            autosave: None,
            autosave_failed: false,
            rows: Vec::new(),
            rows_version: None,
            mcp_channel: false,
            mcp: crate::console_mcp::McpConsoleState::default(),
            autosave_mcp_pushed: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LevelFilter {
    trace: bool,
    debug: bool,
    info: bool,
    warn: bool,
    error: bool,
}

impl Default for LevelFilter {
    fn default() -> Self {
        Self { trace: true, debug: true, info: true, warn: true, error: true }
    }
}

impl LevelFilter {
    fn matches(self, level: LogLevel) -> bool {
        match level {
            LogLevel::Trace => self.trace,
            LogLevel::Debug => self.debug,
            LogLevel::Info => self.info,
            LogLevel::Warn => self.warn,
            LogLevel::Error => self.error,
        }
    }

    fn checkboxes(&mut self, locale: Locale) -> [(&'static str, &mut bool); 5] {
        [
            (locale.t(Key::LevelTrace), &mut self.trace),
            (locale.t(Key::LevelDebug), &mut self.debug),
            (locale.t(Key::LevelInfo), &mut self.info),
            (locale.t(Key::LevelWarn), &mut self.warn),
            (locale.t(Key::LevelError), &mut self.error),
        ]
    }
}

impl ConsoleState {
    fn refresh_snapshot_if_needed(&mut self, ring: &logs::LogRing) -> bool {
        let ring_rev = ring.revision();
        if ring_rev == self.cached_revision {
            return false;
        }
        self.cached = ring.snapshot();
        self.cached_revision = ring_rev;
        true
    }

    /// Rebuild [`Self::filtered`] if either the snapshot or the level filter
    /// changed. Returns `true` if [`Self::filtered_version`] was bumped —
    /// callers pass that version to `virtual_table` as `rows_version`.
    fn refresh_filter_if_needed(&mut self, snapshot_changed: bool) -> bool {
        if !snapshot_changed && self.filtered_for == Some(self.filter) {
            return false;
        }
        self.filtered.clear();
        self.filtered.reserve(self.cached.len());
        for (i, e) in self.cached.iter().enumerate() {
            if self.filter.matches(e.level) {
                self.filtered.push(i as u32);
            }
        }
        self.filtered_for = Some(self.filter);
        self.filtered_version = self.filtered_version.wrapping_add(1);
        true
    }

    /// Widget-side selection (filtered indices) → snapshot indices — тот же
    /// перевод, что раньше делал руками `select_anchor`/`selected` в старой
    /// hand-painted версии. Публично не нужен: экспорт и Ctrl+C обслуживает
    /// сам виджет. Оставлен `pub(super)` только под тесты — сохраняет
    /// контракт «selection валиден в терминах snapshot».
    #[cfg(test)]
    pub(super) fn selected_snapshot_indices(&self) -> Vec<usize> {
        self.table
            .selected()
            .filter_map(|filt_i| self.filtered.get(filt_i).map(|&si| si as usize))
            .collect()
    }
}

/// Цвета строки консоли, снятые с токенов темы один раз при сборке строк.
#[derive(Clone, Copy)]
struct RowPalette {
    muted: egui::Color32,
    ours: egui::Color32,
    ink_dim: egui::Color32,
    message: egui::Color32,
}

/// One row for `virtual_table`: the shared entry + its palette.
///
/// UI-C-24 (аудит 2026-09-23): строки собираются один раз на
/// `filtered_version` и живут в [`ConsoleState`], а не `Vec` из 10k строк
/// на каждый кадр.
struct LogTableRow {
    entry: Arc<LogEntry>,
    pal: RowPalette,
}

impl TableRow for LogTableRow {
    fn cell(&self, col: usize, out: &mut String) {
        use std::fmt::Write as _;
        out.clear();
        match col {
            COL_TIME => {
                let day_ms = 24 * 60 * 60 * 1000;
                let of_day = self.entry.timestamp_unix_ms % day_ms;
                let ms = of_day % 1000;
                let secs = of_day / 1000;
                let s = secs % 60;
                let m = (secs / 60) % 60;
                let h = (secs / 3600) % 24;
                let _ = write!(out, "{h:02}:{m:02}:{s:02}.{ms:03}");
            }
            COL_LEVEL => out.push_str(level_tag(self.entry.level)),
            COL_TARGET => write_short_target(&self.entry.target, out),
            COL_MESSAGE => out.push_str(&self.entry.message),
            _ => {}
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        match col {
            COL_TIME => Some(CellStyle { fg: Some(self.pal.muted), bg: None }),
            COL_LEVEL => {
                let (fg, bg) = level_palette(self.entry.level);
                Some(CellStyle { fg: Some(fg), bg: Some(bg) })
            }
            COL_TARGET => {
                let is_ours = self.entry.target.starts_with("vect_")
                    || self.entry.target.starts_with("vect-");
                let fg = if is_ours { self.pal.ours } else { self.pal.ink_dim };
                Some(CellStyle { fg: Some(fg), bg: None })
            }
            COL_MESSAGE => Some(CellStyle { fg: Some(self.pal.message), bg: None }),
            _ => None,
        }
    }

    fn compare(&self, other: &Self, col: usize) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match col {
            COL_TIME => self.entry.timestamp_unix_ms.cmp(&other.entry.timestamp_unix_ms),
            COL_LEVEL => (self.entry.level as u8).cmp(&(other.entry.level as u8)),
            COL_TARGET => {
                self.entry.target.to_ascii_lowercase().cmp(&other.entry.target.to_ascii_lowercase())
            }
            COL_MESSAGE => self
                .entry
                .message
                .to_ascii_lowercase()
                .cmp(&other.entry.message.to_ascii_lowercase()),
            _ => Ordering::Equal,
        }
    }

    fn matches(&self, _needle: &str) -> bool {
        // Filter is external (checkboxes over the source snapshot); the
        // widget-level `TableState::set_filter` is unused for logs.
        true
    }

    fn hover_text(&self, col: usize) -> Option<String> {
        // MESSAGE cell already gets an ellipsis-driven cell tooltip from
        // egui-vtable when its text is clipped — a second row-level
        // tooltip stacked with the identical text would show two
        // popovers side-by-side (see console screenshot 2026-09-22).
        // For the other columns we surface the compact context
        // "TARGET → message" the operator wants to skim without moving
        // to the MESSAGE column.
        if col == COL_MESSAGE {
            return None;
        }
        Some(format!("{}\n\n{}", self.entry.target, self.entry.message))
    }
}

fn write_short_target(target: &str, out: &mut String) {
    if target.matches("::").count() >= 3 {
        let mut parts: Vec<&str> = target.rsplit("::").collect();
        parts.truncate(2);
        parts.reverse();
        out.push_str("…::");
        out.push_str(&parts.join("::"));
    } else {
        out.push_str(target);
    }
}

/// Palette for the level cell: `fg` is a bright accent (readable), `bg` is a
/// low-alpha tint that lets the row's normal background show through. Same
/// hues as the pre-A14 hand-painted badge.
pub(crate) fn level_palette(level: LogLevel) -> (egui::Color32, egui::Color32) {
    use egui::Color32;
    match level {
        LogLevel::Trace => {
            (Color32::from_gray(0xa0), Color32::from_rgba_unmultiplied(0x50, 0x50, 0x50, 0x28))
        }
        LogLevel::Debug => {
            (Color32::from_gray(0xb8), Color32::from_rgba_unmultiplied(0x40, 0x60, 0x80, 0x35))
        }
        LogLevel::Info => (
            Color32::from_rgb(0xd0, 0xe4, 0xff),
            Color32::from_rgba_unmultiplied(0x2c, 0x60, 0xa0, 0x50),
        ),
        LogLevel::Warn => (
            Color32::from_rgb(0xff, 0xe6, 0xb0),
            Color32::from_rgba_unmultiplied(0xa0, 0x70, 0x1c, 0x60),
        ),
        LogLevel::Error => (
            Color32::from_rgb(0xff, 0xd0, 0xd0),
            Color32::from_rgba_unmultiplied(0xa0, 0x30, 0x30, 0x70),
        ),
    }
}

fn level_message_color(level: LogLevel, tokens: &Tokens) -> egui::Color32 {
    match level {
        LogLevel::Trace | LogLevel::Debug => tokens.ink_dim.to_color32(),
        LogLevel::Info => tokens.ink.to_color32(),
        LogLevel::Warn => egui::Color32::from_rgb(0xff, 0xd4, 0x80),
        LogLevel::Error => egui::Color32::from_rgb(0xff, 0xa0, 0xa0),
    }
}

fn level_tag(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
    }
}

fn log_columns(locale: Locale) -> [ColumnDef; 4] {
    [
        // 12ch monospace `HH:MM:SS.mmm` at 12px ≈ 96px.
        ColumnDef::new(locale.t(Key::ColTime)).min(96.0).hideable(true),
        ColumnDef::new(locale.t(Key::ColLevel)).min(56.0).hideable(false),
        ColumnDef::new(locale.t(Key::ColTarget)).min(140.0).hideable(true),
        ColumnDef::new(locale.t(Key::ColMessage)).stretch(1.0).min(180.0).hideable(false),
    ]
}

/// Draw the console body (below the shared title strip). `mcp` — канал
/// «MCP» (журнал GUI-хоста, MG-6); `true` — изменились настройки MCP
/// (выключатели канала), их сохраняет `App`.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut ConsoleState,
    locale: Locale,
    mut mcp: Option<&mut crate::console_mcp::McpChannel<'_>>,
) -> bool {
    let mcp_visible = mcp.as_ref().is_some_and(|c| c.visible());
    if !mcp_visible {
        state.mcp_channel = false;
    }
    let ring = logs::global_ring();
    if state.mcp_channel
        && let Some(ch) = mcp.as_deref_mut()
    {
        // Канал «Журнал» не на экране — его записи кадр не будят.
        if let Some(ring) = ring {
            ring.wake_on_push(false);
        }
        return crate::console_mcp::show(
            ui,
            tokens,
            &mut state.mcp,
            ch,
            &mut state.mcp_channel,
            locale,
        );
    }
    if let Some(ch) = mcp.as_deref() {
        ch.journal.wake_on_record(false);
    }
    let Some(ring) = ring else {
        empty_placeholder(ui, tokens, locale);
        return false;
    };
    // UI-C-24: новая запись в кольце сама будит кадр, пока консоль открыта
    // (вместо перерисовки 4 раза в секунду впустую).
    ring.wake_on_push(true);

    // Ctrl+A/Ctrl+C: `virtual_table` handles Ctrl+C via `copy_to_clipboard`
    // (TSV of selected rows); Ctrl+A is not built in — emulate.
    let ctrl_a = ui.ctx().input(|i| i.key_pressed(egui::Key::A) && i.modifiers.command);

    toolbar(ui, tokens, state, ring, mcp_visible, locale);
    if let Some(Some(path)) = crate::dialogs::take_one(DLG_EXPORT) {
        export_log(state, path);
    }
    ui.add_space(4.0);
    ui.separator();

    let snap_changed = state.refresh_snapshot_if_needed(ring);
    let filter_changed = state.refresh_filter_if_needed(snap_changed);
    if filter_changed && state.table.has_selection() {
        // Level filter re-flipped: индексы `rows` смещаются, старое
        // выделение указывает на другие записи. Чище всего снять — то же
        // делала ручная реализация до A14.
        state.table.clear_selection();
    }
    // Автосохранение — не здесь: его тикает App каждый кадр
    // (`ConsoleState::autosave_tick`), и при закрытой консоли тоже.

    if state.filtered.is_empty() {
        empty_placeholder(ui, tokens, locale);
        return false;
    }

    if state.rows_version != Some(state.filtered_version) {
        let base = RowPalette {
            muted: tokens.muted.to_color32(),
            ours: tokens.accent.alpha(210).to_color32(),
            ink_dim: tokens.ink_dim.to_color32(),
            message: tokens.ink.to_color32(),
        };
        state.rows = state
            .filtered
            .iter()
            .filter_map(|&i| state.cached.get(i as usize))
            .map(|arc| LogTableRow {
                entry: Arc::clone(arc),
                pal: RowPalette { message: level_message_color(arc.level, tokens), ..base },
            })
            .collect();
        state.rows_version = Some(state.filtered_version);
    }
    let rows = &state.rows;

    if ctrl_a && !rows.is_empty() {
        state.table.replace_selection(0..rows.len());
    }

    let cfg = TableConfig {
        row_h: ROW_H,
        header: true,
        borders: Borders::default(),
        // «Зебра» строк — родная для vtable; наша ручная в старой версии
        // делала то же самое.
        row_bg: true,
        selection: Selection::Multi,
        resizable: true,
        hover: true,
        keyboard_nav: true,
        // TSV в буфер обмена по Ctrl+C — виджет сам форматирует.
        copy_to_clipboard: true,
        text_editable: false,
        // Follow-tail: пока пользователь на дне, свежие записи двигают
        // прокрутку вниз. Прокрутил вверх — режим отключается до
        // возврата на дно.
        auto_scroll_on_append: true,
        snap_scroll: true,
        columns_menu_title: locale.t(Key::ConsoleColumnsMenu),
        // Крейт живой: новые поля (перетаскивание строк и т. п.) берут
        // свои значения по умолчанию, а не ломают сборку.
        ..Default::default()
    };
    let theme = table_theme();
    let cols = log_columns(locale);
    let _events = virtual_table(
        ui,
        egui::Id::new("vect_console_v1"),
        rows,
        state.filtered_version,
        &cols,
        &cfg,
        &theme,
        &mut state.table,
    );
    false
}

fn toolbar(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut ConsoleState,
    ring: &logs::LogRing,
    mcp_visible: bool,
    locale: Locale,
) {
    use egui::{Align, Layout};
    // One horizontal row: [channels |] filters | spacer | count + actions.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        if mcp_visible {
            crate::console_mcp::channel_switch(ui, &mut state.mcp_channel, locale);
        }
        ui.scope(|ui| {
            // Green check mark stroke (egui paints the tick with widget fg_stroke).
            let green = tokens.ok.to_color32();
            let tick = egui::Stroke::new(2.0, green);
            let visuals = ui.visuals_mut();
            visuals.widgets.inactive.fg_stroke = tick;
            visuals.widgets.hovered.fg_stroke = tick;
            visuals.widgets.active.fg_stroke = tick;
            visuals.widgets.open.fg_stroke = tick;
            for (label, enabled) in state.filter.checkboxes(locale) {
                ui.checkbox(enabled, label);
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if ui.button(locale.t(Key::ConsoleClear)).clicked() {
                ring.clear();
                state.table.clear_selection();
            }
            if ui
                .button(locale.t(Key::ConsoleExport))
                .on_hover_text(locale.t(Key::ConsoleExportHint))
                .clicked()
            {
                crate::dialogs::spawn(
                    ui.ctx(),
                    DLG_EXPORT,
                    crate::dialogs::Kind::Save,
                    rfd::FileDialog::new()
                        .set_file_name(timestamped_log_name())
                        .add_filter("Log", &["log", "txt"]),
                );
            }
            let total = ring.len();
            let sel_n = state.table.selection_len();
            let label = if sel_n == 0 {
                locale.console_entries(total)
            } else {
                format!("{sel_n} / {}", locale.console_entries(total))
            };
            ui.label(RichText::new(label).color(tokens.ink_dim.to_color32()));
        });
    });
}

fn format_entry_line(entry: &LogEntry) -> String {
    format!(
        "{} {} {} {}",
        format_ts(entry.timestamp_unix_ms),
        level_tag(entry.level),
        entry.target,
        entry.message
    )
}

const DLG_EXPORT: &str = "console.export";

/// UI-C-23: экспорт — путь из диалога на своём потоке, запись файла тоже
/// не на UI-потоке.
fn export_log(state: &ConsoleState, path: PathBuf) {
    let lines: Vec<String> = state.cached.iter().map(|e| format_entry_line(e)).collect();
    let spawned = std::thread::Builder::new().name("vect-ui-log-export".into()).spawn(move || {
        if let Err(err) = std::fs::write(&path, lines.join("\n")) {
            tracing::error!(error = %err, path = %path.display(), "log export failed");
        } else {
            tracing::info!(path = %path.display(), lines = lines.len(), "log exported");
        }
    });
    if let Err(err) = spawned {
        tracing::error!(%err, "log export thread not started");
    }
}

fn timestamped_log_name() -> String {
    let ms = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let secs = ms / 1000;
    let (y, mo, d, h, mi, s) = logs::civil_utc(secs);
    format!("{d:02}_{mo:02}_{y:04}_{h:02}_{mi:02}_{s:02}.log")
}

/// UI-C-15 (аудит 2026-09-23): автосохранение консоли — поток, который
/// **дописывает** новые строки в конец файла. Раньше UI-поток на каждую
/// ревизию кольца переписывал файл целиком (до 10k строк), а ошибка записи
/// давала `warn` → новую ревизию → новую запись — петлю.
struct AutosaveWriter {
    tx: std::sync::mpsc::Sender<String>,
    failed: Arc<std::sync::atomic::AtomicBool>,
}

impl AutosaveWriter {
    fn start(path: PathBuf) -> Option<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&failed);
        std::thread::Builder::new()
            .name("vect-ui-log-autosave".into())
            .spawn(move || {
                use std::io::Write as _;
                let file = std::fs::OpenOptions::new().create(true).append(true).open(&path);
                let mut file = match file {
                    Ok(f) => std::io::BufWriter::new(f),
                    Err(_) => {
                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                };
                while let Ok(chunk) = rx.recv() {
                    if file.write_all(chunk.as_bytes()).and_then(|()| file.flush()).is_err() {
                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                }
            })
            .ok()?;
        Some(Self { tx, failed })
    }

    fn failed(&self) -> bool {
        self.failed.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl ConsoleState {
    /// Автосохранение журнала за кадр — открыта консоль или нет (раньше его
    /// тикал только кадр открытой консоли: при закрытой файл не писался, а
    /// кольцо на 10 000 строк вытесняло записи до того, как их сохранят).
    /// Простой — одна атомарная загрузка ревизии.
    ///
    /// MG-6: записи журнала MCP (`mcp`) — в тот же файл строками `mcp …`,
    /// каждая один раз (владелец: консоль, не отдельный файл).
    pub(crate) fn autosave_tick(
        &mut self,
        enabled: bool,
        mcp: Option<&crate::mcp_host::McpJournal>,
    ) {
        if !enabled {
            self.autosave_path = None;
            self.autosave_written_rev = 0;
            self.autosave_mcp_pushed = 0;
            self.autosave = None;
            return;
        }
        if let Some(ring) = logs::global_ring() {
            self.tick_autosave(ring, mcp, &logs::default_logs_dir());
        }
    }

    fn tick_autosave(
        &mut self,
        ring: &logs::LogRing,
        mcp: Option<&crate::mcp_host::McpJournal>,
        dir: &std::path::Path,
    ) {
        if self.autosave_failed {
            return;
        }
        let rev = ring.revision();
        let mcp_pushed = mcp.map(crate::mcp_host::McpJournal::pushed);
        let mcp_idle = mcp_pushed.is_none_or(|p| p == self.autosave_mcp_pushed);
        if rev == self.autosave_written_rev && mcp_idle && self.autosave.is_some() {
            return;
        }
        if self.autosave.as_ref().is_some_and(AutosaveWriter::failed) {
            // Одно предупреждение, дальше автосохранение выключено: иначе
            // сам warn снова будил бы запись.
            self.autosave_failed = true;
            self.autosave = None;
            tracing::warn!(
                path = ?self.autosave_path.as_ref().map(|p| p.display().to_string()),
                "log autosave failed — disabled for this session"
            );
            return;
        }
        if self.autosave.is_none() {
            if let Err(err) = std::fs::create_dir_all(dir) {
                self.autosave_failed = true;
                tracing::warn!(error = %err, path = %dir.display(), "cannot create logs dir");
                return;
            }
            let path = dir.join(timestamped_log_name());
            self.autosave = AutosaveWriter::start(path.clone());
            self.autosave_path = Some(path);
            // Новый файл начинается со всего, что сейчас в кольце.
            self.autosave_written_rev = 0;
        }
        // Новые записи и ревизия — одним снимком кольца: запись, пришедшая
        // между ними, не теряется и не пишется дважды.
        let (now, new) = ring.since(self.autosave_written_rev);
        if !new.is_empty()
            && let Some(w) = &self.autosave
        {
            let mut chunk = String::new();
            for e in &new {
                chunk.push_str(&format_entry_line(e));
                chunk.push('\n');
            }
            if w.tx.send(chunk).is_err() {
                self.autosave_failed = true;
            }
        }
        self.autosave_written_rev = now;
        // Записи MCP — после строк журнала этого тика; каждая один раз.
        if let Some(journal) = mcp {
            let (pushed, new) = journal.since(self.autosave_mcp_pushed);
            if !new.is_empty()
                && let Some(w) = &self.autosave
            {
                let mut chunk = String::new();
                for r in &new {
                    chunk.push_str(&crate::console_mcp::autosave_line(r));
                    chunk.push('\n');
                }
                if w.tx.send(chunk).is_err() {
                    self.autosave_failed = true;
                }
            }
            self.autosave_mcp_pushed = pushed;
        }
    }
}

pub(crate) fn format_ts(unix_ms: u64) -> String {
    let day_ms = 24 * 60 * 60 * 1000;
    let of_day = unix_ms % day_ms;
    let ms = of_day % 1000;
    let secs = of_day / 1000;
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

fn empty_placeholder(ui: &mut Ui, tokens: &Tokens, locale: Locale) {
    let size = ui.available_size().max(egui::vec2(1.0, 1.0));
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        locale.t(Key::ConsoleEmpty),
        FontId::proportional(14.0),
        tokens.ink_dim.to_color32(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_window_sizes() {
        assert_eq!(DEFAULT_POS, [80.0, 60.0]);
        assert_eq!(DEFAULT_SIZE, [760.0, 420.0]);
        assert_eq!(MIN_SIZE, [700.0, 300.0]);
        assert_eq!(MAX_SIZE, [1200.0, 600.0]);
        assert_eq!(ROW_H, 20.0);
        assert_eq!(Locale::En.t(Key::ConsoleEmpty), "No log entries yet");
        assert_eq!(Locale::Ru.t(Key::ConsoleEmpty), "Пока нет записей");
        const { assert!(MIN_SIZE[0] <= DEFAULT_SIZE[0] && DEFAULT_SIZE[0] <= MAX_SIZE[0]) };
        const { assert!(MIN_SIZE[1] <= DEFAULT_SIZE[1] && DEFAULT_SIZE[1] <= MAX_SIZE[1]) };
    }

    #[test]
    fn level_filter_default_matches_every_level() {
        let f = LevelFilter::default();
        for lvl in
            [LogLevel::Trace, LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error]
        {
            assert!(f.matches(lvl));
        }
    }

    #[test]
    fn level_filter_each_flag_gates_only_its_own_level() {
        let mut f =
            LevelFilter { trace: false, debug: false, info: false, warn: false, error: false };
        assert!(!f.matches(LogLevel::Warn));
        f.warn = true;
        assert!(f.matches(LogLevel::Warn));
        assert!(!f.matches(LogLevel::Error));
        assert!(!f.matches(LogLevel::Trace));
    }

    #[test]
    fn level_filter_combines_independently_selected_levels() {
        let f = LevelFilter { trace: false, debug: false, info: false, warn: true, error: true };
        assert!(f.matches(LogLevel::Warn));
        assert!(f.matches(LogLevel::Error));
        assert!(!f.matches(LogLevel::Info));
        assert!(!f.matches(LogLevel::Debug));
        assert!(!f.matches(LogLevel::Trace));
    }

    /// Автосохранение пишет журнал, хотя консоль ни разу не открывали:
    /// тик не зависит от окна, каждая запись — в файле один раз.
    #[test]
    fn autosave_writes_without_the_console_window_and_each_entry_once() {
        let dir = std::env::temp_dir().join(format!("vect-ui-autosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = logs::LogRing::new(100);
        let line = |i: u64| LogEntry {
            timestamp_unix_ms: i,
            level: LogLevel::Info,
            target: "t".into(),
            message: format!("entry {i}"),
        };
        ring.push_entry(line(1));
        let mut state = ConsoleState::default();
        state.tick_autosave(&ring, None, &dir);
        ring.push_entry(line(2));
        ring.push_entry(line(3));
        state.tick_autosave(&ring, None, &dir);
        state.tick_autosave(&ring, None, &dir);
        let path = state.autosave_path.clone().expect("autosave file");
        drop(state); // писатель дописывает и закрывает файл
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let text = loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if text.lines().count() >= 3 || std::time::Instant::now() > deadline {
                break text;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let got: Vec<&str> = text.lines().collect();
        assert_eq!(got.len(), 3, "{text}");
        for (l, want) in got.iter().zip(["entry 1", "entry 2", "entry 3"]) {
            assert!(l.ends_with(want), "{l}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// MG-6: записи журнала MCP — в том же файле строками `mcp …`, каждая
    /// один раз, и при закрытой консоли.
    #[test]
    fn autosave_writes_mcp_records_once() {
        use vect_mcp::journal::Outcome;
        let dir = std::env::temp_dir().join(format!("vect-ui-autosave-mcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = logs::LogRing::new(100);
        let journal = crate::mcp_host::McpJournal::new();
        let rec = crate::mcp_host::journal::tests::record;
        ring.push_entry(LogEntry {
            timestamp_unix_ms: 1,
            level: LogLevel::Info,
            target: "t".into(),
            message: "entry 1".into(),
        });
        let sink = crate::mcp_host::journal::JournalSink(Arc::new(journal));
        use vect_mcp::journal::CallSink as _;
        sink.record(rec("entry", Outcome::Ok, 3));
        let mut state = ConsoleState::default();
        state.tick_autosave(&ring, Some(&sink.0), &dir);
        sink.record(vect_mcp::journal::CallRecord {
            error: "no such image: img9".into(),
            ..rec("cfg", Outcome::Invalid, 1)
        });
        state.tick_autosave(&ring, Some(&sink.0), &dir);
        state.tick_autosave(&ring, Some(&sink.0), &dir);
        sink.0.reset_metrics();
        state.tick_autosave(&ring, Some(&sink.0), &dir);
        let path = state.autosave_path.clone().expect("autosave file");
        drop(state);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let text = loop {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if text.lines().count() >= 3 || std::time::Instant::now() > deadline {
                break text;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let mcp: Vec<&str> = text.lines().filter(|l| l.contains(" mcp ")).collect();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(mcp.len(), 2, "{text}");
        assert!(mcp[0].contains("mcp tool entry ok"), "{}", mcp[0]);
        assert!(
            mcp[1].contains("mcp tool cfg invalid") && mcp[1].contains("error=no such image: img9"),
            "{}",
            mcp[1]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn format_ts_zero_is_midnight() {
        assert_eq!(format_ts(0), "00:00:00.000");
    }

    #[test]
    fn format_ts_one_hour() {
        assert_eq!(format_ts(3_600_000), "01:00:00.000");
    }

    #[test]
    fn format_ts_wraps_at_day() {
        let one_day_plus_1ms = 24 * 60 * 60 * 1000 + 1;
        assert_eq!(format_ts(one_day_plus_1ms), "00:00:00.001");
    }

    #[test]
    fn refresh_snapshot_is_noop_when_revision_unchanged() {
        let ring = crate::logs::LogRing::new(4);
        ring.clear();
        let mut state = ConsoleState::default();
        assert!(state.refresh_snapshot_if_needed(&ring));
        assert_eq!(state.cached_revision, ring.revision());
        assert!(!state.refresh_snapshot_if_needed(&ring));
    }

    #[test]
    fn refresh_filter_reruns_on_filter_change_and_bumps_version() {
        let mut state = ConsoleState {
            cached: vec![
                Arc::new(crate::logs::LogEntry {
                    timestamp_unix_ms: 1,
                    level: LogLevel::Info,
                    target: "t".into(),
                    message: "info-msg".into(),
                }),
                Arc::new(crate::logs::LogEntry {
                    timestamp_unix_ms: 2,
                    level: LogLevel::Warn,
                    target: "t".into(),
                    message: "warn-msg".into(),
                }),
            ],
            cached_revision: 0,
            filter: LevelFilter::default(),
            ..Default::default()
        };
        let v0 = state.filtered_version;
        assert!(state.refresh_filter_if_needed(true));
        assert_eq!(state.filtered, vec![0, 1]);
        assert_ne!(state.filtered_version, v0, "версия таблицы бампнута");

        let v1 = state.filtered_version;
        state.filter =
            LevelFilter { trace: false, debug: false, info: false, warn: true, error: false };
        assert!(state.refresh_filter_if_needed(false));
        assert_eq!(state.filtered, vec![1]);
        assert_ne!(state.filtered_version, v1);

        let v2 = state.filtered_version;
        assert!(!state.refresh_filter_if_needed(false));
        assert_eq!(state.filtered_version, v2, "версия без изменений — тот же ключ");
    }

    #[test]
    fn selected_snapshot_indices_maps_through_filtered() {
        let mut state = ConsoleState {
            cached: vec![
                Arc::new(entry(LogLevel::Info, "i")),
                Arc::new(entry(LogLevel::Warn, "w")),
                Arc::new(entry(LogLevel::Error, "e")),
            ],
            cached_revision: 0,
            filter: LevelFilter {
                trace: false,
                debug: false,
                info: false,
                warn: true,
                error: true,
            },
            ..Default::default()
        };
        state.refresh_filter_if_needed(true);
        assert_eq!(state.filtered, vec![1, 2]);
        // Widget selection speaks в терминах фильтрованных индексов; наш helper
        // переводит в snapshot-индексы.
        state.table.select(0);
        state.table.toggle_selection(1);
        let mut got = state.selected_snapshot_indices();
        got.sort();
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn write_short_target_trims_deep_paths_and_leaves_shallow_ones() {
        let mut out = String::new();
        write_short_target("vect_ui::app", &mut out);
        assert_eq!(out, "vect_ui::app");
        out.clear();
        write_short_target("wgpu_core::device::global::something", &mut out);
        assert_eq!(out, "…::global::something");
    }

    #[test]
    fn paints_empty_without_a_window() {
        let ctx = egui::Context::default();
        let mut state = ConsoleState::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            show(ui, &vect_theme::NXT_DARK, &mut state, Locale::En, None);
        })
        .drop_without_applying_deltas();
        assert!(state.filtered.is_empty());
    }

    #[test]
    fn empty_placeholder_fills_available_rect() {
        let ctx = egui::Context::default();
        let mut allocated = None;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let size = egui::vec2(640.0, 280.0);
            ui.set_min_size(size);
            ui.set_max_size(size);
            let available = ui.available_size();
            empty_placeholder(ui, &vect_theme::NXT_DARK, Locale::En);
            allocated = Some((available, ui.min_size()));
        })
        .drop_without_applying_deltas();
        let (available, used) = allocated.expect("placeholder ran");
        assert!(used.x >= available.x - 1.0, "width {used:?} vs {available:?}");
        assert!(used.y >= available.y - 1.0, "height {used:?} vs {available:?}");
    }

    #[test]
    fn paints_at_min_and_wide_sizes_without_a_window() {
        let ctx = egui::Context::default();
        let mut state = ConsoleState::default();
        for size in [egui::vec2(MIN_SIZE[0], MIN_SIZE[1]), egui::vec2(960.0, MIN_SIZE[1])] {
            ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_min_size(size);
                ui.set_max_size(size);
                show(ui, &vect_theme::NXT_DARK, &mut state, Locale::Ru, None);
            })
            .drop_without_applying_deltas();
        }
        assert!(state.filtered.is_empty());
    }

    /// A14: level column carries a `CellStyle { fg, bg }` (эмуляция pill-
    /// badge) для всех уровней; остальные — только `fg`.
    #[test]
    fn level_cell_style_carries_bg_and_fg_for_every_level() {
        let tokens = vect_theme::NXT_DARK;
        for lvl in
            [LogLevel::Trace, LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error]
        {
            let e = entry(lvl, "vect_ui::x");
            let row = LogTableRow { entry: Arc::new(e), pal: test_palette(&tokens) };
            let s = row.cell_style(COL_LEVEL).expect("level cell has style");
            assert!(s.fg.is_some(), "{lvl:?} fg");
            assert!(s.bg.is_some(), "{lvl:?} bg");
            // time — только fg, без фона.
            let ts = row.cell_style(COL_TIME).expect("time style");
            assert!(ts.fg.is_some() && ts.bg.is_none());
        }
    }

    /// A14: колонка сортировки TIME эквивалентна `timestamp_unix_ms.cmp(...)`
    /// — то есть строгий хронологический порядок.
    #[test]
    fn compare_time_is_chronological() {
        let tokens = vect_theme::NXT_DARK;
        let a = LogEntry { timestamp_unix_ms: 1_000, ..entry(LogLevel::Info, "a") };
        let b = LogEntry { timestamp_unix_ms: 2_000, ..entry(LogLevel::Info, "b") };
        let ra = LogTableRow { entry: Arc::new(a), pal: test_palette(&tokens) };
        let rb = LogTableRow { entry: Arc::new(b), pal: test_palette(&tokens) };
        assert_eq!(ra.compare(&rb, COL_TIME), std::cmp::Ordering::Less);
        assert_eq!(rb.compare(&ra, COL_TIME), std::cmp::Ordering::Greater);
        assert_eq!(ra.compare(&ra, COL_TIME), std::cmp::Ordering::Equal);
    }

    fn test_palette(tokens: &Tokens) -> RowPalette {
        RowPalette {
            muted: tokens.muted.to_color32(),
            ours: tokens.accent.to_color32(),
            ink_dim: tokens.ink_dim.to_color32(),
            message: tokens.ink.to_color32(),
        }
    }

    fn entry(level: LogLevel, target: &str) -> LogEntry {
        LogEntry { timestamp_unix_ms: 0, level, target: target.into(), message: "msg".into() }
    }
}
