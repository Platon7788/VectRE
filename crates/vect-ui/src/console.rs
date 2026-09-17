//! Console — scrollable view over the log ring ([`crate::logs`]).
//!
//! Filtered at the source (`event_loop::init_tracing`) to `vect_*` crates.
//! Toggled by `` ` ``. Rendered inside [`crate::modal::show_tool_window`].
//!
//! Idle cost is one atomic load. Visible rows only via `ScrollArea::show_rows`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use egui::{Align, Align2, CornerRadius, FontId, Layout, RichText, ScrollArea, Sense, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::logs::{self, LogEntry, LogLevel};

const ROW_HEIGHT: f32 = 18.0;
const REPAINT_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_POS: [f32; 2] = [80.0, 60.0];
pub(crate) const DEFAULT_SIZE: [f32; 2] = [720.0, 420.0];
/// Hard floor — window cannot shrink below this (filters + actions on one row).
pub(crate) const MIN_SIZE: [f32; 2] = [620.0, 280.0];
/// Hard ceiling — window cannot grow past this.
pub(crate) const MAX_SIZE: [f32; 2] = [1200.0, 600.0];

#[derive(Default)]
pub struct ConsoleState {
    filter: LevelFilter,
    cached: Vec<Arc<LogEntry>>,
    cached_revision: u64,
    filtered: Vec<u32>,
    filtered_for: Option<LevelFilter>,
    /// Selected rows by snapshot index into `cached`.
    selected: BTreeSet<usize>,
    /// Anchor for shift-click ranges (filtered row index).
    select_anchor: Option<usize>,
    /// Session autosave file (created on first write when enabled).
    autosave_path: Option<PathBuf>,
    autosave_written_rev: u64,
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

    fn refresh_filter_if_needed(&mut self, snapshot_changed: bool) {
        if !snapshot_changed && self.filtered_for == Some(self.filter) {
            return;
        }
        self.filtered.clear();
        self.filtered.reserve(self.cached.len());
        for (i, e) in self.cached.iter().enumerate() {
            if self.filter.matches(e.level) {
                self.filtered.push(i as u32);
            }
        }
        self.filtered_for = Some(self.filter);
    }
}

/// Draw the console body (below the shared title strip).
pub fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut ConsoleState,
    locale: Locale,
    autosave_logs: bool,
) {
    ui.ctx().request_repaint_after(REPAINT_INTERVAL);

    let Some(ring) = logs::global_ring() else {
        empty_placeholder(ui, tokens, locale);
        return;
    };

    // Ctrl+A / Ctrl+C while console focused.
    let (ctrl_a, ctrl_c) = ui.ctx().input(|i| {
        (
            i.key_pressed(egui::Key::A) && i.modifiers.command,
            i.key_pressed(egui::Key::C) && i.modifiers.command,
        )
    });

    toolbar(ui, tokens, state, ring, locale);
    ui.add_space(4.0);
    ui.separator();

    let snapshot_changed = state.refresh_snapshot_if_needed(ring);
    state.refresh_filter_if_needed(snapshot_changed);
    if autosave_logs {
        state.tick_autosave(ring);
    } else {
        state.autosave_path = None;
        state.autosave_written_rev = 0;
    }

    if ctrl_a && !state.filtered.is_empty() {
        state.selected.clear();
        for &snap in &state.filtered {
            state.selected.insert(snap as usize);
        }
    }
    if ctrl_c {
        copy_selection(ui.ctx(), state);
    }

    let remaining = ui.available_size().max(egui::vec2(1.0, 1.0));
    let mut clicked: Option<(usize, usize, bool, bool)> = None; // filtered_idx, snap_idx, ctrl, shift
    ui.allocate_ui_with_layout(remaining, Layout::top_down(Align::Min), |ui| {
        if state.filtered.is_empty() {
            empty_placeholder(ui, tokens, locale);
            return;
        }
        let total_rows = state.filtered.len();
        let selected = state.selected.clone();
        ScrollArea::vertical()
            .id_salt("vect_console_rows")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, ROW_HEIGHT, total_rows, |ui, range| {
                for row_idx in range {
                    let snap_idx = state.filtered[row_idx] as usize;
                    let entry = &state.cached[snap_idx];
                    let on = selected.contains(&snap_idx);
                    let resp = row(ui, tokens, entry, row_idx, on);
                    if resp.clicked() {
                        let (ctrl, shift) = ui.ctx().input(|i| (i.modifiers.command, i.modifiers.shift));
                        clicked = Some((row_idx, snap_idx, ctrl, shift));
                    }
                }
            });
    });

    if let Some((row_idx, snap_idx, ctrl, shift)) = clicked {
        if shift {
            let anchor = state.select_anchor.unwrap_or(row_idx);
            let (a, b) = if anchor <= row_idx { (anchor, row_idx) } else { (row_idx, anchor) };
            if !ctrl {
                state.selected.clear();
            }
            for i in a..=b {
                if let Some(&snap) = state.filtered.get(i) {
                    state.selected.insert(snap as usize);
                }
            }
        } else if ctrl {
            if !state.selected.insert(snap_idx) {
                state.selected.remove(&snap_idx);
            }
            state.select_anchor = Some(row_idx);
        } else {
            state.selected.clear();
            state.selected.insert(snap_idx);
            state.select_anchor = Some(row_idx);
        }
    }
}

fn toolbar(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut ConsoleState,
    ring: &logs::LogRing,
    locale: Locale,
) {
    // One horizontal row: filters | spacer | count + Clear. Wrapping is forbidden
    // so MIN_SIZE width must fit all five labels plus the action cluster.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        // Green check mark stroke (egui paints the tick with widget fg_stroke).
        ui.scope(|ui| {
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
                state.selected.clear();
            }
            if ui
                .button(locale.t(Key::ConsoleExport))
                .on_hover_text(locale.t(Key::ConsoleExportHint))
                .clicked()
            {
                export_log(state);
            }
            let total = ring.len();
            let sel_n = state.selected.len();
            let label = if sel_n == 0 {
                locale.console_entries(total)
            } else {
                format!("{sel_n} / {}", locale.console_entries(total))
            };
            ui.label(RichText::new(label).color(tokens.ink_dim.to_color32()));
        });
    });
}

fn row(
    ui: &mut Ui,
    tokens: &Tokens,
    entry: &LogEntry,
    row_idx: usize,
    selected: bool,
) -> egui::Response {
    use egui::{Color32, Label, Layout};

    const COL_TIME: f32 = 96.0;
    const COL_LEVEL: f32 = 46.0;
    const COL_TARGET: f32 = 180.0;
    const CELL_GAP: f32 = 8.0;

    let stripe_bg = if selected {
        tokens.accent.alpha(60).to_color32()
    } else if row_idx.is_multiple_of(2) {
        Color32::TRANSPARENT
    } else {
        tokens.hair.alpha(28).to_color32()
    };

    let row_rect = ui.available_rect_before_wrap();
    let row_rect =
        egui::Rect::from_min_size(row_rect.min, egui::Vec2::new(row_rect.width(), ROW_HEIGHT));
    let resp = ui.interact(row_rect, ui.id().with(("log_row", row_idx)), Sense::click());
    if stripe_bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(row_rect, 0, stripe_bg);
    }

    let hover_text = format!("{}

{}", entry.target, entry.message);

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = CELL_GAP;
        ui.set_min_height(ROW_HEIGHT);

        ui.add_sized(
            [COL_TIME, ROW_HEIGHT],
            Label::new(
                RichText::new(format_ts(entry.timestamp_unix_ms))
                    .font(FontId::monospace(11.0))
                    .color(tokens.muted.to_color32()),
            )
            .truncate(),
        );

        ui.allocate_ui_with_layout(
            egui::vec2(COL_LEVEL, ROW_HEIGHT),
            Layout::left_to_right(Align::Center),
            |ui| level_badge(ui, entry.level),
        );

        let (target_short, target_color) = short_target(&entry.target, tokens);
        ui.add_sized(
            [COL_TARGET, ROW_HEIGHT],
            Label::new(
                RichText::new(target_short)
                    .font(FontId::proportional(11.0))
                    .color(target_color),
            )
            .truncate(),
        );

        let msg_response = ui.add(
            Label::new(
                RichText::new(&entry.message)
                    .font(FontId::proportional(12.0))
                    .color(level_colour(entry.level, tokens)),
            )
            .truncate(),
        );
        msg_response.on_hover_text(&hover_text);
    });

    resp.on_hover_text(hover_text)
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

fn copy_selection(ctx: &egui::Context, state: &ConsoleState) {
    let lines: Vec<String> = if state.selected.is_empty() {
        state
            .filtered
            .iter()
            .filter_map(|&i| state.cached.get(i as usize))
            .map(|e| format_entry_line(e))
            .collect()
    } else {
        state
            .selected
            .iter()
            .filter_map(|&i| state.cached.get(i))
            .map(|e| format_entry_line(e))
            .collect()
    };
    if !lines.is_empty() {
        ctx.copy_text(lines.join("\n"));
    }
}

fn export_log(state: &ConsoleState) {
    let lines: Vec<String> = state.cached.iter().map(|e| format_entry_line(e)).collect();
    let suggested = timestamped_log_name();
    if let Some(path) = rfd::FileDialog::new()
        .set_file_name(&suggested)
        .add_filter("Log", &["log", "txt"])
        .save_file()
    {
        if let Err(err) = std::fs::write(&path, lines.join("\n")) {
            tracing::error!(error = %err, path = %path.display(), "log export failed");
        } else {
            tracing::info!(path = %path.display(), lines = lines.len(), "log exported");
        }
    }
}

fn timestamped_log_name() -> String {
    // Local wall clock via Windows-friendly formatting from unix ms.
    let ms = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // Reuse console clock: HH:MM:SS.mmm — for the filename we need D_M_Y_h_m_s.
    // Convert with a tiny civil-from-unix (UTC). Good enough for log file names.
    let secs = ms / 1000;
    let (y, mo, d, h, mi, s) = civil_utc(secs);
    format!("{d:02}_{mo:02}_{y:04}_{h:02}_{mi:02}_{s:02}.log")
}

fn civil_utc(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    // Algorithm from civil_from_days (Howard Hinnant), UTC.
    let z = (secs / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let tod = (secs % 86400) as u32;
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;
    (y as i32, m as u32, d as u32, h, mi, s)
}

fn default_logs_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("logs")))
        .unwrap_or_else(|| PathBuf::from("logs"))
}

impl ConsoleState {
    fn tick_autosave(&mut self, ring: &logs::LogRing) {
        let rev = ring.revision();
        if rev == self.autosave_written_rev && self.autosave_path.is_some() {
            return;
        }
        let dir = default_logs_dir();
        if let Err(err) = std::fs::create_dir_all(&dir) {
            tracing::warn!(error = %err, path = %dir.display(), "cannot create logs dir");
            return;
        }
        if self.autosave_path.is_none() {
            self.autosave_path = Some(dir.join(timestamped_log_name()));
        }
        let Some(path) = self.autosave_path.clone() else {
            return;
        };
        let body: String = self
            .cached
            .iter()
            .map(|e| format_entry_line(e))
            .collect::<Vec<_>>()
            .join("\n");
        if let Err(err) = std::fs::write(&path, body) {
            tracing::warn!(error = %err, path = %path.display(), "log autosave failed");
            return;
        }
        self.autosave_written_rev = rev;
    }
}


fn short_target<'a>(
    target: &'a str,
    tokens: &Tokens,
) -> (std::borrow::Cow<'a, str>, egui::Color32) {
    let is_ours = target.starts_with("vect_") || target.starts_with("vect-");
    let colour =
        if is_ours { tokens.accent.alpha(210).to_color32() } else { tokens.ink_dim.to_color32() };
    let display = if target.matches("::").count() >= 3 {
        let mut parts: Vec<&str> = target.rsplit("::").collect();
        parts.truncate(2);
        parts.reverse();
        std::borrow::Cow::Owned(format!("…::{}", parts.join("::")))
    } else {
        std::borrow::Cow::Borrowed(target)
    };
    (display, colour)
}

fn level_badge(ui: &mut Ui, level: LogLevel) {
    let (label, fg, bg) = match level {
        LogLevel::Trace => (
            "TRACE",
            egui::Color32::from_gray(0xa0),
            egui::Color32::from_rgba_unmultiplied(0x50, 0x50, 0x50, 0x28),
        ),
        LogLevel::Debug => (
            "DEBUG",
            egui::Color32::from_gray(0xb8),
            egui::Color32::from_rgba_unmultiplied(0x40, 0x60, 0x80, 0x35),
        ),
        LogLevel::Info => (
            "INFO ",
            egui::Color32::from_rgb(0xd0, 0xe4, 0xff),
            egui::Color32::from_rgba_unmultiplied(0x2c, 0x60, 0xa0, 0x50),
        ),
        LogLevel::Warn => (
            "WARN ",
            egui::Color32::from_rgb(0xff, 0xe6, 0xb0),
            egui::Color32::from_rgba_unmultiplied(0xa0, 0x70, 0x1c, 0x60),
        ),
        LogLevel::Error => (
            "ERROR",
            egui::Color32::from_rgb(0xff, 0xd0, 0xd0),
            egui::Color32::from_rgba_unmultiplied(0xa0, 0x30, 0x30, 0x70),
        ),
    };
    let font = FontId::monospace(10.0);
    let galley = ui.painter().layout_no_wrap(label.into(), font.clone(), fg);
    let padding = egui::Vec2::new(6.0, 1.0);
    let size = galley.size() + padding * 2.0;
    let (rect, _resp) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(3), bg);
    painter.text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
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

fn level_colour(level: LogLevel, tokens: &Tokens) -> egui::Color32 {
    match level {
        LogLevel::Trace => tokens.ink_dim.to_color32(),
        LogLevel::Debug => tokens.ink_dim.to_color32(),
        LogLevel::Info => tokens.ink.to_color32(),
        LogLevel::Warn => egui::Color32::from_rgb(0xff, 0xd4, 0x80),
        LogLevel::Error => egui::Color32::from_rgb(0xff, 0xa0, 0xa0),
    }
}

fn format_ts(unix_ms: u64) -> String {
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
        assert_eq!(DEFAULT_SIZE, [720.0, 420.0]);
        assert_eq!(MIN_SIZE, [620.0, 280.0]);
        assert_eq!(MAX_SIZE, [1200.0, 600.0]);
        assert_eq!(ROW_HEIGHT, 18.0);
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
    fn refresh_filter_reruns_on_filter_change() {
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
        state.refresh_filter_if_needed(true);
        assert_eq!(state.filtered, vec![0, 1]);

        state.filter =
            LevelFilter { trace: false, debug: false, info: false, warn: true, error: false };
        state.refresh_filter_if_needed(false);
        assert_eq!(state.filtered, vec![1]);

        let before = state.filtered.clone();
        state.refresh_filter_if_needed(false);
        assert_eq!(state.filtered, before);
    }

    #[test]
    fn paints_empty_without_a_window() {
        let ctx = egui::Context::default();
        let mut state = ConsoleState::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            show(ui, &vect_theme::NXT_DARK, &mut state, Locale::En, false);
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
                show(ui, &vect_theme::NXT_DARK, &mut state, Locale::Ru, false);
            })
            .drop_without_applying_deltas();
        }
        assert!(state.filtered.is_empty());
    }

    #[test]
    fn short_target_keeps_vect_prefix_accented() {
        let tokens = vect_theme::NXT_DARK;
        let (name, _) = short_target("vect_ui::app", &tokens);
        assert_eq!(name, "vect_ui::app");
        let (deep, _) = short_target("wgpu_core::device::global::something", &tokens);
        assert_eq!(deep, "…::global::something");
    }
}
