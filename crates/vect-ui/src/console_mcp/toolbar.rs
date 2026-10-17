//! Полосы и подробности консоли MCP: переключатель канала, фильтры, метрики, подробности вызова, строка автосохранения, экспорт TSV.

use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use egui::{Align, Layout, RichText, Ui};
use egui_vtable::{Borders, Selection, TableConfig, virtual_table};
use vect_mcp::journal::CallRecord;
use vect_theme::Tokens;

use super::rows::{fmt_bytes, fmt_ms, metrics_columns, unix_ms};
use super::{DLG_EXPORT, METRICS_ROWS, McpChannel, McpConsoleState, McpRow, OutcomeFilter};
use crate::console::{ROW_H, format_ts};
use crate::i18n::{Key, Locale};
use crate::mcp_host::McpJournal;
use crate::settings::model::{JournalArgs, WritePolicy};
use crate::theme::table_theme;

/// Поле TSV: табуляция, переводы строк и обратная косая — экранированы.
pub(super) fn tsv_field(s: &str) -> String {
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
    if !r.origin.is_empty() {
        let _ = write!(s, " who={}", tsv_field(&r.origin));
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
pub(super) fn details_text(row: &McpRow, locale: Locale) -> String {
    use std::fmt::Write as _;
    let r = &row.rec;
    let mut s = format!(
        "#{} · {} {} · {} · {} · {}",
        row.ordinal,
        r.kind.key(),
        r.name,
        r.image.as_deref().unwrap_or("—"),
        r.outcome.key(),
        if r.origin.is_empty() { "—" } else { r.origin.as_str() }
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

pub(super) fn toolbar(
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
pub(super) fn toolbar_second(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut McpConsoleState,
    ch: &mut McpChannel<'_>,
    locale: Locale,
) -> bool {
    let mut changed = false;
    let host = match ch.host {
        Some(addr) => {
            (locale.t(Key::McpHostOn).replace("{addr}", &addr.to_string()), tokens.ok.to_color32())
        }
        None => (locale.t(Key::McpHostOff).to_owned(), tokens.muted.to_color32()),
    };
    let mut below = false;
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
        // UI-4: состояние хоста — справа, если влезает; иначе строкой ниже
        // (в узком окне оно ложилось поверх «Полных аргументов»).
        let w = ui
            .painter()
            .layout_no_wrap(host.0.clone(), egui::TextStyle::Body.resolve(ui.style()), host.1)
            .size()
            .x;
        if ui.available_width() >= w + 8.0 {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(&host.0).color(host.1));
            });
        } else {
            below = true;
        }
    });
    if below {
        ui.label(RichText::new(&host.0).color(host.1));
    }
    changed
}

pub(super) fn metrics_table(
    ui: &mut Ui,
    state: &mut McpConsoleState,
    journal: &McpJournal,
    locale: Locale,
) {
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
        copy_overflow: crate::vtable::COPY_OVERFLOW,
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
        let events = virtual_table(
            ui,
            egui::Id::unique("vect_console_mcp_metrics_v1"),
            &state.metrics,
            state.metrics_version,
            &cols,
            &cfg,
            theme,
            &mut state.metrics_table,
        );
        crate::notice::table_events(ui.ctx(), crate::notice::Surface::McpMetrics, &events);
    });
    ui.separator();
}

pub(super) fn empty(ui: &mut Ui, tokens: &Tokens, host_on: bool, locale: Locale) {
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
pub(super) fn export(tsv: String, path: PathBuf) {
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
