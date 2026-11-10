//! Тело окна строк: состояние, таблица, фильтры, строка состояния, копирование, контекстное меню.

use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::{ColumnDef, virtual_table_with};

use super::copy::{CopyAs, copy};
use super::filter::kind_label;
use super::table::{StrCtx, StrIx, columns};
use super::{Menu, StringsAction, StringsFrame, StringsWindow};
use crate::i18n::{Key, Locale};
use crate::theme::{danger, muted};
use crate::view::{LoadState, StrRow};

fn state_line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

pub(super) fn body(
    ui: &mut Ui,
    fr: &StringsFrame<'_>,
    win: &mut StringsWindow,
) -> Option<StringsAction> {
    let loc = fr.loc;
    let rows = match fr.state {
        Some(LoadState::Ready(rows)) => Arc::clone(rows),
        Some(LoadState::Failed(err)) => {
            state_line(ui, err, danger());
            return None;
        }
        None if !fr.analysis_open => {
            state_line(ui, loc.t(Key::SampleLockedHint), muted());
            return None;
        }
        None | Some(LoadState::Loading) => {
            state_line(ui, loc.t(Key::StringsLoading), muted());
            return None;
        }
    };
    if rows.is_empty() {
        state_line(ui, loc.t(Key::StringsEmpty), muted());
        return None;
    }
    let ctx = ui.ctx().clone();
    win.sync_view(&rows, fr.xrefs, move || ctx.request_repaint());
    // Счёт — по порядку на экране (фон ещё считает новый — прежний).
    let shown_len = win.shown.as_ref().map_or(rows.len(), |s| s.order.len());
    let target =
        crate::export::Target { image_id: fr.image_id, table: crate::export::Table::Strings };
    controls(ui, loc, win, &rows, shown_len, target);
    if let Some(err) = win.error() {
        state_line(ui, &loc.t(Key::StringsRegexError).replace("{err}", err), danger());
    }
    let Some(shown) = win.shown.as_ref() else {
        // Первый порядок ещё считается (или первое же выражение неверно —
        // ошибка уже под полем).
        if win.filtering() {
            state_line(ui, loc.t(Key::StringsFiltering), muted());
        }
        return None;
    };
    // Порядок — для тех строк, по которым он посчитан (новые строки
    // покажутся с новым порядком).
    let shown_rows = Arc::clone(&shown.key.rows);
    let order = Arc::clone(&shown.order);
    let generation = shown.generation;
    let xrefs = fr.xrefs.filter(|x| x.len() == shown_rows.len()).map(|x| &**x);
    let cx = StrCtx { rows: &shown_rows, xrefs, bits: fr.bits, loc };
    // UIB-2: пока фон считает новый порядок, на экране прежний — выделение,
    // активация и копирование ждут (`egui-vtable`: принятая внешняя
    // сортировка и готовность взаимодействий).
    let accepted = shown.key.sort;
    win.table.set_accepted_external_sort(accepted);
    win.table.set_prepared_interactions_ready(!win.filtering());

    let status = status_text(fr, win);
    let status_h = if status.is_empty() {
        0.0
    } else {
        ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y
    };
    let table_h = (ui.available_height() - status_h).max(0.0);
    let table_id = egui::Id::unique(("vect_strings_table", fr.image_id));
    let cols = columns(loc, fr.bits);
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    // Ctrl+C — своя форма (текст; Ctrl+Shift+C — адрес ⇥ текст), ниже.
    cfg.copy_to_clipboard = false;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
            ui.set_min_height(table_h);
            virtual_table_with(
                ui,
                table_id,
                &order[..],
                &cx,
                generation,
                &cols,
                &cfg,
                theme,
                &mut win.table,
            )
        })
        .inner;
    if !status.is_empty() {
        state_line(ui, &status, muted());
    }

    let addr_of = |pos: usize| order.get(pos).and_then(|ix| cx.row(*ix)).map(|r| r.addr);
    let mut action =
        events.double_clicked.or(events.activated).and_then(addr_of).map(StringsAction::Listing);
    if let Some((pos, at)) = events.context
        && let Some(ix) = order.get(pos)
    {
        if !win.table.is_selected(pos) {
            win.table.select(pos);
        }
        win.menu = Some(Menu { row: ix.0, pos: at, fresh: true });
    }
    let focused = ui.memory(|m| m.has_focus(table_id));
    if focused && !win.filtering() {
        // Ctrl+Shift+C — «адрес ⇥ текст»: модификаторы самой команды (у
        // нативного `Event::Copy` — удерживаемые сейчас).
        if let Some(mods) = egui_mods_core::input::take_copy_request_with(ui) {
            let what = if mods.shift { CopyAs::AddrText } else { CopyAs::Text };
            copy(ui.ctx(), what, &cx, &order, &win.table, &cols, win.copy_limits);
        }
        // Ровно X, без модификаторов (Shift+X — не перекрёстки).
        let xref = ui.ctx().input_mut(|i| {
            egui_mods_core::input::consume_key_exact(i, egui::Modifiers::NONE, egui::Key::X)
        });
        if xref && let Some(addr) = win.table.cursor().and_then(addr_of) {
            action = Some(StringsAction::Xrefs(addr));
        }
    }
    if let Some(a) = context_menu(ui, &cx, &order, &cols, win, target) {
        action = Some(a);
    }
    action
}

/// Поле фильтра, переключатель regex, наименьшая длина, флажки видов.
fn controls(
    ui: &mut Ui,
    loc: Locale,
    win: &mut StringsWindow,
    rows: &Arc<[StrRow]>,
    shown: usize,
    target: crate::export::Target,
) {
    let kinds = win.kinds_of(rows).to_vec();
    ui.horizontal(|ui| {
        // Правая часть — справа налево, поле фильтра забирает остаток.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // UI-6: вся таблица в файл — крайней справа.
            crate::export::ui::button(ui, loc, target);
            for kind in kinds.iter().rev() {
                let label = kind_label(*kind, loc);
                let mut shown = !win.filter.hidden_kinds.contains(kind);
                if ui
                    .toggle_value(&mut shown, label)
                    .on_hover_text(loc.t(Key::StringsKindTip).replace("{kind}", label))
                    .changed()
                {
                    if shown {
                        win.filter.hidden_kinds.retain(|k| k != kind);
                    } else {
                        win.filter.hidden_kinds.push(*kind);
                    }
                }
            }
            ui.add(egui::DragValue::new(&mut win.filter.min_len).range(0..=4096))
                .on_hover_text(loc.t(Key::StringsMinLenTip));
            ui.label(RichText::new(loc.t(Key::StringsMinLen)).color(muted()));
            ui.toggle_value(&mut win.filter.regex, RichText::new(".*").monospace())
                .on_hover_text(loc.t(Key::StringsRegexTip));
            let hint =
                if win.filter.regex { Key::StringsRegexHint } else { Key::StringsFilterHint };
            // Общее поле фильтра таблиц и общий счёт «N из M» (UIB-2).
            crate::vtable::filter_bar_counted(
                ui,
                loc,
                loc.t(hint),
                &mut win.filter.text,
                shown,
                rows.len(),
            );
        });
    });
}

/// Строка состояния: фон считает порядок, почему нет XREF; пусто — строки нет.
fn status_text(fr: &StringsFrame<'_>, win: &StringsWindow) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if win.filtering() {
        parts.push(fr.loc.t(Key::StringsFiltering));
    }
    if let Some(note) = fr.xrefs_note {
        parts.push(note);
    }
    parts.join(" · ")
}

fn context_menu(
    ui: &Ui,
    cx: &StrCtx<'_>,
    order: &[StrIx],
    cols: &[ColumnDef],
    win: &mut StringsWindow,
    target: crate::export::Target,
) -> Option<StringsAction> {
    let menu = win.menu.as_mut()?;
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (row, pos) = (menu.row, menu.pos);
    let r = cx.row(StrIx(row))?;
    let (addr, len) = (r.addr, r.len);
    let loc = cx.loc;
    let mut action = None;
    let mut copy_as: Option<CopyAs> = None;
    let mut exported = false;
    let shown = egui::Popup::new(
        egui::Id::unique(("vect_strings_menu", row)),
        ui.ctx().clone(),
        egui::PopupAnchor::Position(pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::containers::menu::menu_style)
    .open_memory(set)
    .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
    .show(|ui| {
        ui.set_min_width(220.0);
        let item = |ui: &mut Ui, text: &str, key: &str| {
            ui.add(egui::Button::new(text).shortcut_text(key)).clicked()
        };
        if item(ui, loc.t(Key::StringsGoListing), "Enter") {
            action = Some(StringsAction::Listing(addr));
        }
        if item(ui, loc.t(Key::StringsGoHex), "") {
            action = Some(StringsAction::Hex(addr, len));
        }
        if item(ui, loc.t(Key::StringsShowXrefs), "X") {
            action = Some(StringsAction::Xrefs(addr));
        }
        ui.separator();
        // Подменю — по выделению (правый клик выделил строку, если она не
        // была выделена).
        ui.menu_button(loc.t(Key::StringsCopyAs), |ui| {
            ui.set_min_width(260.0);
            for what in CopyAs::MENU {
                let (key, keys) = copy_as_label(what);
                if item(ui, loc.t(key), keys) {
                    copy_as = Some(what);
                }
            }
        });
        // UI-6: вся таблица (фильтр, сортировка, видимые колонки) — в файл.
        ui.separator();
        exported = crate::export::ui::menu_item(ui, loc, target);
    });
    if let Some(what) = copy_as {
        copy(ui.ctx(), what, cx, order, &win.table, cols, win.copy_limits);
    }
    if shown.is_none() || action.is_some() || copy_as.is_some() || exported {
        win.menu = None;
    }
    action
}

/// Подпись пункта «Копировать как…» и его сочетание клавиш.
fn copy_as_label(what: CopyAs) -> (Key, &'static str) {
    match what {
        CopyAs::Text => (Key::StringsCopyAsText, "Ctrl+C"),
        CopyAs::AddrText => (Key::StringsCopyAsAddrText, "Ctrl+Shift+C"),
        CopyAs::Addr => (Key::StringsCopyAsAddr, ""),
        CopyAs::Row => (Key::StringsCopyAsRow, ""),
        CopyAs::CLiteral => (Key::StringsCopyAsC, ""),
        CopyAs::Hex => (Key::StringsCopyAsHex, ""),
    }
}
