//! Тело окна строк: состояние, таблица, фильтры, строка состояния, копирование, контекстное меню.

use std::fmt::Write as _;
use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::{TableState, virtual_table_with};

use super::filter::{escape_text, kind_label};
use super::table::{StrCtx, StrIx, columns};
use super::{Menu, StringsAction, StringsFrame, StringsWindow};
use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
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
    controls(ui, loc, win, &rows);
    let ctx = ui.ctx().clone();
    win.sync_view(&rows, fr.xrefs, move || ctx.request_repaint());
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

    let status_h = ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y;
    let table_h = (ui.available_height() - status_h).max(0.0);
    let table_id = egui::Id::new(("vect_strings_table", fr.image_id));
    let cols = columns(loc, fr.bits);
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    // Ctrl+C — адрес и текст, не все колонки (ниже).
    cfg.copy_to_clipboard = false;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), table_h), |ui| {
            ui.set_min_height(table_h);
            virtual_table_with(
                ui,
                table_id,
                &order,
                &cx,
                generation,
                &cols,
                &cfg,
                &theme,
                &mut win.table,
            )
        })
        .inner;
    status_line(ui, fr, win, order.len(), shown_rows.len());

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
    if focused {
        let (copy, xref) = ui.input(|i| {
            let copy = i.events.iter().any(|e| matches!(e, egui::Event::Copy))
                || (i.modifiers.command && i.key_pressed(egui::Key::C));
            let xref = i.modifiers.is_none() && i.key_pressed(egui::Key::X);
            (copy, xref)
        });
        if copy {
            copy_selection(ui.ctx(), &cx, &order, &win.table);
        }
        if xref && let Some(addr) = win.table.cursor().and_then(addr_of) {
            action = Some(StringsAction::Xrefs(addr));
        }
    }
    if let Some(a) = context_menu(ui, &cx, &order, win) {
        action = Some(a);
    }
    action
}

/// Поле фильтра, переключатель regex, наименьшая длина, флажки видов.
fn controls(ui: &mut Ui, loc: Locale, win: &mut StringsWindow, rows: &Arc<[StrRow]>) {
    let kinds = win.kinds_of(rows).to_vec();
    ui.horizontal(|ui| {
        // Правая часть — справа налево, поле фильтра забирает остаток.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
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
            ui.add(
                egui::TextEdit::singleline(&mut win.filter.text)
                    .hint_text(loc.t(hint))
                    .desired_width(ui.available_width()),
            );
        });
    });
}

fn status_line(
    ui: &mut Ui,
    fr: &StringsFrame<'_>,
    win: &StringsWindow,
    shown: usize,
    total: usize,
) {
    let loc = fr.loc;
    let mut text = loc
        .t(Key::StringsShown)
        .replace("{shown}", &shown.to_string())
        .replace("{total}", &total.to_string());
    if win.filtering() {
        text.push_str(" · ");
        text.push_str(loc.t(Key::StringsFiltering));
    }
    if let Some(note) = fr.xrefs_note {
        text.push_str(" · ");
        text.push_str(note);
    }
    state_line(ui, &text, muted());
}

/// Выделенные строки — «адрес`<TAB>`текст» по строке, в порядке показа.
fn copy_selection(ctx: &egui::Context, cx: &StrCtx<'_>, order: &[StrIx], table: &TableState) {
    let mut sel: Vec<usize> = table.selected().collect();
    if sel.is_empty() {
        return;
    }
    sel.sort_unstable();
    let mut out = String::new();
    for pos in sel {
        if let Some(r) = order.get(pos).and_then(|ix| cx.row(*ix)) {
            let _ = writeln!(
                out,
                "{:0w$X}\t{}",
                r.addr,
                escape_text(&r.text, usize::MAX),
                w = va_digits(cx.bits)
            );
        }
    }
    ctx.copy_text(out);
}

fn context_menu(
    ui: &Ui,
    cx: &StrCtx<'_>,
    order: &[StrIx],
    win: &mut StringsWindow,
) -> Option<StringsAction> {
    let menu = win.menu.as_mut()?;
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (row, pos) = (menu.row, menu.pos);
    let r = cx.row(StrIx(row))?;
    let (addr, len, text) = (r.addr, r.len, r.text.clone());
    let loc = cx.loc;
    let bits = cx.bits;
    let mut action = None;
    let mut copy: Option<String> = None;
    let mut copy_rows = false;
    let shown = egui::Popup::new(
        egui::Id::new(("vect_strings_menu", row)),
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
        if item(ui, loc.t(Key::StringsCopyAddr), "") {
            copy = Some(crate::shell::format_va(addr, bits));
        }
        if item(ui, loc.t(Key::StringsCopyText), "") {
            copy = Some(text.clone());
        }
        if item(ui, loc.t(Key::StringsCopyRows), "Ctrl+C") {
            copy_rows = true;
        }
    });
    if let Some(text) = copy {
        ui.ctx().copy_text(text);
    }
    if copy_rows {
        copy_selection(ui.ctx(), cx, order, &win.table);
    }
    if shown.is_none() || action.is_some() {
        win.menu = None;
    }
    action
}
