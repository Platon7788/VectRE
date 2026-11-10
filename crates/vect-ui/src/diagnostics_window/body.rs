//! Тело окна диагностик: состояние, фильтр, дерево, строка состояния, копирование, меню.

use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::CopyLimits;
use egui_vtree::{TreeArena, TreeState, virtual_tree_with};
use vect_db::DiagLevel;

use super::tree::{DiagCtx, DiagRow, columns, level_label};
use super::{DiagnosticsFrame, DiagnosticsWindow, Menu};
use crate::i18n::{Key, Locale};
use crate::theme::{danger, muted};

fn state_line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

pub(super) fn body(ui: &mut Ui, fr: &DiagnosticsFrame<'_>, win: &mut DiagnosticsWindow) {
    let loc = fr.loc;
    super::regions::section(ui, fr, win);
    let groups = match fr.groups {
        Some(Ok(groups)) => Arc::clone(groups),
        Some(Err(err)) => {
            state_line(ui, err, danger());
            return;
        }
        None => {
            state_line(ui, loc.t(Key::DiagLoading), muted());
            return;
        }
    };
    if groups.is_empty() {
        state_line(ui, loc.t(Key::DiagEmpty), muted());
        return;
    }
    win.ensure(&groups, loc);
    let cx = DiagCtx { groups: &groups, loc };
    let shown = win.shown_groups(&cx);
    let target =
        crate::export::Target { image_id: fr.image_id, table: crate::export::Table::Diagnostics };
    controls(ui, loc, win, shown, groups.len(), target);
    // Флажок уровня сменил состав — дерево этого кадра.
    win.ensure(&groups, loc);
    win.tree.set_filter(win.filter.text.trim());

    let status_h = ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y;
    let tree_h = (ui.available_height() - status_h).max(0.0);
    let tree_id = egui::Id::unique(("vect_diagnostics_tree", fr.image_id));
    let cols = columns(loc);
    let mut cfg = crate::vtable::tree_config();
    cfg.selection = egui_vtable::Selection::Multi;
    // Ctrl+C — строки диагностик как есть, не колонки (ниже).
    cfg.copy_to_clipboard = false;
    let theme = crate::theme::table_theme();
    let events = ui
        .allocate_ui(egui::vec2(ui.available_width(), tree_h), |ui| {
            ui.set_min_height(tree_h);
            virtual_tree_with(ui, tree_id, &mut win.arena, &cx, &cols, &cfg, theme, &mut win.tree)
        })
        .inner;
    crate::notice::tree_events(ui.ctx(), crate::notice::Surface::Diagnostics, &events);
    let counts = vect_db::diagnostic_counts(&groups);
    let status = loc
        .t(Key::DiagStatus)
        .replace("{lines}", &counts.total().to_string())
        .replace("{groups}", &counts.groups.to_string());
    state_line(ui, &status, muted());

    // `Enter` на группе — раскрыть/свернуть (двойной клик дерево делает само).
    if let Some(id) = events.activated
        && win.arena.get(id).is_some_and(|n| !n.children().is_empty())
    {
        let _ = win.arena.toggle_expand(id);
    }
    if let Some((id, at)) = events.context
        && let Some(row) = win.arena.get(id).map(|n| *n.data())
    {
        if !win.tree.is_selected(id) {
            win.tree.select(id);
        }
        win.menu = Some(Menu { node: id, row, pos: at, fresh: true });
    }
    let focused = ui.memory(|m| m.has_focus(tree_id));
    if focused && win.tree.has_selection() && egui_mods_core::input::take_copy_request(ui) {
        copy_selection(ui.ctx(), &cx, &win.arena, &win.tree, &cols);
    }
    context_menu(ui, &cx, win, &cols, target);
}

/// Поле фильтра (со счётом групп «N из M»), флажки уровней, «раскрыть
/// все» / «свернуть все».
fn controls(
    ui: &mut Ui,
    loc: Locale,
    win: &mut DiagnosticsWindow,
    shown: usize,
    total: usize,
    target: crate::export::Target,
) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // UI-6: все строки всех групп под фильтром — в файл.
            crate::export::ui::button(ui, loc, target);
            if ui.button(loc.t(Key::DiagCollapseAll)).clicked() {
                let _ = win.arena.collapse_all();
            }
            if ui.button(loc.t(Key::DiagExpandAll)).clicked() {
                let _ = win.arena.expand_all();
            }
            for level in DiagLevel::ALL.into_iter().rev() {
                let label = level_label(level, loc);
                let mut shown = !win.filter.hidden.contains(&level);
                if ui
                    .toggle_value(&mut shown, label)
                    .on_hover_text(loc.t(Key::DiagLevelTip).replace("{level}", label))
                    .changed()
                {
                    if shown {
                        win.filter.hidden.retain(|l| *l != level);
                    } else {
                        win.filter.hidden.push(level);
                    }
                }
            }
            crate::vtable::filter_bar_counted(
                ui,
                loc,
                loc.t(Key::StringsFilterHint),
                &mut win.filter.text,
                shown,
                total,
            );
        });
    });
}

/// Выделенные узлы в порядке показа: группа — все её строки.
fn copy_selection(
    ctx: &egui::Context,
    cx: &DiagCtx<'_>,
    arena: &TreeArena<DiagRow>,
    tree: &TreeState,
    cols: &[egui_vtable::ColumnDef],
) {
    let picked: Vec<DiagRow> = tree
        .filtered_preorder_with(arena, cx, cols)
        .filter(|id| tree.is_selected(*id))
        .filter_map(|id| arena.get(id).map(|n| *n.data()))
        .collect();
    copy_rows(ctx, cx, &picked);
}

/// UI-4: строки диагностик как есть, строка на строку, с пределом
/// `CopyLimits` крейта; вошло не всё — начало и уведомление «N из M».
fn copy_rows(ctx: &egui::Context, cx: &DiagCtx<'_>, picked: &[DiagRow]) {
    let total = picked.iter().map(|r| cx.copy_lines(*r).len()).sum();
    let lines = picked.iter().flat_map(|r| cx.copy_lines(*r).iter());
    crate::vtable::copy::bounded(CopyLimits::default(), total, 1, None, lines, |l, _, out| {
        out.push_str(l);
    })
    .publish(ctx, crate::notice::Surface::Diagnostics);
}

fn context_menu(
    ui: &Ui,
    cx: &DiagCtx<'_>,
    win: &mut DiagnosticsWindow,
    cols: &[egui_vtable::ColumnDef],
    target: crate::export::Target,
) {
    let Some(menu) = win.menu.as_mut() else { return };
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (node, row, pos) = (menu.node, menu.row, menu.pos);
    let loc = cx.loc;
    let mut toggle = false;
    let mut copy_row = false;
    let mut copy_sel = false;
    let mut exported = false;
    let multi = win.arena.get(node).is_some_and(|n| !n.children().is_empty());
    let shown = egui::Popup::new(
        egui::Id::unique(("vect_diagnostics_menu", row.group, row.line)),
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
        if multi
            && ui.add(egui::Button::new(loc.t(Key::DiagToggle)).shortcut_text("Enter")).clicked()
        {
            toggle = true;
        }
        let copy_key = if row.line.is_none() { Key::DiagCopyGroup } else { Key::DiagCopyLine };
        if ui.button(loc.t(copy_key)).clicked() {
            copy_row = true;
        }
        if ui
            .add(egui::Button::new(loc.t(Key::DiagCopySelection)).shortcut_text("Ctrl+C"))
            .clicked()
        {
            copy_sel = true;
        }
        // UI-6: вся таблица — в файл.
        ui.separator();
        exported = crate::export::ui::menu_item(ui, loc, target);
    });
    if toggle {
        let _ = win.arena.toggle_expand(node);
    }
    if copy_row {
        copy_rows(ui.ctx(), cx, &[row]);
    }
    if copy_sel {
        copy_selection(ui.ctx(), cx, &win.arena, &win.tree, cols);
    }
    if shown.is_none() || toggle || copy_row || copy_sel || exported {
        win.menu = None;
    }
}
