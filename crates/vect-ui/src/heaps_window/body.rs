//! Тело окна «Кучи»: состояние обхода, строка итогов, фильтры, дерево куч,
//! таблица блоков и блок под ней.

use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::virtual_table_with;
use rdex::facts::DumpHeaps;

use super::blocks::{BlockCtx, BlockIx, StateFilter, columns};
use super::tree::{HeapNode, TreeCtx};
use super::{CensusData, HeapsAction, HeapsData, HeapsFrame, HeapsReply, HeapsWindow};
use crate::i18n::{Key, Locale};
use crate::notice::Surface;
use crate::theme::{danger, muted, warn};

/// Высота блока под таблицей.
const DETAIL_H: f32 = 178.0;

fn line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

/// Мегабайты с одним знаком.
pub(super) fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

pub(super) fn body(
    ui: &mut Ui,
    fr: &HeapsFrame<'_>,
    win: &mut HeapsWindow,
    actions: &mut Vec<HeapsAction>,
) {
    let loc = fr.loc;
    let heaps = match &win.data {
        HeapsData::Idle => {
            actions.push(HeapsAction::Walk);
            return;
        }
        HeapsData::Walking { since, .. } => {
            let secs = format!("{:.1}", since.elapsed().as_secs_f32());
            ui.horizontal(|ui| {
                ui.spinner();
                line(ui, &loc.t(Key::HeapsWalking).replace("{secs}", &secs), muted());
                if ui.button(loc.t(Key::HeapsCancel)).clicked() {
                    actions.push(HeapsAction::StopWalk);
                }
            });
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            return;
        }
        HeapsData::Done(HeapsReply::NotADump) => {
            line(ui, loc.t(Key::HeapsNotADump), muted());
            return;
        }
        HeapsData::Done(HeapsReply::Cancelled) => {
            retry(ui, loc, loc.t(Key::HeapsCancelled).to_owned(), muted(), actions);
            return;
        }
        HeapsData::Done(HeapsReply::Failed(err)) => {
            retry(ui, loc, loc.t(Key::HeapsFailed).replace("{err}", err), danger(), actions);
            return;
        }
        HeapsData::Done(HeapsReply::Walked(heaps, _)) => Arc::clone(heaps),
    };
    header(ui, loc, win, &heaps, actions);
    if let Some(addr) = win.focus.take()
        && !win.focus_block(&heaps, addr)
    {
        tracing::debug!(addr, "heaps window: focus address is in no block");
    }
    win.tree.ensure(&heaps);
    if win.heap.is_none() {
        // Первая куча с блоками — сразу в таблице.
        win.heap = heaps.heaps.iter().position(|h| !h.blocks.is_empty()).map(|i| i as u32);
    }
    ui.separator();
    let avail = ui.available_size();
    let left_w = (avail.x * 0.36).clamp(240.0, 460.0);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, avail.y),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_size(egui::vec2(left_w, avail.y));
                tree_pane(ui, loc, win, &heaps, actions);
            },
        );
        ui.separator();
        let right_w = ui.available_width();
        ui.allocate_ui_with_layout(
            egui::vec2(right_w, avail.y),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_size(egui::vec2(right_w, avail.y));
                blocks_pane(ui, fr, win, &heaps, actions);
            },
        );
    });
}

fn retry(
    ui: &mut Ui,
    loc: Locale,
    text: String,
    color: egui::Color32,
    actions: &mut Vec<HeapsAction>,
) {
    ui.horizontal(|ui| {
        line(ui, &text, color);
        if ui.button(loc.t(Key::HeapsRetry)).clicked() {
            actions.push(HeapsAction::Walk);
        }
    });
}

/// Строка итогов: куч, блоков, занято/свободно, отказы (ответ частичный),
/// заметки, время обхода; справа — перепись объектов.
fn header(
    ui: &mut Ui,
    loc: Locale,
    win: &mut HeapsWindow,
    heaps: &Arc<DumpHeaps>,
    actions: &mut Vec<HeapsAction>,
) {
    let t = win.totals(heaps);
    let took = match &win.data {
        HeapsData::Done(HeapsReply::Walked(_, d)) => Some(d.as_millis()),
        _ => None,
    };
    ui.horizontal_wrapped(|ui| {
        let totals = loc
            .t(Key::HeapsTotals)
            .replace("{heaps}", &t.heaps.to_string())
            .replace("{blocks}", &t.blocks.to_string())
            .replace("{busy}", &mb(t.busy_bytes))
            .replace("{free}", &mb(t.free_bytes));
        ui.label(RichText::new(totals).strong());
        if t.refusals > 0 {
            line(ui, "·", muted());
            line(ui, &loc.t(Key::HeapsRefusalsN).replace("{n}", &t.refusals.to_string()), warn());
        }
        if t.notes > 0 {
            line(ui, "·", muted());
            line(ui, &loc.t(Key::HeapsNotesN).replace("{n}", &t.notes.to_string()), muted());
        }
        if let Some(ms) = took {
            line(ui, "·", muted());
            line(ui, &loc.t(Key::HeapsWalkTook).replace("{ms}", &ms.to_string()), muted());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            census_status(ui, loc, &win.census, actions);
        });
    });
}

fn census_status(ui: &mut Ui, loc: Locale, census: &CensusData, actions: &mut Vec<HeapsAction>) {
    match census {
        CensusData::Running { since, .. } => {
            if ui.small_button(loc.t(Key::HeapsCancel)).clicked() {
                actions.push(HeapsAction::StopCensus);
            }
            let secs = format!("{:.0}", since.elapsed().as_secs_f32());
            line(ui, &loc.t(Key::HeapsCensusRunning).replace("{secs}", &secs), muted());
            ui.spinner();
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        }
        CensusData::Ready(c, took) => {
            let text = loc
                .t(Key::HeapsCensusReady)
                .replace("{n}", &c.objects.len().to_string())
                .replace("{refusals}", &c.refusals.len().to_string())
                .replace("{secs}", &format!("{:.1}", took.as_secs_f32()));
            line(ui, &text, muted());
        }
        other => {
            if ui
                .small_button(loc.t(Key::HeapsCensusRun))
                .on_hover_text(loc.t(Key::HeapsCensusTip))
                .clicked()
            {
                actions.push(HeapsAction::Census);
            }
            match other {
                CensusData::Failed(err) => {
                    line(ui, &loc.t(Key::HeapsCensusFailed).replace("{err}", err), danger());
                }
                CensusData::Cancelled => line(ui, loc.t(Key::HeapsCensusStopped), muted()),
                _ => {}
            }
        }
    }
}

/// Дерево куч: клик по узлу кучи (или её ребёнку) выбирает кучу, Enter или
/// двойной клик — листинг на адрес узла.
fn tree_pane(
    ui: &mut Ui,
    loc: Locale,
    win: &mut HeapsWindow,
    heaps: &Arc<DumpHeaps>,
    actions: &mut Vec<HeapsAction>,
) {
    let cx = TreeCtx { heaps, loc };
    let cols = super::tree::columns(loc);
    let cfg = crate::vtable::tree_config();
    let theme = crate::theme::table_theme();
    let events = egui_vtree::virtual_tree_with(
        ui,
        egui::Id::new("vect_heaps_tree"),
        &mut win.tree.arena,
        &cx,
        &cols,
        &cfg,
        theme,
        &mut win.tree.state,
    );
    crate::notice::tree_events(ui.ctx(), Surface::Heaps, &events);
    let node = |id| win.tree.arena.get(id).map(|n| *n.data());
    let picked = events.clicked.or(events.activated).or(events.double_clicked).and_then(node);
    let opened = events.double_clicked.or(events.activated).and_then(node);
    if let Some(h) = picked.and_then(HeapNode::heap) {
        win.select_heap(h);
    }
    if let Some(n) = opened
        && let Some(addr) = n.addr(heaps)
        && !matches!(n, HeapNode::Heap(_))
    {
        actions.push(HeapsAction::Listing(addr));
    }
}

/// Фильтры, таблица блоков выбранной кучи и блок под ней.
fn blocks_pane(
    ui: &mut Ui,
    fr: &HeapsFrame<'_>,
    win: &mut HeapsWindow,
    heaps: &Arc<DumpHeaps>,
    actions: &mut Vec<HeapsAction>,
) {
    let loc = fr.loc;
    let Some(hi) = win.heap.filter(|&h| (h as usize) < heaps.heaps.len()) else {
        line(ui, loc.t(Key::HeapsPickHeap), muted());
        return;
    };
    let heap = &heaps.heaps[hi as usize];
    let ctx = ui.ctx().clone();
    win.sync_order(heaps, move || ctx.request_repaint());
    if win.focus.is_none() && win.block.is_some() {
        // Порядок пришёл позже фокуса — выделить блок теперь.
        if win.table.selection_len() == 0 {
            win.reveal_block();
        }
    }
    let shown_len = win.shown.as_ref().map_or(0, |s| s.order.len());
    let target =
        crate::export::Target { image_id: fr.image_id, table: crate::export::Table::HeapBlocks };
    controls(ui, loc, win, shown_len, heap.blocks.len(), target);
    if heap.blocks.is_empty() {
        line(ui, loc.t(Key::HeapsNoBlocks), muted());
        return;
    }
    let Some(shown) = win.shown.as_ref().filter(|s| s.key.heap == hi) else {
        line(ui, loc.t(Key::HeapsSorting), muted());
        return;
    };
    let order = Arc::clone(&shown.order);
    let generation = shown.generation;
    let accepted = shown.key.sort;
    win.table.set_accepted_external_sort(accepted);
    win.table.set_prepared_interactions_ready(!win.sorting());
    let cx = BlockCtx { heap, bits: fr.bits, loc };
    let cols = columns(loc, fr.bits);
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    cfg.copy_to_clipboard = false;
    let theme = crate::theme::table_theme();
    let table_h = (ui.available_height() - DETAIL_H).max(80.0);
    let table_id = egui::Id::new(("vect_heaps_blocks", fr.image_id));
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
                theme,
                &mut win.table,
            )
        })
        .inner;
    crate::notice::table_events(ui.ctx(), Surface::Heaps, &events);
    let at = |pos: usize| order.get(pos).map(|b: &BlockIx| b.0);
    if let Some(b) = win.table.cursor().and_then(at) {
        win.block = Some(b);
    }
    if let Some(addr) = events
        .double_clicked
        .or(events.activated)
        .and_then(at)
        .and_then(|b| heap.blocks.get(b as usize))
        .map(|b| b.user_address.unwrap_or(b.address))
    {
        actions.push(HeapsAction::Listing(addr));
    }
    let focused = ui.memory(|m| m.has_focus(table_id));
    if focused && !win.sorting() && egui_mods_core::input::take_copy_request(ui) {
        super::detail::copy_rows(ui.ctx(), &cx, &order, win);
    }
    ui.separator();
    super::detail::detail(ui, fr, win, heap, actions, &cx, &order);
}

/// Поле фильтра со счётом «N из M», состояние, размер, CRT debug.
fn controls(
    ui: &mut Ui,
    loc: Locale,
    win: &mut HeapsWindow,
    shown: usize,
    total: usize,
    target: crate::export::Target,
) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // UI-6: все блоки кучи под фильтром — в файл.
            crate::export::ui::button(ui, loc, target);
            ui.checkbox(&mut win.filter.crt_only, loc.t(Key::HeapsCrtOnly))
                .on_hover_text(loc.t(Key::HeapsCrtOnlyTip));
            ui.add(
                egui::DragValue::new(&mut win.filter.min_size)
                    .range(0..=u64::from(u32::MAX))
                    .hexadecimal(1, false, true),
            )
            .on_hover_text(loc.t(Key::HeapsMinSizeTip));
            line(ui, loc.t(Key::HeapsMinSize), muted());
            egui::ComboBox::from_id_salt("vect_heaps_state")
                .selected_text(win.filter.state.label(loc))
                .show_ui(ui, |ui| {
                    for s in StateFilter::ALL {
                        ui.selectable_value(&mut win.filter.state, s, s.label(loc));
                    }
                });
            line(ui, loc.t(Key::HeapsFilterState), muted());
            let active = win.filter != super::BlockFilter::default();
            crate::vtable::filter_bar_counted(
                ui,
                loc,
                loc.t(Key::HeapsFilterHint),
                &mut win.filter.text,
                active,
                shown,
                total,
            );
        });
    });
}
