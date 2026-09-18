//! Floating Imports / Exports / Local Types panes — IDA-like virtual tables.

use std::collections::HashSet;

use egui::{Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use egui_material_icons::icons::{ICON_DATA_OBJECT, ICON_FOLDER, ICON_INPUT, ICON_OUTPUT};

use crate::i18n::{Key, Locale};
use crate::theme::{danger, ink, ink_dim, muted, warn};
use crate::view::{ExportRow, ImportRow, LoadState, TypeRow};
use crate::vtable::{
    ImportVis, SortSpec, filter_bar_counted, filter_sort_exports, filter_sort_types,
    flatten_imports, sort_header,
};

pub(crate) fn fmt_va(addr: u64, bits: u32) -> String {
    if bits <= 32 { format!("{addr:08X}") } else { format!("{addr:016X}") }
}

pub(crate) fn fmt_size(size: u32) -> String {
    format!("{size:08X}")
}

/// Outcome of one Imports table pass.
#[derive(Default)]
pub(crate) struct ImportsOut {
    pub jump: Option<u64>,
    pub toggle_lib: Option<String>,
    pub selected: Option<u64>,
}

// Долг cleanup 2026-09-18: параметры панели надо свернуть в структуру
// (locale/bits/selected повторяются в imports_pane и exports_pane),
// это отдельная правка.
#[allow(clippy::too_many_arguments)]
pub(crate) fn imports_pane(
    ui: &mut Ui,
    locale: Locale,
    bits: u32,
    analysis_open: bool,
    state: Option<&LoadState<Vec<ImportRow>>>,
    filter: &mut String,
    sort: &mut SortSpec,
    collapsed: &HashSet<String>,
    selected: Option<u64>,
) -> ImportsOut {
    let mut out = ImportsOut::default();
    match state {
        None if !analysis_open => {
            ui.label(RichText::new(locale.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(locale.t(Key::ImportsLoading)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(rows)) => {
            let (vis, shown) = flatten_imports(rows, filter, *sort, collapsed);
            let total = rows.len();
            if rows.is_empty() {
                ui.label(RichText::new(locale.t(Key::ImportsEmpty)).color(muted()));
            } else {
                let jump_hint = locale.t(Key::ImportsJumpHint);
                crate::vtable::table_style(ui);
                TableBuilder::new(ui)
                    .id_salt("imports_vtable")
                    .striped(false)
                    .resizable(true)
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::auto().at_least(168.0).clip(true).resizable(true))
                    .column(Column::auto().at_least(72.0).resizable(true))
                    .column(Column::remainder().at_least(120.0).clip(true).resizable(true))
                    .column(Column::auto().at_least(88.0).clip(true).resizable(true))
                    .header(crate::vtable::HEADER_H, |mut header| {
                        header.col(|ui| sort_header(ui, locale.t(Key::ColAddr), sort, 0));
                        header.col(|ui| sort_header(ui, locale.t(Key::ColOrdinal), sort, 1));
                        header.col(|ui| sort_header(ui, locale.t(Key::ColName), sort, 2));
                        header.col(|ui| sort_header(ui, locale.t(Key::ColLibrary), sort, 3));
                    })
                    .body(|body| {
                        body.rows(crate::vtable::ROW_H, vis.len(), |mut row| {
                            match &vis[row.index()] {
                                ImportVis::Group { library, count } => {
                                    row.set_selected(false);
                                    let label = format!("{library}  ({count})");
                                    row.col(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(
                                            RichText::new(ICON_FOLDER.codepoint)
                                                .font(egui::FontId::new(
                                                    13.0,
                                                    ICON_FOLDER.font_family(),
                                                ))
                                                .color(warn()),
                                        );
                                        ui.label(
                                            RichText::new(label).size(11.5).color(ink()).strong(),
                                        );
                                    });
                                    row.col(|_ui| {});
                                    row.col(|_ui| {});
                                    row.col(|_ui| {});
                                    if row.response().clicked() {
                                        out.toggle_lib = Some(library.clone());
                                    }
                                }
                                ImportVis::Item(idx) => {
                                    let item = &rows[*idx];
                                    let on = selected == Some(item.iat_addr);
                                    row.set_selected(on);
                                    let name_c = if on { ink() } else { ink_dim() };
                                    let addr_c = if on { warn() } else { muted() };
                                    row.col(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(
                                            RichText::new(ICON_INPUT.codepoint)
                                                .font(egui::FontId::new(
                                                    13.0,
                                                    ICON_INPUT.font_family(),
                                                ))
                                                .color(if on { ink() } else { muted() }),
                                        );
                                        ui.label(
                                            RichText::new(fmt_va(item.iat_addr, bits))
                                                .monospace()
                                                .size(11.5)
                                                .color(addr_c),
                                        );
                                    });
                                    row.col(|ui| {
                                        let t =
                                            item.ordinal.map(|o| o.to_string()).unwrap_or_default();
                                        ui.label(
                                            RichText::new(t).monospace().size(11.5).color(muted()),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(&item.name)
                                                .monospace()
                                                .size(11.5)
                                                .color(name_c),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(&item.library)
                                                .monospace()
                                                .size(11.5)
                                                .color(muted()),
                                        );
                                    });
                                    let resp = row.response();
                                    resp.clone().on_hover_text(jump_hint);
                                    if resp.clicked() || resp.double_clicked() {
                                        out.selected = Some(item.iat_addr);
                                        out.jump = Some(item.iat_addr);
                                    }
                                }
                            }
                        });
                    });
            }
            ui.add_space(4.0);
            filter_bar_counted(ui, locale.t(Key::TableFilterHint), filter, shown, total);
        }
    }
    out
}

#[derive(Default)]
pub(crate) struct ExportsOut {
    pub jump: Option<u64>,
    pub selected: Option<u64>,
}

// Долг cleanup 2026-09-18: см. imports_pane.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exports_pane(
    ui: &mut Ui,
    locale: Locale,
    bits: u32,
    analysis_open: bool,
    state: Option<&LoadState<Vec<ExportRow>>>,
    filter: &mut String,
    sort: &mut SortSpec,
    selected: Option<u64>,
) -> ExportsOut {
    let mut out = ExportsOut::default();
    match state {
        None if !analysis_open => {
            ui.label(RichText::new(locale.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(locale.t(Key::ExportsLoading)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(rows)) => {
            let idxs = filter_sort_exports(rows, filter, *sort);
            let shown = idxs.len();
            let total = rows.len();
            if rows.is_empty() {
                ui.label(RichText::new(locale.t(Key::ExportsEmpty)).color(muted()));
            } else if idxs.is_empty() {
                ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
            } else {
                let jump_hint = locale.t(Key::ExportsJumpHint);
                let main_entry = locale.t(Key::MainEntry);
                crate::vtable::table_style(ui);
                TableBuilder::new(ui)
                    .id_salt("exports_vtable")
                    .striped(false)
                    .resizable(true)
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::remainder().at_least(120.0).clip(true).resizable(true))
                    .column(Column::auto().at_least(148.0).clip(true).resizable(true))
                    .column(Column::auto().at_least(96.0).resizable(true))
                    .header(crate::vtable::HEADER_H, |mut header| {
                        header.col(|ui| sort_header(ui, locale.t(Key::ColName), sort, 0));
                        header.col(|ui| sort_header(ui, locale.t(Key::ColAddr), sort, 1));
                        header.col(|ui| sort_header(ui, locale.t(Key::ColOrdinal), sort, 2));
                    })
                    .body(|body| {
                        body.rows(crate::vtable::ROW_H, idxs.len(), |mut row| {
                            let item = &rows[idxs[row.index()]];
                            let on = selected == Some(item.addr);
                            row.set_selected(on);
                            let name_c = if on { ink() } else { ink_dim() };
                            let addr_c = if on { warn() } else { muted() };
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(ICON_OUTPUT.codepoint)
                                        .font(egui::FontId::new(13.0, ICON_OUTPUT.font_family()))
                                        .color(if on { ink() } else { muted() }),
                                );
                                ui.label(
                                    RichText::new(&item.name).monospace().size(11.5).color(name_c),
                                );
                            });
                            row.col(|ui| {
                                ui.label(
                                    RichText::new(fmt_va(item.addr, bits))
                                        .monospace()
                                        .size(11.5)
                                        .color(addr_c),
                                );
                            });
                            row.col(|ui| {
                                let t = if item.is_entry {
                                    main_entry.to_owned()
                                } else {
                                    item.ordinal.to_string()
                                };
                                ui.label(RichText::new(t).monospace().size(11.5).color(muted()));
                            });
                            let resp = row.response();
                            resp.clone().on_hover_text(jump_hint);
                            if resp.clicked() || resp.double_clicked() {
                                out.selected = Some(item.addr);
                                out.jump = Some(item.addr);
                            }
                        });
                    });
            }
            ui.add_space(4.0);
            filter_bar_counted(ui, locale.t(Key::TableFilterHint), filter, shown, total);
        }
    }
    out
}

#[derive(Default)]
pub(crate) struct TypesOut {
    pub selected: Option<u32>,
}

pub(crate) fn types_pane(
    ui: &mut Ui,
    locale: Locale,
    analysis_open: bool,
    state: Option<&LoadState<Vec<TypeRow>>>,
    filter: &mut String,
    sort: &mut SortSpec,
    selected: Option<u32>,
) -> TypesOut {
    let mut out = TypesOut::default();
    match state {
        None if !analysis_open => {
            ui.label(RichText::new(locale.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(locale.t(Key::TypesLoading)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(rows)) => {
            let idxs = filter_sort_types(rows, filter, *sort);
            let shown = idxs.len();
            let total = rows.len();
            if rows.is_empty() {
                ui.label(RichText::new(locale.t(Key::TypesEmpty)).color(muted()));
            } else {
                let selected = selected.or_else(|| idxs.first().map(|&i| rows[i].id));
                if selected.is_some() && out.selected.is_none() {
                    out.selected = selected;
                }
                let def = selected
                    .and_then(|id| rows.iter().find(|r| r.id == id).map(|r| r.definition.as_str()));
                let avail = ui.available_size();
                let filter_h = 28.0;
                let body_h = (avail.y - filter_h).max(80.0);
                let left_w = (avail.x * 0.38).clamp(160.0, avail.x * 0.55);
                ui.horizontal(|ui| {
                    ui.set_min_height(body_h);
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, body_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            if idxs.is_empty() {
                                ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
                                return;
                            }
                            crate::vtable::table_style(ui);
                            TableBuilder::new(ui)
                                .id_salt("types_vtable")
                                .striped(false)
                                .resizable(true)
                                .sense(Sense::click())
                                .cell_layout(Layout::left_to_right(Align::Center))
                                .column(Column::remainder().clip(true).resizable(true))
                                .column(Column::auto().at_least(72.0).resizable(true))
                                .header(crate::vtable::HEADER_H, |mut header| {
                                    header
                                        .col(|ui| sort_header(ui, locale.t(Key::ColName), sort, 0));
                                    header
                                        .col(|ui| sort_header(ui, locale.t(Key::ColSize), sort, 1));
                                })
                                .body(|body| {
                                    body.rows(crate::vtable::ROW_H, idxs.len(), |mut row| {
                                        let item = &rows[idxs[row.index()]];
                                        let on = selected == Some(item.id);
                                        row.set_selected(on);
                                        let name_c = if on { ink() } else { ink_dim() };
                                        let size_c = if on { warn() } else { muted() };
                                        row.col(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            ui.label(
                                                RichText::new(ICON_DATA_OBJECT.codepoint)
                                                    .font(egui::FontId::new(
                                                        13.0,
                                                        ICON_DATA_OBJECT.font_family(),
                                                    ))
                                                    .color(type_icon_color(on)),
                                            );
                                            ui.label(
                                                RichText::new(&item.name)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(name_c),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                RichText::new(fmt_size(item.size))
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(size_c),
                                            );
                                        });
                                        if row.response().clicked() {
                                            out.selected = Some(item.id);
                                        }
                                    });
                                });
                        },
                    );
                    ui.separator();
                    ui.allocate_ui_with_layout(
                        egui::vec2((avail.x - left_w - 8.0).max(120.0), body_h),
                        Layout::top_down(Align::Min),
                        |ui| match def {
                            Some(text) if !text.is_empty() => {
                                egui::ScrollArea::both()
                                    .auto_shrink([false, false])
                                    .id_salt("types_def")
                                    .show(ui, |ui| {
                                        for line in text.lines() {
                                            ui.label(
                                                RichText::new(line)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(ink_dim()),
                                            );
                                        }
                                    });
                            }
                            _ => {
                                ui.label(
                                    RichText::new(locale.t(Key::TypesDefEmpty)).color(muted()),
                                );
                            }
                        },
                    );
                });
            }
            ui.add_space(4.0);
            filter_bar_counted(ui, locale.t(Key::TableFilterHint), filter, shown, total);
        }
    }
    out
}

fn type_icon_color(on: bool) -> Color32 {
    if on { Color32::from_rgb(0x4D, 0xB6, 0xAC) } else { Color32::from_rgb(0x26, 0xA6, 0x9A) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn va_width_follows_bits() {
        assert_eq!(fmt_va(0x401000, 32), "00401000");
        assert_eq!(fmt_va(0x1_4000_1000, 64), "0000000140001000");
        assert_eq!(fmt_size(0x30), "00000030");
    }
}
