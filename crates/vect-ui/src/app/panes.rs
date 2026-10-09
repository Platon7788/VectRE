//! Плитки рабочей области: поведение `egui_tiles`, панель графа, сохранение раскладки.

use std::path::Path;
use std::time::Instant;

use egui::{
    Align2, Color32, CornerRadius, FontId, Frame, Label, Margin, RichText, Sense, Stroke, Ui,
    WidgetText,
};
use egui_tiles::{Behavior, SimplificationOptions, TileId, UiResponse};

use super::{App, PaneBehavior, TILES_SAVE_DEBOUNCE};
use crate::i18n::{Key, Locale};
use crate::listing_source::{DocSource, XrefCache};
use crate::theme::{chrome_bg, danger, hair, ink, muted};
use crate::tiles::{self, Pane};
use crate::view::{LoadState, ViewState};
use crate::vtable::GraphKey;

impl App {
    pub(super) fn snapshot_tiles(&mut self) {
        match tiles::to_json(&self.tiles) {
            Ok(json) => {
                self.settings.tiles.layout = json;
                self.persisted_tiles = self.tiles.clone();
                self.tiles_dirty_at = None;
            }
            Err(e) => tracing::warn!("cannot serialize workspace tiles: {e}"),
        }
    }

    pub(super) fn note_tiles_change(&mut self, ui: &Ui) {
        if self.tiles == self.persisted_tiles {
            return;
        }
        if self.tiles_dirty_at.is_none() {
            self.tiles_dirty_at = Some(Instant::now());
        }
        let released = ui.input(|i| i.pointer.any_released());
        let due = self.tiles_dirty_at.is_some_and(|t| t.elapsed() >= TILES_SAVE_DEBOUNCE);
        if released || due {
            self.save_settings();
        }
    }
}

impl Behavior<Pane> for PaneBehavior<'_> {
    fn simplification_options(&self) -> SimplificationOptions {
        // Default already has `all_panes_must_have_tabs: false`. Keep it
        // explicit so a lone Listing is never wrapped in a tab bar.
        SimplificationOptions {
            all_panes_must_have_tabs: false,
            prune_single_child_tabs: true,
            ..SimplificationOptions::default()
        }
    }

    fn tab_bar_height(&self, _style: &egui::Style) -> f32 {
        if self.show_pane_header { 24.0 } else { 0.0 }
    }

    fn is_tile_draggable(&self, _tiles: &egui_tiles::Tiles<Pane>, _tile_id: TileId) -> bool {
        self.show_pane_header
    }

    fn tab_title_for_pane(&mut self, pane: &Pane) -> WidgetText {
        self.locale
            .t(match pane {
                Pane::Listing => Key::PaneListing,
                Pane::Graph => Key::PaneGraph,
                Pane::C => Key::PaneC,
                Pane::Hex => Key::PaneHex,
            })
            .into()
    }

    fn pane_ui(&mut self, ui: &mut Ui, _tile_id: TileId, pane: &mut Pane) -> UiResponse {
        let drag = if self.show_pane_header {
            let title = self.locale.t(match *pane {
                Pane::Listing => Key::PaneListing,
                Pane::Graph => Key::PaneGraph,
                Pane::C => Key::PaneC,
                Pane::Hex => Key::PaneHex,
            });
            pane_drag_header(ui, title)
        } else {
            UiResponse::None
        };
        match *pane {
            // RV-H H7: C и Hex — инструментальные окна (`show_c` / `show_hex`); в
            // док их не вставляет ничто, а раскладка с ними мигрирует при
            // загрузке (`tiles::load`). Здесь — только подпись.
            Pane::C | Pane::Hex => {
                let key = if *pane == Pane::C { Key::PaneC } else { Key::PaneHex };
                ui.label(RichText::new(self.locale.t(key)).color(muted()));
            }
            Pane::Listing => {
                Frame::new().inner_margin(Margin::symmetric(0, 0)).show(ui, |ui| {
                    match (self.image_id, self.doc, self.listing.as_deref_mut()) {
                        (Some(image_id), Some(doc), Some(state)) => {
                            let empty = XrefCache::new();
                            let src = DocSource {
                                doc,
                                functions: self.functions,
                                names_version: self.view.names_version(image_id),
                                names: crate::listing_source::NameTips {
                                    mode: self.view.name_display(),
                                    loc: self.locale,
                                    bits: self.view.current_image().map_or(0, |i| i.bits),
                                },
                                progress: self.progress,
                                xrefs: self.xrefs.unwrap_or(&empty),
                                data_names: self.data_names,
                                agent_marks: self.agent_marks,
                                lane: self.lane,
                            };
                            self.listing_out = Some(crate::listing_pane::show(
                                ui,
                                image_id,
                                self.va_bits,
                                &src,
                                state,
                            ));
                        }
                        _ => {
                            let key = if self.analysis_open {
                                Key::StateComputing
                            } else {
                                Key::SampleLockedHint
                            };
                            ui.label(RichText::new(self.locale.t(key)).color(muted()));
                        }
                    }
                });
            }
            Pane::Graph => {
                Frame::new().inner_margin(Margin::symmetric(10, 8)).show(ui, |ui| {
                    cfg_graph_pane(
                        ui,
                        self.view,
                        self.locale,
                        &mut self.click_graph,
                        self.analysis_open,
                        self.cfg_graph.as_deref_mut(),
                        self.cfg_config.as_deref_mut(),
                        self.cfg_graph_cache.as_deref_mut(),
                    )
                });
            }
        }
        drag
    }

    fn gap_width(&self, _style: &egui::Style) -> f32 {
        2.0
    }

    fn is_tab_closable(&self, _tiles: &egui_tiles::Tiles<Pane>, _tile_id: TileId) -> bool {
        // Built-in analysis panes — no tab close ×.
        false
    }
}

/// Drag handle for egui_tiles docking. Grab the title strip to tear off / retile.
fn pane_drag_header(ui: &mut Ui, title: &str) -> UiResponse {
    let height = 28.0;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::click_and_drag());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, chrome_bg());
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));
    // Grip: two short vertical ticks (readable, not a checkbox-like glyph).
    let gx = rect.left() + 12.0;
    let cy = rect.center().y;
    let grip = Stroke::new(1.5, muted());
    painter.line_segment([egui::pos2(gx, cy - 5.0), egui::pos2(gx, cy + 5.0)], grip);
    painter.line_segment([egui::pos2(gx + 4.0, cy - 5.0), egui::pos2(gx + 4.0, cy + 5.0)], grip);
    painter.text(
        egui::pos2(rect.left() + 24.0, rect.center().y),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(12.0),
        ink(),
    );
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
    }
    if response.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
    }
    if response.drag_started() { UiResponse::DragStarted } else { UiResponse::None }
}

/// Панель CFG на `egui-graph`: тулбар с чекбоксами (миникарта / пульс
/// / T·F / направление / рёбра / статистика) + сам граф. Раскладка
/// Sugiyama + ортогональный роутинг рёбер, LOD, миникарта. Клик по
/// строке блока — переход листинга (внешний `listing_goto` через
/// `click_graph`). `state`/`config` — свои у образа (см. `ImageTables`).
#[allow(clippy::too_many_arguments)] // panel wiring: state + config + cache split across ImageTables
pub(super) fn cfg_graph_pane(
    ui: &mut Ui,
    view: &ViewState,
    loc: Locale,
    click: &mut Option<u64>,
    analysis_open: bool,
    state: Option<&mut egui_graph::GraphState>,
    config: Option<&mut egui_graph::GraphConfig>,
    cache: Option<&mut Option<(GraphKey, egui_graph::Graph<u64>)>>,
) {
    match view.current_snapshot() {
        None if !analysis_open => {
            ui.label(RichText::new(loc.t(Key::SampleLockedHint)).color(muted()));
        }
        None | Some(LoadState::Loading) => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(muted()));
        }
        // Light-снимок автоанализа — без CFG для показа; ждём полный.
        Some(LoadState::Ready(snap)) if snap.light => {
            ui.label(RichText::new(loc.t(Key::StateComputing)).color(muted()));
        }
        Some(LoadState::Failed(err)) => {
            ui.label(RichText::new(err).color(danger()));
        }
        Some(LoadState::Ready(snap)) if snap.cfg.is_empty() => {
            ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
        }
        Some(LoadState::Ready(snap)) => {
            let (Some(state), Some(config), Some(cache)) = (state, config, cache) else {
                ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                return;
            };
            // Ключ кэша ([`GraphKey`]) — entry-блок функции и содержимое
            // снимка. Раньше `Graph::new()` строился каждый кадр,
            // `ensure_layout` делал полный re-layout, `fit_on_change`
            // затирал камеру пользователя. Теперь граф пересобирается при
            // смене функции (и тогда `fit_all()` ровно один раз) или её
            // снимка: light → full (токены в теле узлов), перепечатка с
            // новыми именами (RV-H H3) — камера пользователя остаётся.
            let Some(entry) = snap.cfg.iter().find(|b| Some(b.id) == snap.cfg_entry) else {
                ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                return;
            };
            let key = GraphKey::new(entry.start, (snap.light, snap.names_version, snap.seq));
            if cache.as_ref().map(|(k, _)| *k) != Some(key) {
                let bits = view.current_image().map_or(64, |img| img.bits);
                let g = crate::graph::cfg_graph(snap, bits);
                if g.node_count() == 0 {
                    ui.label(RichText::new(loc.t(Key::StateEmpty)).color(muted()));
                    return;
                }
                let same_function = cache.as_ref().is_some_and(|(k, _)| k.func == key.func);
                crate::graph::refresh_identity(
                    cache.as_ref().map(|(_, g)| g),
                    &g,
                    state,
                    same_function,
                );
                *cache = Some((key, g));
                if !same_function {
                    state.fit_all();
                }
            }
            let g = &cache.as_ref().expect("cache set above").1;
            let out = crate::graph::toolbar_ui(ui, loc, config);
            crate::graph::apply_toolbar(out, state);
            let theme = crate::graph::graph_theme();
            let events = egui_graph::graph_view(ui, egui::Id::new("cfg"), g, config, &theme, state);
            // Клик по строке блока — переход листинга по её адресу
            // (`data` = VA, кладётся в `line(addr)` при сборке body).
            // `NO_DATA` — строка без адреса (у наших строк его не бывает,
            // но мост так помечает метки/разделители): не переход.
            if let Some((_node, _line, addr)) = events.line_clicked
                && addr != egui_graph::body::NO_DATA
            {
                *click = Some(addr);
            }
            // Клик по узлу без попадания в конкретную строку — переход на
            // начало блока (payload узла = start).
            if let Some(id) = events.clicked
                && let Some(node) = g.node(id)
            {
                *click = Some(node.payload);
            }
        }
    }
}

/// Строка состояния внутри блока («поиск функций…», имя файла, ошибка,
/// «пусто»): одна строка с отступом от рамки, длинное — обрезается, не
/// переносится.
pub(super) fn pane_state_line(ui: &mut Ui, text: impl Into<String>, color: Color32) {
    Frame::NONE.inner_margin(Margin::symmetric(6, 4)).show(ui, |ui| {
        ui.add(Label::new(RichText::new(text).size(12.0).color(color)).truncate());
    });
}

/// Что показать в блоке Функций, пока список ищется: worker шлёт детали
/// вида `D:\…\lua-x64-O2.exe` — от пути остаётся имя файла; прочие детали
/// («12 functions», «autoanalyze 0 / 3») — как есть.
pub(super) fn loading_line(detail: &str) -> &str {
    let path = Path::new(detail);
    let looks_like_path = path.is_absolute()
        || detail.contains('\\')
        || (detail.contains('/') && path.extension().is_some());
    if looks_like_path && let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        return name;
    }
    detail
}
