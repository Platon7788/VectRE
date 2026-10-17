//! Окно «Перекрёстки» (вынесено из `tool_windows.rs` в UI-3): Flow-граф
//! функции на `egui-graph`, его меню и отказы.

use egui::{RichText, Ui};
use egui_material_icons::icons::ICON_ALT_ROUTE;

use super::App;
use crate::i18n::Key;
use crate::theme::{danger, muted};
use crate::view::LoadState;
use crate::vtable::GraphKey;
use crate::windows::{WindowSpec, tool_window};

const XREFS_WINDOW: WindowSpec =
    WindowSpec::sized([120.0, 100.0], [520.0, 360.0], [320.0, 220.0], [900.0, 700.0])
        .escape_closes();

impl App {
    /// Окно Перекрёстки: Flow-граф на `egui-graph`. Центр — текущая
    /// функция, слева `xrefs_to` (кто её вызывает), справа `xrefs_from`
    /// (кого вызывает она). Клик по любому узлу — переход к функции
    /// (`select_function` + `focus_current_function`). Manual layout,
    /// направление LeftRight — читается по стрелкам «слева→в центр→справа».
    pub(super) fn show_xrefs(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        if !self.xrefs_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut clicked_addr: Option<u64> = None;
        // Состояние графа — на образ (как у CFG-панели).
        let image_id = self.view.current_tab();
        let current_row = self.view.current_row().cloned();
        let names_version = image_id.map_or(0, |id| self.view.names_version(id));
        let bits = self.va_bits();
        tool_window(
            super::window_layout::XREFS,
            locale.t(Key::XrefsHeader),
            ICON_ALT_ROUTE,
            &mut self.xrefs_open,
            XREFS_WINDOW,
            locale,
        )
        .show(&ctx, |ui| match self.view.current_snapshot() {
            None | Some(LoadState::Loading) => {
                ui.label(RichText::new(locale.t(Key::StateComputing)).color(muted()));
            }
            Some(LoadState::Failed(err)) => {
                ui.label(RichText::new(err).color(danger()));
            }
            Some(LoadState::Ready(snap)) => {
                let Some(row) = current_row.as_ref() else {
                    ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
                    return;
                };
                if snap.xrefs_from.is_empty() && snap.xrefs_to.is_empty() {
                    ui.label(RichText::new(locale.t(Key::StateEmpty)).color(muted()));
                    return;
                }
                let name = if row.name.is_empty() {
                    format!("sub_{:X}", row.addr)
                } else {
                    row.shown(self.view.name_display()).to_owned()
                };
                let theme = crate::theme::graph_theme();
                let (state, cfg, cache, extra) = match image_id {
                    Some(id) => {
                        let t = self.tables.entry(id).or_default();
                        (
                            Some(&mut t.xref_graph),
                            Some(&mut t.xref_config),
                            Some(&mut t.xref_graph_cache),
                            Some(&mut t.xref_extra),
                        )
                    }
                    None => (None, None, None, None),
                };
                if let (Some(state), Some(cfg), Some(cache), Some(extra)) =
                    (state, cfg, cache, extra)
                {
                    // Кэш flow-графа xrefs: пересобираем при смене функции
                    // (и тогда `state.fit_all()`, как demo.rs при
                    // регенерации графа) или имён — её собственного (строка)
                    // и соседей (снимок, RV-H H3). Раньше `Graph::new()`
                    // строился каждый кадр — вместе с `fit_on_change=true`
                    // затирал зум пользователя мгновенно.
                    let key = GraphKey::new(
                        row.addr,
                        (names_version, snap.names_version, snap.seq, &name),
                    );
                    if cache.as_ref().map(|(k, _)| *k) != Some(key) {
                        let g = crate::graph::xref_flow_graph(
                            &name,
                            row.addr,
                            &snap.xrefs_from,
                            &snap.xrefs_to,
                        );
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
                    let out = crate::graph::toolbar_ui(ui, locale, cfg);
                    crate::graph::apply_toolbar(out, state);
                    crate::graph::menu::simplified_band(ui, locale, extra);
                    let events = egui_graph::graph_view(
                        ui,
                        egui::Id::unique(("xrefs", image_id.unwrap_or(0))),
                        g,
                        cfg,
                        theme,
                        state,
                    );
                    if let Some(id) = events.clicked
                        && let Some(node) = g.node(id)
                    {
                        clicked_addr = Some(node.payload);
                    }
                    if let Some(id) = events.activated
                        && let Some(node) = g.node(id)
                    {
                        clicked_addr = Some(node.payload);
                    }
                    let frame = crate::graph::menu::GraphFrame {
                        surface: crate::notice::Surface::Xrefs,
                        loc: locale,
                        bits,
                        graph: g,
                        cfg,
                        theme,
                    };
                    if let Some(addr) =
                        crate::graph::menu::after_view(ui, &frame, state, &events, extra)
                    {
                        clicked_addr = Some(addr);
                    }
                }
            }
        });
        if let Some(addr) = clicked_addr {
            let rva =
                self.view.current_image().map_or(addr, |img| crate::view::rva_of(addr, img.base));
            if self.view.select_function(rva) {
                self.focus_current_function();
            } else {
                // Функция не найдена (сторонний адрес) — просто перепрыгнем
                // листингом.
                self.listing_goto(addr);
            }
        }
    }
}
