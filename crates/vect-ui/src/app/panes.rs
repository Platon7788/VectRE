//! Панели рабочей области: CFG-граф (окно «Граф»), строки состояния блоков.

use std::path::Path;

use egui::{Color32, Frame, Label, Margin, RichText, Ui};

use crate::i18n::{Key, Locale};
use crate::theme::{danger, muted};
use crate::view::{LoadState, ViewState};
use crate::vtable::GraphKey;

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
    extra: Option<&mut crate::graph::menu::GraphExtras>,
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
            if let Some(extra) = extra.as_deref() {
                crate::graph::menu::simplified_band(ui, loc, extra);
            }
            let theme = crate::graph::graph_theme();
            // UI-3: Id — на вкладку. Прежде `Id::new("cfg")` был один на все
            // вкладки: фокус и память egui виджета делили разные образы.
            let id = egui::Id::new(("cfg", view.current_tab().unwrap_or(0)));
            let events = egui_graph::graph_view(ui, id, g, config, &theme, state);
            if let Some(extra) = extra {
                let frame = crate::graph::menu::GraphFrame {
                    surface: crate::notice::Surface::Graph,
                    loc,
                    bits: view.current_image().map_or(64, |img| img.bits),
                    graph: g,
                    cfg: config,
                    theme: &theme,
                };
                if let Some(addr) =
                    crate::graph::menu::after_view(ui, &frame, state, &events, extra)
                {
                    *click = Some(addr);
                }
            }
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
