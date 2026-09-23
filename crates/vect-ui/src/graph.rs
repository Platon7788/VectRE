//! Графы образа на `egui-graph`: CFG текущей функции и Flow xrefs (кто
//! вызывает / кого вызывает). Payload узла — VA (`u64`), клик по строке
//! или по узлу → внешний `listing_goto(addr)`.
//!
//! `egui-graph` сам делает раскладку Sugiyama, ортогональный роутинг
//! рёбер, LOD и кэш галлей — от нас данные и цвета. Тема виджета берётся
//! из моста `egui_theme_kit::widgets::graph_theme(&palette)`, шрифты —
//! те же 12 mono, что у листинга и таблиц.
//!
//! Body узла CFG собирается без фичи `listing` крейта: у неё сейчас
//! `match TokenRef` не покрывает вариант `Prefix` (добавлен в `egui-listing`
//! позже). Мы кладём каждую строку блока как один mono-span из
//! `ListingInsn::text` — ждём закрытия заметки крейта, тогда переключимся
//! на `Body::push_listing_line` и получим полную раскраску токенов.

use egui::Ui;
use egui_graph::config::{
    Direction, EdgeStyle, GridStyle, InputConfig, InputPreset, LayoutConfig, LayoutKind,
};
use egui_graph::{
    Body, EdgeKind, Graph, GraphConfig, GraphState, GraphTheme, NodeId, NodeKind, PulseConfig,
};

use crate::i18n::{Key, Locale};
use crate::theme::{ink, ink_dim, muted};
use crate::view::{CfgBlock, CfgEdge, CfgEdgeKind, FunctionSnapshot, ListingInsn, XrefRow};

/// Тема графа: хром — из палитры Night Rider (мост kit), поверх — цвета
/// для рёбер CFG (те же, что были у ручного `draw_cfg` — привычно).
#[must_use]
pub fn graph_theme() -> GraphTheme {
    let mut t = egui_theme_kit::widgets::graph_theme(&egui_theme_kit::default_pack().palette);
    // Стрелки CFG: True — зелёный (ok), False — красный (danger).
    // Мост ставит `entry = ok`, `exit = danger` — используем те же для рёбер.
    t.text = ink();
    t.text_dim = ink_dim();
    t
}

/// Пресет CFG-панели: IDA-like, но колесо сразу zoomит (пользователю не
/// нужно ловить Ctrl), подписи T/F у ветвлений и миникарта включены
/// по умолчанию — пульс выключен, включается чекбоксом из тулбара.
///
/// **NB:** `fit_on_change` **выключен**. Раньше был `true` — вместе с
/// пересборкой `Graph::new()` каждый кадр (см. `cfg_graph_pane` до
/// коммита с кэшем) это ретригерило refit на каждом кадре и стирало
/// пользовательский зум/панораму сразу после клика. Fit теперь
/// **эксплицитно**: `state.fit_all()` при пересборке кэшированного
/// графа (смена функции) + кнопка «⤢» в тулбаре. `fit_max_zoom = 2.0`
/// — на одноблочных CFG узел не жмётся в 1× (дефолт `1.0` оставлял
/// его точкой в углу).
#[must_use]
pub fn cfg_config() -> GraphConfig {
    // LMB-drag панит, Shift+LMB — рамка, ПКМ — контекстное меню; колесо
    // включаем в zoom (Disassembler-preset его отдавал вертикальному
    // скроллу — на CFG-графе с 10-30 блоками бесполезно, а по колесу
    // ждут zoom).
    let mut input = InputConfig::preset(InputPreset::Disassembler);
    input.wheel_zooms = true;
    GraphConfig {
        input,
        edge_labels: true,
        stats_overlay: false,
        fit_on_change: false,
        fit_max_zoom: 2.0,
        ..GraphConfig::default()
    }
}

/// Пресет Flow-панели (xref): n8n-style — колесо zoomит, LMB-drag
/// рисует рамку (Space/MMB — pan), направление LeftRight, кривые
/// рёбра, миникарта. Пульс «поток данных» — включён по умолчанию:
/// это ключевой визуальный акцент flow-редакторов.
///
/// **Важно:** `LayoutKind::Manual` — иначе Sugiyama-layout игнорирует
/// `Node::pos()`, и наш star-layout из `xref_flow_graph` (центр слева,
/// callers-справа, callees-слева) не применяется. Проверено сравнением
/// с demo.rs (`egui-custom-mods/egui-graph/examples/demo.rs:413`).
/// `fit_on_change` выключен (см. `cfg_config`), fit — эксплицитно из
/// вызывающего при пересборке графа.
#[must_use]
pub fn xref_config() -> GraphConfig {
    let base = GraphConfig::default();
    let layout = LayoutConfig {
        kind: LayoutKind::Manual,
        direction: Direction::LeftRight,
        edge_style: EdgeStyle::Curved,
        ..base.layout
    };
    // Editor-preset уже включает colour dragging + wheel_zooms; добавляем
    // snap-to-grid по 8 px — как в demo.rs:418: даёт визуальную сетку,
    // на маленьких графах убирает ощущение «плавающих в пустоте» узлов.
    let mut input = InputConfig::preset(InputPreset::Editor);
    input.snap_to_grid = Some(8.0);
    let mut minimap = base.minimap;
    minimap.show = false; // demo.rs:419 — на flow миникарта дублирует холст
    GraphConfig {
        input,
        layout,
        minimap,
        grid: GridStyle::Lines,
        pulse: Some(PulseConfig::default()),
        pulse_all: true,
        fit_on_change: false,
        fit_max_zoom: 2.0,
        ..base
    }
}

/// Компактный тулбар над панелью графа: `Fit` + чекбоксы (миникарта,
/// анимации, пульс, приглушать, T/F, статистика) + два комбобокса
/// (направление, стиль рёбер). Ширины поджаты под то, что чаще
/// переключают. Возвращает `true`, если пользователь нажал Fit —
/// вызывающий вызывает `state.fit_all()` (борроу-чекер: `state` мутирует
/// в один момент времени).
#[must_use]
pub fn toolbar_ui(ui: &mut Ui, loc: Locale, cfg: &mut GraphConfig) -> ToolbarOut {
    let mut out = ToolbarOut::default();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui
            .small_button(format!("⤢ {}", loc.t(Key::GraphFit)))
            .on_hover_text(loc.t(Key::GraphFit))
            .clicked()
        {
            out.fit = true;
        }
        ui.separator();
        ui.checkbox(&mut cfg.minimap.show, loc.t(Key::GraphMinimap));
        ui.checkbox(&mut cfg.animate_layout, loc.t(Key::GraphAnimate));
        // Пульс: чекбокс включает как `pulse = Some(default)` + `pulse_all
        // = true`, выключение — `pulse = None`. Без `pulse_all` фича
        // ждала бы отметки конкретных рёбер через `state.set_edge_pulse`.
        let mut pulse_on = cfg.pulse.is_some() && cfg.pulse_all;
        if ui.checkbox(&mut pulse_on, loc.t(Key::GraphPulse)).changed() {
            cfg.pulse = pulse_on.then(PulseConfig::default);
            cfg.pulse_all = pulse_on;
        }
        ui.checkbox(&mut cfg.dim_unrelated, loc.t(Key::GraphDim));
        ui.checkbox(&mut cfg.edge_labels, loc.t(Key::GraphLabels));
        ui.checkbox(&mut cfg.stats_overlay, loc.t(Key::GraphStats));
        // «Колесо → zoom» (иначе колесо скроллит canvas, а zoom только
        // на Ctrl+wheel). Дефолт `true` в наших пресетах, но пользователь
        // видит флаг и может переключить.
        ui.checkbox(&mut cfg.input.wheel_zooms, loc.t(Key::GraphWheelZoom))
            .on_hover_text(loc.t(Key::GraphWheelZoom));
        egui::ComboBox::from_id_salt("graph_dir")
            .selected_text(match cfg.layout.direction {
                Direction::TopDown => "↓",
                Direction::LeftRight => "→",
            })
            .width(56.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut cfg.layout.direction, Direction::TopDown, "↓");
                ui.selectable_value(&mut cfg.layout.direction, Direction::LeftRight, "→");
            })
            .response
            .on_hover_text(loc.t(Key::GraphDirection));
        egui::ComboBox::from_id_salt("graph_edges")
            .selected_text(match cfg.layout.edge_style {
                EdgeStyle::Orthogonal => "∟",
                EdgeStyle::Curved => "⌒",
                EdgeStyle::Straight => "—",
            })
            .width(56.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut cfg.layout.edge_style, EdgeStyle::Orthogonal, "∟");
                ui.selectable_value(&mut cfg.layout.edge_style, EdgeStyle::Curved, "⌒");
                ui.selectable_value(&mut cfg.layout.edge_style, EdgeStyle::Straight, "—");
            })
            .response
            .on_hover_text(loc.t(Key::GraphEdges));
    });
    out
}

/// Результат тулбара за кадр: пока только флаг «пользователь жал Fit».
#[derive(Debug, Default, Clone, Copy)]
pub struct ToolbarOut {
    /// Нажат «⤢ Fit» — вызывающий должен позвать `state.fit_all()`.
    pub fit: bool,
}

/// Применить `ToolbarOut::fit` к состоянию графа. Вынесено, чтобы
/// вызывающий не тянул `use egui_graph::GraphState`.
pub fn apply_toolbar(out: ToolbarOut, state: &mut GraphState) {
    if out.fit {
        state.fit_all();
    }
}

/// Короткое имя блока в шапке узла CFG: `sub_XXX+off` от начала функции
/// или `loc_XXX`, если блок — цель прыжка (не единственный за entry). Для
/// entry — просто адрес: он и так подписан на графе кружком `Entry`.
fn block_title(block: &CfgBlock, entry_start: Option<u64>) -> String {
    match entry_start {
        Some(fn_start) if block.start == fn_start => format!("sub_{:X}", block.start),
        _ => format!("loc_{:X}", block.start),
    }
}

/// Строит `Graph<u64>` из снимка функции. Payload — начало блока (для
/// `line_clicked` и внешнего перехода из событий); id рёбер — типовые
/// `Flow / True / False`, обратные дуги отдаём как `Flow` — крейт сам
/// нарисует их отдельным каналом.
#[must_use]
pub fn cfg_graph(snap: &FunctionSnapshot, bits: u32) -> Graph<u64> {
    let mut g = Graph::<u64>::new();
    if snap.cfg.is_empty() {
        return g;
    }
    let entry_id = snap.cfg_entry;
    let entry_start = entry_id.and_then(|id| snap.cfg.iter().find(|b| b.id == id)).map(|b| b.start);
    // UI-V-11 (аудит 2026-09-23): инструкции по адресу один раз — блок
    // берёт свой срез `[start, end)` бинарным поиском, а не фильтром по
    // всем инструкциям функции на каждый блок.
    let mut insns: Vec<&ListingInsn> = snap.listing_insns.iter().collect();
    insns.sort_by_key(|i| i.addr);
    // id блока (в арене снимка) → NodeId egui-graph.
    let mut node_of: std::collections::HashMap<u32, NodeId> = std::collections::HashMap::new();
    for block in &snap.cfg {
        let is_entry = Some(block.id) == entry_id;
        let is_exit = block.succs.is_empty();
        let kind = if is_entry {
            NodeKind::Entry
        } else if is_exit {
            NodeKind::Exit
        } else {
            NodeKind::Block
        };
        let lo = insns.partition_point(|i| i.addr < block.start);
        let hi = insns.partition_point(|i| i.addr < block.end).max(lo);
        let block_insns = &insns[lo..hi];
        let insn_count = block_insns.len();
        let subtitle =
            if insn_count == 1 { "1 insn".to_owned() } else { format!("{insn_count} insn") };
        let title = block_title(block, entry_start);
        let node = g
            .node_builder(block.start)
            .title(title)
            .subtitle(subtitle)
            .kind(kind)
            .body(|b| fill_body(b, block_insns, bits))
            .finish();
        node_of.insert(block.id, node);
        if is_entry {
            g.set_entry(Some(node));
        }
    }
    for edge in cfg_edges(&snap.cfg) {
        let (Some(&from), Some(&to)) = (node_of.get(&edge.from), node_of.get(&edge.to)) else {
            continue;
        };
        let kind = match edge.kind {
            CfgEdgeKind::Taken => EdgeKind::True,
            CfgEdgeKind::Fall => EdgeKind::False,
            CfgEdgeKind::Uncond | CfgEdgeKind::Back => EdgeKind::Flow,
        };
        g.connect(from, to, kind);
    }
    g
}

/// Инструкции блока `[start, end)` в тело узла. Каждая — одна mono-строка
/// с VA-префиксом и текстом NASM. `data = addr` — приложение получит его
/// в `GraphEvents::line_clicked` и вызовет `listing_goto(addr)`.
///
/// UI-V-15: адрес — по разрядности образа (`shell::format_va`); раньше
/// `{:08X}` от `addr as u32` обрезал x64-VA до младших 32 бит.
fn fill_body(body: &mut Body, insns: &[&ListingInsn], bits: u32) {
    let mnem = ink();
    let addr_c = muted();
    for insn in insns {
        let mut lb = body.line(insn.addr);
        lb.mono(&format!("{}  ", crate::shell::format_va(insn.addr, bits)), addr_c);
        lb.mono(&insn.text, mnem);
    }
}

/// Собрать `Vec<CfgEdge>` из блоков (та же семантика, что в
/// `crate::view::layout_cfg`, но без layered-раскладки — она теперь на
/// стороне `egui-graph`).
fn cfg_edges(blocks: &[CfgBlock]) -> Vec<CfgEdge> {
    let by_start: std::collections::BTreeMap<u32, u64> =
        blocks.iter().map(|b| (b.id, b.start)).collect();
    let mut out = Vec::with_capacity(blocks.len());
    for b in blocks {
        let from_addr = b.start;
        for (i, &succ) in b.succs.iter().enumerate() {
            let Some(&to_addr) = by_start.get(&succ) else { continue };
            let kind = if to_addr <= from_addr {
                CfgEdgeKind::Back
            } else if b.succs.len() == 1 {
                CfgEdgeKind::Uncond
            } else if i == 0 {
                CfgEdgeKind::Taken
            } else {
                CfgEdgeKind::Fall
            };
            out.push(CfgEdge { from: b.id, to: succ, kind });
        }
    }
    out
}

/// Flow xrefs: центр — текущая функция (`fname`/`addr`), слева — кто её
/// вызывает (`to`), справа — кого вызывает она (`from`). Manual layout +
/// LayoutKind::Manual (позиции в `Node::pos`) с направлением LeftRight —
/// делается на стороне вызывающего `graph_view_with(cfg, ...)` через
/// `LayoutKind::Manual`.
#[must_use]
pub fn xref_flow_graph(fname: &str, addr: u64, from: &[XrefRow], to: &[XrefRow]) -> Graph<u64> {
    let mut g = Graph::<u64>::new();
    let center = g
        .node_builder(addr)
        .title(fname.to_owned())
        .subtitle(format!("{:X}", addr))
        .kind(NodeKind::Entry)
        .pos(egui::pos2(0.0, 0.0))
        .finish();
    g.set_entry(Some(center));
    let step_y = 60.0;
    let col_x = 240.0;
    for (i, xref) in to.iter().enumerate() {
        let y = (i as f32 - (to.len() as f32 - 1.0) / 2.0) * step_y;
        let n = g
            .node_builder(xref.addr)
            .title(xref.name.clone())
            .subtitle(format!("{:X}", xref.addr))
            .kind(NodeKind::Block)
            .pos(egui::pos2(-col_x, y))
            .finish();
        g.connect(n, center, EdgeKind::Flow);
    }
    for (i, xref) in from.iter().enumerate() {
        let y = (i as f32 - (from.len() as f32 - 1.0) / 2.0) * step_y;
        let n = g
            .node_builder(xref.addr)
            .title(xref.name.clone())
            .subtitle(format!("{:X}", xref.addr))
            .kind(NodeKind::Block)
            .pos(egui::pos2(col_x, y))
            .finish();
        g.connect(center, n, EdgeKind::Flow);
    }
    g
}
