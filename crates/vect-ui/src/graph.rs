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

use egui_graph::{Body, EdgeKind, Graph, GraphTheme, NodeId, NodeKind};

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
pub fn cfg_graph(snap: &FunctionSnapshot) -> Graph<u64> {
    let mut g = Graph::<u64>::new();
    if snap.cfg.is_empty() {
        return g;
    }
    let entry_id = snap.cfg_entry;
    let entry_start = entry_id.and_then(|id| snap.cfg.iter().find(|b| b.id == id)).map(|b| b.start);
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
        let insn_count = snap
            .listing_insns
            .iter()
            .filter(|i| i.addr >= block.start && i.addr < block.end)
            .count();
        let subtitle =
            if insn_count == 1 { "1 insn".to_owned() } else { format!("{insn_count} insn") };
        let title = block_title(block, entry_start);
        let node = g
            .node_builder(block.start)
            .title(title)
            .subtitle(subtitle)
            .kind(kind)
            .body(|b| fill_body(b, &snap.listing_insns, block.start, block.end))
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
fn fill_body(body: &mut Body, insns: &[ListingInsn], start: u64, end: u64) {
    let mnem = ink();
    let addr_c = muted();
    for insn in insns.iter().filter(|i| i.addr >= start && i.addr < end) {
        let mut lb = body.line(insn.addr);
        lb.mono(&format!("{:08X}  ", insn.addr as u32), addr_c);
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
