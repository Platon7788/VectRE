//! UI-3 (UIB-1): после кадра графа (CFG и перекрёстки) — отказы в
//! [`crate::notice`], полоса «раскладка упрощена» и контекстное меню.
//!
//! `egui-graph` отдаёт правый клик событием `context(ContextTarget, Pos2)`;
//! меню рисует хост — попап egui в стиле темы, как меню Строк. Экспорт —
//! `egui_graph::export_dot` / `export_svg` крейта; путь выбирает
//! пользователь в системном диалоге ([`crate::dialogs`], не блокирует UI).

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use egui::Ui;
use egui_graph::{
    ContextTarget, DotOptions, Graph, GraphConfig, GraphEvents, GraphState, GraphTheme, NodeId,
};

use crate::i18n::{Key, Locale};
use crate::notice::{self, CopyLimit, Notice, Surface};

/// Меню и состояние «раскладка упрощена» одного графа вкладки.
#[derive(Debug, Default)]
pub(crate) struct GraphExtras {
    pub menu: Option<GraphMenu>,
    /// Узлов в графе, раскладка которого упрощена до сетки; `None` —
    /// послойная раскладка в бюджете.
    pub simplified: Option<usize>,
}

/// Открытое меню: цель правого клика и где.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct GraphMenu {
    pub target: ContextTarget,
    pub pos: egui::Pos2,
    pub fresh: bool,
}

/// Формат экспорта.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportKind {
    Dot,
    Svg,
}

impl ExportKind {
    fn ext(self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Svg => "svg",
        }
    }
}

/// Граф и его окружение на время кадра.
pub(crate) struct GraphFrame<'a> {
    pub surface: Surface,
    pub loc: Locale,
    pub bits: u32,
    pub graph: &'a Graph<u64>,
    pub cfg: &'a GraphConfig,
    pub theme: &'a GraphTheme,
}

/// Полоса над графом, пока раскладка упрощена (состояние длится — тост
/// говорит только о переходе в него).
pub(crate) fn simplified_band(ui: &mut Ui, loc: Locale, extra: &GraphExtras) {
    if let Some(n) = extra.simplified {
        let text = loc.t(Key::GraphLayoutSimplifiedBand).replace("{n}", &n.to_string());
        ui.add(
            egui::Label::new(egui::RichText::new(text).size(12.0).color(crate::theme::warn()))
                .truncate(),
        );
    }
}

/// После `graph_view`: отказы, полоса, меню. `Some(addr)` — перейти
/// листингом (пункт «Блок в листинге»).
pub(crate) fn after_view(
    ui: &Ui,
    f: &GraphFrame<'_>,
    state: &mut GraphState,
    ev: &GraphEvents,
    extra: &mut GraphExtras,
) -> Option<u64> {
    notice::graph_events(ui.ctx(), f.surface, ev, f.cfg, f.graph.node_count());
    if ev.layout_rebuilt || ev.layout_budget_exceeded {
        extra.simplified = ev.layout_budget_exceeded.then_some(f.graph.node_count());
    }
    if let Some((target, pos)) = ev.context {
        extra.menu = Some(GraphMenu { target, pos, fresh: true });
    }
    show_menu(ui, f, state, extra)
}

fn show_menu(
    ui: &Ui,
    f: &GraphFrame<'_>,
    state: &mut GraphState,
    extra: &mut GraphExtras,
) -> Option<u64> {
    let m = extra.menu.as_mut()?;
    let set = std::mem::take(&mut m.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (target, pos) = (m.target, m.pos);
    let node = match target {
        ContextTarget::Node(id) => f.graph.node(id).map(|n| (id, n.payload)),
        ContextTarget::Canvas => None,
    };
    let loc = f.loc;
    let mut goto = None;
    let mut done = false;
    let shown = egui::Popup::new(
        egui::Id::new(("vect_graph_menu", f.surface)),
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
        let item = |ui: &mut Ui, key: Key, shortcut: &str| {
            ui.add(egui::Button::new(loc.t(key)).shortcut_text(shortcut)).clicked()
        };
        if let Some((id, addr)) = node {
            if item(ui, Key::GraphMenuListing, "") {
                goto = Some(addr);
            }
            if item(ui, Key::GraphMenuCopyAddr, "") {
                ui.ctx().copy_text(crate::shell::format_va(addr, f.bits));
                done = true;
            }
            if item(ui, Key::GraphMenuCenter, "") {
                state.focus_node(id);
                done = true;
            }
        }
        if item(ui, Key::GraphMenuCopy, "Ctrl+C") {
            let picked: Vec<NodeId> = match (state.selection_len(), node) {
                (0, Some((id, _))) => vec![id],
                _ => state.selected().collect(),
            };
            copy_nodes(ui.ctx(), f, &picked);
            done = true;
        }
        ui.separator();
        if item(ui, Key::GraphMenuFit, "") {
            state.fit_all();
            done = true;
        }
        if item(ui, Key::GraphMenuExportDot, "") {
            start_export(ui.ctx(), f, state, ExportKind::Dot);
            done = true;
        }
        if item(ui, Key::GraphMenuExportSvg, "") {
            start_export(ui.ctx(), f, state, ExportKind::Svg);
            done = true;
        }
    });
    if shown.is_none() || done || goto.is_some() {
        extra.menu = None;
    }
    goto
}

/// Текст узлов (заголовок, подзаголовок, тело) в буфер — с бюджетом
/// `copy_limits` графа, как у `Ctrl+C` крейта: больше — отказ целиком.
pub(crate) fn copy_nodes(ctx: &egui::Context, f: &GraphFrame<'_>, ids: &[NodeId]) {
    match nodes_text(f.graph, f.cfg, ids) {
        Ok(text) if !text.is_empty() => ctx.copy_text(text),
        Ok(_) => notice::post(
            ctx,
            Notice::Refused {
                surface: f.surface,
                why: Key::NoticeNoSelection,
                detail: String::new(),
            },
        ),
        Err(n) => notice::post(ctx, n_with_surface(n, f.surface)),
    }
}

fn n_with_surface(n: Notice, surface: Surface) -> Notice {
    match n {
        Notice::CopyRejected { limit, max, required, .. } => {
            Notice::CopyRejected { surface, limit, max, required }
        }
        other => other,
    }
}

/// Текст узлов по порядку `ids` или отказ по бюджету.
pub(crate) fn nodes_text(
    g: &Graph<u64>,
    cfg: &GraphConfig,
    ids: &[NodeId],
) -> Result<String, Notice> {
    let limits = cfg.copy_limits;
    if ids.len() > limits.max_nodes {
        return Err(Notice::CopyRejected {
            surface: Surface::Graph,
            limit: CopyLimit::Nodes,
            max: limits.max_nodes,
            required: ids.len(),
        });
    }
    let mut out = String::new();
    for &id in ids {
        let Some(node) = g.node(id) else {
            continue;
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&node.title);
        if let Some(sub) = &node.subtitle {
            out.push_str("  ");
            out.push_str(sub);
        }
        out.push('\n');
        node.body.plain_text(&mut out);
        if out.len() > limits.max_bytes {
            return Err(Notice::CopyRejected {
                surface: Surface::Graph,
                limit: CopyLimit::Bytes,
                max: limits.max_bytes,
                required: out.len(),
            });
        }
    }
    Ok(out)
}

/// Экспорт, ждущий пути из диалога.
struct PendingExport {
    surface: Surface,
    text: String,
}

static PENDING: Mutex<Option<PendingExport>> = Mutex::new(None);
const DLG_EXPORT: &str = "vect_graph_export";

/// Собрать DOT / SVG сейчас (граф и раскладка — этого кадра) и открыть
/// диалог «Сохранить».
pub(crate) fn start_export(
    ctx: &egui::Context,
    f: &GraphFrame<'_>,
    state: &GraphState,
    kind: ExportKind,
) {
    let text = match kind {
        ExportKind::Dot => {
            egui_graph::export_dot(f.graph, Some(state), f.cfg, f.theme, &DotOptions::default())
        }
        ExportKind::Svg => egui_graph::export_svg(f.graph, state, f.cfg, f.theme),
    };
    let first = f.graph.nodes().next().map_or(0, |(_, n)| n.payload);
    let prefix = if f.surface == Surface::Xrefs { "xrefs" } else { "cfg" };
    let name = format!("{prefix}_{first:X}.{}", kind.ext());
    *PENDING.lock().unwrap_or_else(PoisonError::into_inner) =
        Some(PendingExport { surface: f.surface, text });
    crate::dialogs::spawn(
        ctx,
        DLG_EXPORT,
        crate::dialogs::Kind::Save,
        rfd::FileDialog::new()
            .set_file_name(name)
            .add_filter(kind.ext().to_uppercase(), &[kind.ext()]),
    );
}

/// Каждый кадр: диалог закрыт — записать файл и сказать итог.
pub(crate) fn poll_export(ctx: &egui::Context) {
    let Some(path) = crate::dialogs::take_one(DLG_EXPORT) else {
        return;
    };
    let Some(p) = PENDING.lock().unwrap_or_else(PoisonError::into_inner).take() else {
        return;
    };
    if let Some(path) = path {
        notice::post(ctx, write_export(&path, &p));
    }
}

fn write_export(path: &Path, p: &PendingExport) -> Notice {
    match std::fs::write(path, p.text.as_bytes()) {
        Ok(()) => Notice::Done {
            surface: p.surface,
            what: Key::NoticeExported,
            detail: path.display().to_string(),
        },
        Err(err) => Notice::Refused {
            surface: p.surface,
            why: Key::NoticeExportFailed,
            detail: format!("{}: {err}", path.display()),
        },
    }
}

#[cfg(test)]
#[path = "menu_tests.rs"]
mod tests;
