//! UI-3: меню графа — копирование с бюджетом, полоса упрощённой раскладки.

use super::*;
use crate::notice::CopyLimit;

fn two_nodes() -> (Graph<u64>, Vec<egui_graph::NodeId>) {
    let mut g = Graph::new();
    let a = g.add_node(egui_graph::Node::new(0x10_u64, "a"));
    let b = g.add_node(egui_graph::Node::new(0x20_u64, "b"));
    (g, vec![a, b])
}

fn frame_of<'a>(g: &'a Graph<u64>, cfg: &'a GraphConfig, theme: &'a GraphTheme) -> GraphFrame<'a> {
    GraphFrame { surface: Surface::Graph, loc: Locale::En, bits: 64, graph: g, cfg, theme }
}

/// Текст, записанный в буфер за кадр с `copy_nodes`.
fn copied(ctx: &egui::Context, f: &GraphFrame<'_>, state: &GraphState) -> Option<String> {
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| copy_nodes(ui.ctx(), f, state));
    out.textures_delta.clear();
    out.platform_output.commands.into_iter().find_map(|c| match c {
        egui::OutputCommand::CopyText(t) => Some(t),
        _ => None,
    })
}

/// ADOPT-1: пункт меню копирует то же, что Ctrl+C крейта
/// (`egui_graph::copy_text`), а сверх бюджета — отказ тем же тостом.
#[test]
fn the_menu_copy_is_the_crate_text_and_refuses_over_the_budget() {
    let (g, ids) = two_nodes();
    let theme = GraphTheme::default();
    let mut cfg = GraphConfig::default();
    let ctx = egui::Context::default();
    let mut state = GraphState::default();
    for &id in &ids {
        state.select(id);
    }
    let want = egui_graph::copy_text(&g, &state, &cfg).expect("in budget");
    assert!(want.contains('a') && want.contains('b'), "{want:?}");
    assert_eq!(copied(&ctx, &frame_of(&g, &cfg, &theme), &state).as_deref(), Some(&*want));
    assert!(notice::drain(&ctx).is_empty());

    cfg.copy_limits.max_nodes = 1;
    assert_eq!(copied(&ctx, &frame_of(&g, &cfg, &theme), &state), None);
    match notice::drain(&ctx).as_slice() {
        [Notice::CopyRejected { limit: CopyLimit::Nodes, max: 1, .. }] => {}
        other => panic!("{other:?}"),
    }
    cfg.copy_limits.max_nodes = 10;
    cfg.copy_limits.max_bytes = 2;
    assert_eq!(copied(&ctx, &frame_of(&g, &cfg, &theme), &state), None);
    assert!(matches!(
        notice::drain(&ctx).as_slice(),
        [Notice::CopyRejected { limit: CopyLimit::Bytes, .. }]
    ));

    state.clear_selection();
    assert_eq!(copied(&ctx, &frame_of(&g, &cfg, &theme), &state), None);
    assert!(matches!(notice::drain(&ctx).as_slice(), [Notice::Refused { .. }]));
}

/// Цепочка с рёбрами в последний узел: бюджет послойной раскладки
/// превышен, крейт кладёт блоки сеткой.
fn heavy_graph() -> Graph<u64> {
    let n = 1024;
    let mut g = Graph::new();
    let ids: Vec<_> = (0..n).map(|i| g.add_node(egui_graph::Node::new(i as u64, "n"))).collect();
    for i in 0..n - 1 {
        g.connect(ids[i], ids[i + 1], egui_graph::EdgeKind::Flow);
    }
    for i in 0..n - 2 {
        g.connect(ids[i], ids[n - 1], egui_graph::EdgeKind::Flow);
    }
    g
}

/// Полоса «раскладка упрощена» — по `GraphState::layout_budget_fallback`
/// крейта: держится все кадры до следующей раскладки, тост — один раз.
#[test]
fn the_band_follows_the_crate_fallback_and_a_right_click_opens_the_menu() {
    let mut g = heavy_graph();
    let mut cfg = GraphConfig { animate_layout: false, ..GraphConfig::default() };
    cfg.input.auto_focus = false;
    let theme = GraphTheme::default();
    let ctx = egui::Context::default();
    let mut state = GraphState::default();
    let mut extra = GraphExtras::default();
    let run = |g: &Graph<u64>, state: &mut GraphState, extra: &mut GraphExtras| {
        let f = frame_of(g, &cfg, &theme);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            let ev = egui_graph::graph_view(ui, egui::Id::unique("g"), g, &cfg, &theme, state);
            let _ = after_view(ui, &f, state, &ev, extra);
        });
        out.textures_delta.clear();
    };
    run(&g, &mut state, &mut extra);
    assert_eq!(extra.simplified, Some(1024));
    for _ in 0..2 {
        run(&g, &mut state, &mut extra);
        assert_eq!(extra.simplified, Some(1024), "the state lasts until the next layout");
    }
    let notices = notice::drain(&ctx);
    let simplified =
        notices.iter().filter(|n| matches!(n, Notice::LayoutSimplified { .. })).count();
    assert_eq!(simplified, 1, "one toast for entering the simplified layout: {notices:?}");

    g = two_nodes().0;
    run(&g, &mut state, &mut extra);
    assert_eq!(extra.simplified, None, "a layout in budget drops the band");

    let f = frame_of(&g, &cfg, &theme);
    let ev = GraphEvents {
        context: Some((ContextTarget::Canvas, egui::pos2(10.0, 10.0))),
        ..Default::default()
    };
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        let _ = after_view(ui, &f, &mut state, &ev, &mut extra);
    });
    out.textures_delta.clear();
    assert!(extra.menu.is_some(), "right click opens the menu");
}
