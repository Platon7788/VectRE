//! UI-3: меню графа — копирование с бюджетом, полоса упрощённой раскладки.

use super::*;

fn two_nodes() -> (Graph<u64>, Vec<NodeId>) {
    let mut g = Graph::new();
    let a = g.add_node(egui_graph::Node::new(0x10_u64, "a"));
    let b = g.add_node(egui_graph::Node::new(0x20_u64, "b"));
    (g, vec![a, b])
}

#[test]
fn nodes_copy_in_order_and_refuse_over_the_budget() {
    let (g, ids) = two_nodes();
    let mut cfg = GraphConfig::default();
    assert_eq!(nodes_text(&g, &cfg, &ids).expect("in budget"), "a\n\nb\n");
    cfg.copy_limits.max_nodes = 1;
    match nodes_text(&g, &cfg, &ids) {
        Err(Notice::CopyRejected { limit: CopyLimit::Nodes, max: 1, required: 2, .. }) => {}
        other => panic!("{other:?}"),
    }
    cfg.copy_limits.max_nodes = 10;
    cfg.copy_limits.max_bytes = 2;
    assert!(matches!(
        nodes_text(&g, &cfg, &ids),
        Err(Notice::CopyRejected { limit: CopyLimit::Bytes, .. })
    ));
}

#[test]
fn the_band_follows_the_last_layout_and_a_right_click_opens_the_menu() {
    let (g, _) = two_nodes();
    let cfg = GraphConfig::default();
    let theme = GraphTheme::default();
    let f = GraphFrame {
        surface: Surface::Graph,
        loc: Locale::En,
        bits: 64,
        graph: &g,
        cfg: &cfg,
        theme: &theme,
    };
    let ctx = egui::Context::default();
    let mut state = GraphState::default();
    let mut extra = GraphExtras::default();
    let mut run = |ev: GraphEvents, extra: &mut GraphExtras| {
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let _ = after_view(ui, &f, &mut state, &ev, extra);
        });
        out.textures_delta.clear();
    };
    run(
        GraphEvents { layout_rebuilt: true, layout_budget_exceeded: true, ..Default::default() },
        &mut extra,
    );
    assert_eq!(extra.simplified, Some(2));
    run(GraphEvents::default(), &mut extra);
    assert_eq!(extra.simplified, Some(2), "the state lasts until the next layout");
    run(GraphEvents { layout_rebuilt: true, ..Default::default() }, &mut extra);
    assert_eq!(extra.simplified, None);
    run(
        GraphEvents {
            context: Some((ContextTarget::Canvas, egui::pos2(10.0, 10.0))),
            ..Default::default()
        },
        &mut extra,
    );
    assert!(extra.menu.is_some(), "right click opens the menu");
    let notices = notice::drain(&ctx);
    assert_eq!(notices.len(), 1, "one toast for entering the simplified layout: {notices:?}");
}
