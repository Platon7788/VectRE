use super::*;
use crate::view::{CfgBlock, FunctionSnapshot};

#[test]
fn a_new_snapshot_rebuilds_cfg_without_a_rename_or_function_change() {
    let mut app = app_with_project_image();
    let base = 0x14001000;
    assert!(app.view.select_function(0x1000));
    let snapshot = |expanded: bool| {
        let mut cfg = vec![CfgBlock {
            id: 0,
            start: base,
            end: base + 4,
            succs: if expanded { vec![1] } else { vec![] },
        }];
        if expanded {
            cfg.push(CfgBlock { id: 1, start: base + 4, end: base + 8, succs: vec![] });
        }
        FunctionSnapshot { cfg, cfg_entry: Some(0), ..Default::default() }
    };
    let ctx = egui::Context::default();
    let mut state = egui_graph::GraphState::default();
    let mut config = crate::graph::cfg_config();
    let mut cache = None;
    let mut paint = |view: &ViewState, cache: &mut Option<(GraphKey, egui_graph::Graph<u64>)>| {
        run_ui(&ctx, egui::RawInput::default(), |ui| {
            cfg_graph_pane(
                ui,
                view,
                Locale::default(),
                &mut None,
                true,
                Some(&mut state),
                Some(&mut config),
                Some(cache),
                None,
            );
        });
        let (key, graph) = cache.as_ref().unwrap();
        (*key, graph.node_count())
    };
    app.view.set_snapshot(1, 0x1000, snapshot(false));
    let (before, n) = paint(&app.view, &mut cache);
    assert_eq!(n, 1);
    assert_eq!(paint(&app.view, &mut cache).0, before, "unchanged frame reuses its graph");
    app.view.set_snapshot(1, 0x1000, snapshot(true));
    let (after, n) = paint(&app.view, &mut cache);
    assert_eq!(n, 2);
    assert_eq!(before.func, after.func);
    assert_ne!(before, after);
}
