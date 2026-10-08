use super::*;
use crate::view::CfgBlock;

fn branch() -> FunctionSnapshot {
    FunctionSnapshot {
        cfg: vec![
            CfgBlock { id: 0, start: 0x1000, end: 0x1004, succs: vec![] },
            CfgBlock { id: 1, start: 0x1010, end: 0x1014, succs: vec![0, 2] },
            CfgBlock { id: 2, start: 0x1020, end: 0x1024, succs: vec![] },
        ],
        cfg_entry: Some(1),
        ..Default::default()
    }
}

#[test]
fn a_backward_conditional_keeps_true_false_semantics() {
    let mut snap = branch();
    snap.cfg_conditional.insert(1);
    let g = cfg_graph(&snap, 32);
    let edges: Vec<_> = g
        .edges()
        .map(|(_, e)| (g.node(e.from).unwrap().payload, g.node(e.to).unwrap().payload, e.kind))
        .collect();
    assert_eq!(edges, vec![(0x1010, 0x1000, EdgeKind::True), (0x1010, 0x1020, EdgeKind::False)]);
}

#[test]
fn two_table_targets_are_flow_not_boolean_conditions() {
    let g = cfg_graph(&branch(), 32);
    assert_eq!(g.edge_count(), 2);
    assert!(g.edges().all(|(_, e)| e.kind == EdgeKind::Flow));
}

#[test]
fn multiway_dispatch_never_invents_true_false_edges() {
    let mut snap = branch();
    snap.cfg[1].succs.push(1);
    let g = cfg_graph(&snap, 32);
    assert_eq!(g.edge_count(), 3);
    assert!(g.edges().all(|(_, e)| e.kind == EdgeKind::Flow));
}

#[test]
fn xrefs_share_address_nodes_and_keep_self_recursion() {
    let row = |addr| XrefRow { addr, rva: addr, name: format!("f_{addr:X}") };
    let rows = [row(0x1000), row(0x2000), row(0x2000)];
    let g = xref_flow_graph("center", 0x1000, &rows, &rows);
    assert_eq!(g.node_count(), 2);
    assert_eq!(g.edge_count(), 3); // self, incoming neighbor, outgoing neighbor.
    let edges: std::collections::BTreeSet<_> = g
        .edges()
        .map(|(_, e)| (g.node(e.from).unwrap().payload, g.node(e.to).unwrap().payload))
        .collect();
    assert_eq!(edges, [(0x1000, 0x1000), (0x1000, 0x2000), (0x2000, 0x1000)].into());
}
