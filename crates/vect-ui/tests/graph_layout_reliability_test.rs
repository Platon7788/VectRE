use vect_ui::{CfgBlock, layout_cfg};

#[test]
fn deep_layout_is_iterative_and_deterministic() {
    let count = 20_000;
    let blocks: Vec<_> = (0..count)
        .map(|id| CfgBlock {
            id,
            start: 0x1000 + id as u64 * 4,
            end: 0x1004 + id as u64 * 4,
            succs: if id + 1 < count { vec![id + 1] } else { vec![] },
        })
        .collect();
    let a = layout_cfg(&blocks, Some(0));
    let b = layout_cfg(&blocks, Some(0));
    assert_eq!(a, b);
    assert_eq!(a.nodes.len(), count as usize);
    assert_eq!(a.edges.len(), count as usize - 1);
    assert!(a.nodes.iter().enumerate().all(|(i, n)| n.id == i as u32 && n.y == i));
}

#[test]
fn cyclic_and_missing_destinations_terminate_without_phantom_nodes() {
    let blocks = vec![
        CfgBlock { id: 0, start: 0x1000, end: 0x1004, succs: vec![1, 99] },
        CfgBlock { id: 1, start: 0x1004, end: 0x1008, succs: vec![0] },
    ];
    let a = layout_cfg(&blocks, Some(0));
    assert_eq!(a.nodes.len(), 2);
    assert_eq!(a.edges.len(), 2);
    assert_eq!(a, layout_cfg(&blocks, Some(0)));
}
