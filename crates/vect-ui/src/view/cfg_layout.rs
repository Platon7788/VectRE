//! Раскладка графа CFG по слоям (`layout_cfg`).

use super::{CfgBlock, CfgEdge, CfgEdgeKind, CfgLayout, CfgNode};
use std::collections::{BTreeMap, BTreeSet};

/// Слоёная раскладка: Y = reverse-postorder, X = 0/1 у двух преемников
/// (taken, затем fall). Пустой вход — пустой результат, не фейковый узел.
pub fn layout_cfg(blocks: &[CfgBlock], entry: Option<u32>) -> CfgLayout {
    layout_cfg_with_conditionals(blocks, entry, &BTreeSet::new())
}

/// Layout with proven conditional terminators. Without metadata, edges
/// remain flow edges: even a two-target dispatch can be a jump table.
pub fn layout_cfg_with_conditionals(
    blocks: &[CfgBlock],
    entry: Option<u32>,
    conditional: &BTreeSet<u32>,
) -> CfgLayout {
    if blocks.is_empty() {
        return CfgLayout::default();
    }
    let rpo = reverse_postorder(blocks, entry);
    let by_id: BTreeMap<u32, &CfgBlock> = blocks.iter().map(|b| (b.id, b)).collect();
    let mut y_of: BTreeMap<u32, usize> =
        rpo.iter().copied().enumerate().map(|(y, id)| (id, y)).collect();

    // Soft X: taken=0, fall=1 from binary branches; later packed per layer.
    let mut soft_x: BTreeMap<u32, f32> = rpo.iter().copied().map(|id| (id, 0.0)).collect();
    for &id in &rpo {
        let Some(block) = by_id.get(&id) else {
            continue;
        };
        if let [taken, fall] = block.succs.as_slice() {
            soft_x.insert(*taken, 0.0);
            soft_x.insert(*fall, 1.0);
            // IDA-like: put both forward successors on the same layer under the branch.
            let from_y = y_of.get(&id).copied().unwrap_or(0);
            let yt = y_of.get(taken).copied().unwrap_or(0);
            let yf = y_of.get(fall).copied().unwrap_or(0);
            if yt > from_y && yf > from_y {
                let y = from_y + 1;
                y_of.insert(*taken, y);
                y_of.insert(*fall, y);
            }
        }
    }
    // Compact layer ranks to 0..n after sibling merges.
    {
        let mut ranks: Vec<usize> = y_of.values().copied().collect();
        ranks.sort_unstable();
        ranks.dedup();
        let map: BTreeMap<usize, usize> =
            ranks.iter().copied().enumerate().map(|(i, y)| (y, i)).collect();
        for y in y_of.values_mut() {
            *y = map[y];
        }
    }

    // Pack unique slots per layer, ordered by soft_x then id (stable, less overlap).
    let mut by_layer: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    for &id in &rpo {
        let y = y_of.get(&id).copied().unwrap_or(0);
        by_layer.entry(y).or_default().push(id);
    }
    let mut x_of: BTreeMap<u32, u16> = BTreeMap::new();
    for ids in by_layer.values_mut() {
        ids.sort_by(|a, b| {
            soft_x
                .get(a)
                .copied()
                .unwrap_or(0.0)
                .partial_cmp(&soft_x.get(b).copied().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
        for (slot, id) in ids.iter().enumerate() {
            x_of.insert(*id, slot as u16);
        }
    }

    let nodes = rpo
        .iter()
        .filter_map(|id| {
            let block = by_id.get(id)?;
            Some(CfgNode {
                id: block.id,
                start: block.start,
                end: block.end,
                x: x_of.get(&block.id).copied().unwrap_or(0),
                y: y_of.get(&block.id).copied().unwrap_or(0),
            })
        })
        .collect();

    let mut edges = Vec::new();
    for &id in &rpo {
        let Some(block) = by_id.get(&id) else {
            continue;
        };
        let from_y = y_of.get(&id).copied().unwrap_or(0);
        let n = block.succs.len();
        for (i, &succ) in block.succs.iter().enumerate() {
            let Some(&to_y) = y_of.get(&succ) else {
                continue;
            };
            let kind = edge_kind(conditional.contains(&id), n, i, to_y <= from_y);
            edges.push(CfgEdge { from: id, to: succ, kind });
        }
    }
    CfgLayout { nodes, edges }
}

pub(crate) fn edge_kind(
    conditional: bool,
    count: usize,
    index: usize,
    backwards: bool,
) -> CfgEdgeKind {
    if conditional && count == 2 {
        if index == 0 { CfgEdgeKind::Taken } else { CfgEdgeKind::Fall }
    } else if backwards {
        CfgEdgeKind::Back
    } else {
        CfgEdgeKind::Uncond
    }
}

fn reverse_postorder(blocks: &[CfgBlock], entry: Option<u32>) -> Vec<u32> {
    let by_id: BTreeMap<u32, &CfgBlock> = blocks.iter().map(|b| (b.id, b)).collect();
    let mut visited = BTreeSet::new();
    let mut post = Vec::new();
    if let Some(id) = entry {
        dfs_post(id, &by_id, &mut visited, &mut post);
    }
    for block in blocks {
        dfs_post(block.id, &by_id, &mut visited, &mut post);
    }
    post.reverse();
    post
}

fn dfs_post(
    id: u32,
    by_id: &BTreeMap<u32, &CfgBlock>,
    visited: &mut BTreeSet<u32>,
    post: &mut Vec<u32>,
) {
    let mut stack = vec![(id, false)];
    while let Some((id, exit)) = stack.pop() {
        if exit {
            post.push(id);
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        let Some(block) = by_id.get(&id) else { continue };
        stack.push((id, true));
        for &succ in block.succs.iter().rev() {
            stack.push((succ, false));
        }
    }
}
