//! Node IDs belong to one graph instance; addresses survive snapshot rebuilds.
use super::{Graph, GraphState};
use std::collections::BTreeSet;

/// Preserve selection and expanded bodies by VA on a same-function replacement. A reused node
/// ordinal must never silently select a different address. Leave camera alone.
pub(crate) fn refresh_identity(
    old: Option<&Graph<u64>>,
    new: &Graph<u64>,
    state: &mut GraphState,
    same_function: bool,
) {
    let mut addresses = BTreeSet::new();
    let mut expanded = BTreeSet::new();
    let mut anchor = None;
    if same_function && let Some(old) = old {
        addresses.extend(state.selected().filter_map(|id| old.node(id).map(|n| n.payload)));
        expanded
            .extend(old.nodes().filter(|(id, _)| state.is_expanded(*id)).map(|(_, n)| n.payload));
        anchor = state.anchor().and_then(|id| old.node(id)).map(|n| n.payload);
    }
    state.clear_selection();
    if let Some(old) = old {
        for (id, _) in old.nodes() {
            state.expand(id, false);
        }
    }
    let mut new_anchor = None;
    for (id, node) in new.nodes() {
        state.expand(id, expanded.contains(&node.payload));
        if addresses.contains(&node.payload) {
            state.select(id);
            if Some(node.payload) == anchor {
                new_anchor = Some(id);
            }
        }
    }
    if let Some(id) = new_anchor {
        state.select(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(addresses: &[u64]) -> Graph<u64> {
        let mut graph = Graph::new();
        for &addr in addresses {
            graph.node_builder(addr).title(format!("{addr:x}")).finish();
        }
        graph
    }

    #[test]
    fn inserted_node_cannot_steal_selection_or_anchor() {
        let old = graph(&[0x1000, 0x1020]);
        let new = graph(&[0x1000, 0x1010, 0x1020]);
        let selected = old.nodes().find(|(_, n)| n.payload == 0x1020).unwrap().0;
        assert_eq!(new.node(selected).unwrap().payload, 0x1010, "old ordinal is now wrong");
        let mut state = GraphState::default();
        state.select_only(selected);
        state.expand(selected, true);
        state.camera_mut().offset = egui::vec2(99.0, 22.0);
        state.camera_mut().zoom = 2.5;
        refresh_identity(Some(&old), &new, &mut state, true);
        let selected = state.selected().collect::<Vec<_>>();
        assert_eq!(selected.len(), 1);
        assert_eq!(new.node(selected[0]).unwrap().payload, 0x1020);
        assert_eq!(state.anchor(), Some(selected[0]));
        assert!(state.is_expanded(selected[0]));
        assert!(!state.is_expanded(new.nodes().nth(1).unwrap().0));
        assert_eq!(state.camera().offset, egui::vec2(99.0, 22.0));
        assert_eq!(state.camera().zoom, 2.5);
    }

    #[test]
    fn removed_address_and_another_function_clear_stale_selection() {
        let old = graph(&[0x1000, 0x1020]);
        let new = graph(&[0x1000, 0x1010]);
        let selected = old.nodes().last().unwrap().0;
        let mut state = GraphState::default();
        state.select_only(selected);
        refresh_identity(Some(&old), &new, &mut state, true);
        assert_eq!(state.selection_len(), 0);
        state.select_only(old.nodes().next().unwrap().0);
        refresh_identity(Some(&old), &new, &mut state, false);
        assert_eq!(state.selection_len(), 0);
    }
}
