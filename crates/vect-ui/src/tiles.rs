//! Workspace dock tree: default listing|graph / C|hex split, JSON persist.
//!
//! The tree is stored as a JSON string under `VectRE.app` `[tiles] layout`.
//! Missing, empty, or corrupt JSON falls back to [`default_tree`]. Tests
//! do not need a window.

use egui_tiles::{Tile, Tiles, Tree};

/// Stable `egui_tiles::Tree` id. Must stay the same so a restored tree
/// keeps matching the live widget id.
pub(crate) const TREE_ID: &str = "vect_panes";

/// One leaf of the workspace dock. Functions / xrefs / search stay
/// outside the tree (side panels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Pane {
    Listing,
    Graph,
    C,
    Hex,
}

/// listing | graph
/// --------+------
///    C    | hex
#[must_use]
pub(crate) fn default_tree() -> Tree<Pane> {
    let mut tiles = Tiles::default();
    let listing = tiles.insert_pane(Pane::Listing);
    let graph = tiles.insert_pane(Pane::Graph);
    let c = tiles.insert_pane(Pane::C);
    let hex = tiles.insert_pane(Pane::Hex);
    let top = tiles.insert_horizontal_tile(vec![listing, graph]);
    let bottom = tiles.insert_horizontal_tile(vec![c, hex]);
    let root = tiles.insert_vertical_tile(vec![top, bottom]);
    Tree::new(TREE_ID, root, tiles)
}

/// Serialize the live tree to a compact JSON string for `[tiles] layout`.
pub(crate) fn to_json(tree: &Tree<Pane>) -> Result<String, serde_json::Error> {
    serde_json::to_string(tree)
}

/// Restore a tree from `[tiles] layout`. Empty / corrupt / missing panes
/// → [`default_tree`]. Never fails.
#[must_use]
pub(crate) fn load(json: &str) -> Tree<Pane> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return default_tree();
    }
    match serde_json::from_str::<Tree<Pane>>(trimmed) {
        Ok(tree) if has_required_panes(&tree) => tree,
        Ok(_) => {
            tracing::warn!("VectRE.app [tiles] missing required panes; using default split");
            default_tree()
        }
        Err(e) => {
            tracing::warn!("VectRE.app [tiles] corrupt JSON; using default split: {e}");
            default_tree()
        }
    }
}

fn has_required_panes(tree: &Tree<Pane>) -> bool {
    if tree.root().is_none() {
        return false;
    }
    let mut seen = [false; 4];
    for tile in tree.tiles.tiles() {
        if let Tile::Pane(pane) = tile {
            seen[pane_index(*pane)] = true;
        }
    }
    seen.iter().all(|&b| b)
}

fn pane_index(pane: Pane) -> usize {
    match pane {
        Pane::Listing => 0,
        Pane::Graph => 1,
        Pane::C => 2,
        Pane::Hex => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_tiles::{Container, LinearDir, Tile};

    fn linear_panes(tree: &Tree<Pane>, id: egui_tiles::TileId) -> Option<(LinearDir, Vec<Pane>)> {
        match tree.tiles.get(id)? {
            Tile::Container(Container::Linear(linear)) => {
                let mut panes = Vec::new();
                for &child in &linear.children {
                    match tree.tiles.get(child)? {
                        Tile::Pane(pane) => panes.push(*pane),
                        _ => return None,
                    }
                }
                Some((linear.dir, panes))
            }
            _ => None,
        }
    }

    #[test]
    fn default_split_is_listing_graph_over_c_hex() {
        let tree = default_tree();
        let root = tree.root().expect("root");
        let Tile::Container(Container::Linear(vertical)) = tree.tiles.get(root).unwrap() else {
            panic!("root must be a linear container");
        };
        assert_eq!(vertical.dir, LinearDir::Vertical);
        assert_eq!(vertical.children.len(), 2);
        let (top_dir, top) = linear_panes(&tree, vertical.children[0]).expect("top row");
        let (bot_dir, bot) = linear_panes(&tree, vertical.children[1]).expect("bottom row");
        assert_eq!(top_dir, LinearDir::Horizontal);
        assert_eq!(bot_dir, LinearDir::Horizontal);
        assert_eq!(top, vec![Pane::Listing, Pane::Graph]);
        assert_eq!(bot, vec![Pane::C, Pane::Hex]);
    }

    #[test]
    fn default_tree_json_roundtrips() {
        let original = default_tree();
        let json = to_json(&original).expect("serialize");
        assert!(json.starts_with('{'), "compact JSON object, not pretty");
        assert!(!json.contains('\n'));
        let restored = load(&json);
        assert_eq!(original, restored);
    }

    #[test]
    fn empty_or_missing_json_is_default() {
        assert_eq!(load(""), default_tree());
        assert_eq!(load("   "), default_tree());
    }

    #[test]
    fn corrupt_json_is_default() {
        assert_eq!(load("{"), default_tree());
        assert_eq!(load("not json"), default_tree());
        assert_eq!(load("[]"), default_tree());
        assert_eq!(load("{\"root\":null}"), default_tree());
    }

    #[test]
    fn json_missing_a_pane_is_default() {
        let mut tiles = Tiles::default();
        let listing = tiles.insert_pane(Pane::Listing);
        let graph = tiles.insert_pane(Pane::Graph);
        let root = tiles.insert_horizontal_tile(vec![listing, graph]);
        let tree = Tree::new(TREE_ID, root, tiles);
        let json = to_json(&tree).unwrap();
        assert_eq!(load(&json), default_tree());
    }
}
