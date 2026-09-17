//! Edge-resize for the borderless window.
//!
//! A borderless window (`with_decorations(false)`) has no system resize
//! borders, so `with_resizable(true)` alone leaves the window a fixed size.
//! This module restores resizing the way the chrome was always meant to do it
//! (see `win32.rs`): detect the pointer over a thin border zone, show the
//! matching resize cursor, and on a primary press hand the drag to the OS via
//! winit's `drag_resize_window`.
//!
//! Like the titlebar, this file never touches `winit::Window`. It reports a
//! [`ResizeDir`] and the event loop translates it into a `Window` call. The
//! hit zones live in a `Foreground` layer so they win pointer priority over
//! the panels beneath — the extreme edge resizes rather than clicking a widget
//! behind it, matching native window behaviour.

use egui::{Area, Id, Order, PointerButton, Pos2, Rect, Sense, Ui};

/// Which window edge/corner the pointer is over. Chrome-local (winit-free) so
/// this layer stays decoupled; the event loop maps it to
/// `winit::window::ResizeDirection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizeDir {
    North,
    South,
    East,
    West,
    NorthEast,
    NorthWest,
    SouthEast,
    SouthWest,
}

/// Thickness of the straight-edge grab zones, in points.
const EDGE: f32 = 6.0;

/// Side of the (square) corner grab zones, in points. Larger than [`EDGE`] so
/// the diagonal handles are easy to hit without pixel-hunting the corner.
const CORNER: f32 = 14.0;

/// Detect + drive edge resizing for one frame.
///
/// `window_rect` must be the *full* window rect in points (capture the root
/// `ui.max_rect()` before any panel has shrunk it). Returns `Some(dir)` on the
/// frame a primary drag starts on a border, which the caller hands to
/// `Window::drag_resize_window`. No-op while maximized — a maximized window
/// cannot be edge-resized.
pub fn show(ui: &mut Ui, window_rect: Rect, is_maximized: bool) -> Option<ResizeDir> {
    if is_maximized {
        return None;
    }

    let ctx = ui.ctx().clone();
    let pointer = ctx.pointer_latest_pos()?;
    let dir = detect(window_rect, pointer)?;

    // Hover feedback: the OS-native resize cursor for this edge/corner.
    ctx.set_cursor_icon(cursor_for(dir));

    // Sense the press on a Foreground hit-rect so it beats any panel widget
    // sharing the edge (e.g. the caption drag zone along the top).
    let hit = strip(window_rect, dir);
    let resp = Area::new(Id::new("vect_resize_border"))
        .order(Order::Foreground)
        .fixed_pos(hit.min)
        .interactable(true)
        .show(&ctx, |ui| ui.allocate_rect(hit, Sense::drag()))
        .inner;

    resp.drag_started_by(PointerButton::Primary).then_some(dir)
}

/// Which edge/corner `p` sits in, if any. Corners take priority and use the
/// larger [`CORNER`] zone; straight edges use [`EDGE`]. Pure and total so the
/// zone geometry is unit-tested without a window.
fn detect(r: Rect, p: Pos2) -> Option<ResizeDir> {
    if !r.contains(p) {
        return None;
    }

    let near_l = p.x <= r.left() + CORNER;
    let near_r = p.x >= r.right() - CORNER;
    let near_t = p.y <= r.top() + CORNER;
    let near_b = p.y >= r.bottom() - CORNER;

    // Corners first — a CORNER×CORNER square in each.
    let corner = match (near_t, near_b, near_l, near_r) {
        (true, _, true, _) => Some(ResizeDir::NorthWest),
        (true, _, _, true) => Some(ResizeDir::NorthEast),
        (_, true, true, _) => Some(ResizeDir::SouthWest),
        (_, true, _, true) => Some(ResizeDir::SouthEast),
        _ => None,
    };
    if corner.is_some() {
        return corner;
    }

    // Straight edges — thin EDGE-wide strips.
    if p.y <= r.top() + EDGE {
        Some(ResizeDir::North)
    } else if p.y >= r.bottom() - EDGE {
        Some(ResizeDir::South)
    } else if p.x <= r.left() + EDGE {
        Some(ResizeDir::West)
    } else if p.x >= r.right() - EDGE {
        Some(ResizeDir::East)
    } else {
        None
    }
}

/// The hit-rect to sense the press in, for a detected direction. Matches the
/// zones in [`detect`]: full-length EDGE strips for edges, CORNER squares for
/// corners.
fn strip(r: Rect, dir: ResizeDir) -> Rect {
    use egui::pos2;
    match dir {
        ResizeDir::North => Rect::from_min_max(r.min, pos2(r.right(), r.top() + EDGE)),
        ResizeDir::South => Rect::from_min_max(pos2(r.left(), r.bottom() - EDGE), r.max),
        ResizeDir::West => Rect::from_min_max(r.min, pos2(r.left() + EDGE, r.bottom())),
        ResizeDir::East => Rect::from_min_max(pos2(r.right() - EDGE, r.top()), r.max),
        ResizeDir::NorthWest => {
            Rect::from_min_max(r.min, pos2(r.left() + CORNER, r.top() + CORNER))
        }
        ResizeDir::NorthEast => {
            Rect::from_min_max(pos2(r.right() - CORNER, r.top()), pos2(r.right(), r.top() + CORNER))
        }
        ResizeDir::SouthWest => Rect::from_min_max(
            pos2(r.left(), r.bottom() - CORNER),
            pos2(r.left() + CORNER, r.bottom()),
        ),
        ResizeDir::SouthEast => {
            Rect::from_min_max(pos2(r.right() - CORNER, r.bottom() - CORNER), r.max)
        }
    }
}

fn cursor_for(dir: ResizeDir) -> egui::CursorIcon {
    use egui::CursorIcon;
    match dir {
        ResizeDir::North => CursorIcon::ResizeNorth,
        ResizeDir::South => CursorIcon::ResizeSouth,
        ResizeDir::East => CursorIcon::ResizeEast,
        ResizeDir::West => CursorIcon::ResizeWest,
        ResizeDir::NorthEast => CursorIcon::ResizeNorthEast,
        ResizeDir::NorthWest => CursorIcon::ResizeNorthWest,
        ResizeDir::SouthEast => CursorIcon::ResizeSouthEast,
        ResizeDir::SouthWest => CursorIcon::ResizeSouthWest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::pos2;

    fn win() -> Rect {
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1200.0, 800.0))
    }

    #[test]
    fn interior_is_not_a_resize_zone() {
        assert_eq!(detect(win(), pos2(600.0, 400.0)), None);
    }

    #[test]
    fn straight_edges_map_to_their_direction() {
        let r = win();
        assert_eq!(detect(r, pos2(600.0, 2.0)), Some(ResizeDir::North));
        assert_eq!(detect(r, pos2(600.0, 798.0)), Some(ResizeDir::South));
        assert_eq!(detect(r, pos2(2.0, 400.0)), Some(ResizeDir::West));
        assert_eq!(detect(r, pos2(1198.0, 400.0)), Some(ResizeDir::East));
    }

    #[test]
    fn corners_win_over_edges_and_use_the_larger_zone() {
        let r = win();
        // 10px in on both axes: inside CORNER (14) but outside EDGE (6) —
        // still a diagonal corner, not a straight edge.
        assert_eq!(detect(r, pos2(10.0, 10.0)), Some(ResizeDir::NorthWest));
        assert_eq!(detect(r, pos2(1190.0, 10.0)), Some(ResizeDir::NorthEast));
        assert_eq!(detect(r, pos2(10.0, 790.0)), Some(ResizeDir::SouthWest));
        assert_eq!(detect(r, pos2(1190.0, 790.0)), Some(ResizeDir::SouthEast));
    }

    #[test]
    fn a_point_outside_the_window_is_never_a_zone() {
        assert_eq!(detect(win(), pos2(-5.0, 400.0)), None);
        assert_eq!(detect(win(), pos2(600.0, 900.0)), None);
    }

    #[test]
    fn edge_just_inside_the_band_still_counts() {
        let r = win();
        // Exactly EDGE from the top, middle x → North.
        assert_eq!(detect(r, pos2(600.0, EDGE)), Some(ResizeDir::North));
        // Just past the band → interior.
        assert_eq!(detect(r, pos2(600.0, EDGE + 0.1)), None);
    }
}
