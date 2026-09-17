//! Custom titlebar. Renders as a `Panel::top` inside the egui pass and
//! reports what it wants the window to do via [`ChromeAction`] — the event
//! loop is the only place allowed to touch `winit::Window`.
//!
//! The system buttons are hand-drawn vector glyphs (not font glyphs), in the
//! style of the E-NxT chrome: a clean cross / square / bar in a `[-r, +r]`
//! box, pixel-snapped so 1.5-px strokes stay crisp at any DPI. There is no
//! tinted hover rectangle — hover lifts the glyph (a slight zoom) and
//! brightens it, and the close glyph shifts to the danger colour.

use egui::{
    Align, Color32, CornerRadius, Frame, Layout, Painter, Panel, Pos2, Rect, Response, RichText,
    Sense, Stroke, StrokeKind, Ui, Vec2, pos2,
};
use vect_theme::Tokens;

/// Fixed titlebar height in points. Kept in one place so the drag zone and
/// the button strip stay in sync.
pub const TITLEBAR_HEIGHT: f32 = 28.0;

/// Windows-ish aspect for the three system buttons: a shade wider than tall.
const WINDOW_BUTTON_WIDTH: f32 = 46.0;

/// Icon canvas radius — the half-size of the glyph box inside each button.
const ICON_RADIUS: f32 = 6.0;

/// Glyph scale on hover — a macOS-Dock-style lift with no tinted backing.
const HOVER_ZOOM: f32 = 1.20;

/// Hover fade — 80 ms is snappy but not instant, so the lift reads as
/// intentional rather than a flicker on drive-by hovers.
const HOVER_FADE: f32 = 0.08;

/// What the titlebar wants the shell to do this frame. The titlebar itself
/// never calls `winit::Window` — the event loop translates each action into
/// a `Window` method after the egui pass has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChromeAction {
    Minimize,
    ToggleMaximize,
    Close,
    /// Exit-confirm (`crate::confirm::ConfirmKind::ExitApp`) was accepted.
    /// Distinct from `Close`, which posts `WM_CLOSE` and re-opens confirm.
    ConfirmedExit,
    /// The empty portion of the titlebar was pressed — the shell should
    /// call `Window::drag_window()` to hand the drag over to the OS.
    BeginDrag,
    /// A window border was pressed — the shell should call
    /// `Window::drag_resize_window()` in this direction to hand the resize
    /// drag over to the OS.
    BeginResize(super::resize::ResizeDir),
}

/// Which system button to draw, and — for the middle one — whether the
/// window is currently maximized (restore glyph) or not (maximize glyph).
#[derive(Clone, Copy)]
enum WinButton {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Draw the titlebar. Returns any pending action; the caller passes it to
/// the shell to enact.
pub fn show(ui: &mut Ui, tokens: &Tokens, is_maximized: bool) -> Option<ChromeAction> {
    let mut action = None;

    Panel::top("vect_titlebar")
        .exact_size(TITLEBAR_HEIGHT)
        .frame(
            Frame::NONE
                .fill(tokens.chrome.to_color32())
                .stroke(Stroke::new(1.0, tokens.hair.to_color32())),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.add_space(10.0);
                ui.label(RichText::new("VectRE").size(13.0).color(tokens.ink.to_color32()));

                // Drag zone: everything between the wordmark and the button
                // strip. Reserved by allocating a rect on the right of the
                // layout below.
                let btn_strip_width = button_strip_width();
                let available = ui.available_width() - btn_strip_width;
                let (_drag_rect, drag_resp) = ui.allocate_exact_size(
                    Vec2::new(available.max(0.0), TITLEBAR_HEIGHT),
                    Sense::click_and_drag(),
                );
                if drag_resp.double_clicked() {
                    action = Some(ChromeAction::ToggleMaximize);
                } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    action = Some(ChromeAction::BeginDrag);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_space(0.0);
                    if window_button(ui, tokens, WinButton::Close).clicked() {
                        action = Some(ChromeAction::Close);
                    }
                    let mid = if is_maximized { WinButton::Restore } else { WinButton::Maximize };
                    if window_button(ui, tokens, mid).clicked() {
                        action = Some(ChromeAction::ToggleMaximize);
                    }
                    if window_button(ui, tokens, WinButton::Minimize).clicked() {
                        action = Some(ChromeAction::Minimize);
                    }
                });
            });
        });

    action
}

fn button_strip_width() -> f32 {
    3.0 * WINDOW_BUTTON_WIDTH
}

fn window_button(ui: &mut Ui, tokens: &Tokens, kind: WinButton) -> Response {
    let size = Vec2::new(WINDOW_BUTTON_WIDTH, TITLEBAR_HEIGHT);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());

    // Animated hover — animate_bool_with_time schedules its own repaints
    // while the value is still moving, which is exactly what we want for a
    // lift that survives our own hover-repaint throttle.
    let hover_t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), HOVER_FADE);

    let painter = ui.painter_at(rect);
    let ppp = painter.pixels_per_point();
    let center = snap_pos(rect.center(), ppp);

    // Hover lifts the glyph (zoom) and brightens it. Close shifts toward the
    // danger colour instead of painting a red rectangle behind it.
    let r = ICON_RADIUS * (1.0 + (HOVER_ZOOM - 1.0) * hover_t);
    let is_close = matches!(kind, WinButton::Close);
    let base = tokens.ink_dim.to_color32();
    let hot = if is_close { tokens.danger.to_color32() } else { tokens.ink.to_color32() };
    let col = lerp_color(base, hot, hover_t);
    let thickness = if is_close { 1.8 } else { 1.5 };
    let stroke = Stroke::new(thickness, col);

    match kind {
        WinButton::Minimize => draw_minimize(&painter, center, r, stroke),
        WinButton::Maximize => draw_maximize(&painter, center, r, stroke),
        WinButton::Restore => draw_restore(&painter, center, r, stroke, col),
        WinButton::Close => draw_close(&painter, center, r, stroke),
    }

    resp
}

/// Snap a point onto the physical pixel grid at half-pixel offset so a
/// centred stroke lands on one crisp row/column instead of straddling two.
fn snap_pos(p: Pos2, ppp: f32) -> Pos2 {
    let snap = |v: f32| ((v * ppp).floor() + 0.5) / ppp;
    pos2(snap(p.x), snap(p.y))
}

fn draw_close(p: &Painter, c: Pos2, r: f32, stroke: Stroke) {
    let s = r * 0.65;
    p.line_segment([pos2(c.x - s, c.y - s), pos2(c.x + s, c.y + s)], stroke);
    p.line_segment([pos2(c.x + s, c.y - s), pos2(c.x - s, c.y + s)], stroke);
}

fn draw_maximize(p: &Painter, c: Pos2, r: f32, stroke: Stroke) {
    let h = r * 0.72;
    p.rect_stroke(
        Rect::from_center_size(c, Vec2::splat(h * 2.0)),
        CornerRadius::ZERO,
        stroke,
        StrokeKind::Middle,
    );
}

/// Restore glyph — a single window outline with a thin filled bar along its
/// top edge (the "title bar"), matching the reference chrome's document look
/// rather than the generic two-square cascade.
fn draw_restore(p: &Painter, c: Pos2, r: f32, stroke: Stroke, fill: Color32) {
    let h = r * 0.72;
    let rect = Rect::from_center_size(c, Vec2::splat(h * 2.0));
    p.rect_stroke(rect, CornerRadius::ZERO, stroke, StrokeKind::Middle);
    let bar_h = r * 0.30;
    let bar = Rect::from_min_max(rect.min, pos2(rect.max.x, rect.min.y + bar_h));
    p.rect_filled(bar, CornerRadius::ZERO, fill);
}

fn draw_minimize(p: &Painter, c: Pos2, r: f32, stroke: Stroke) {
    let h = r * 0.72;
    p.line_segment([pos2(c.x - h, c.y), pos2(c.x + h, c.y)], stroke);
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    Color32::from_rgb(lerp_u8(a.r(), b.r(), t), lerp_u8(a.g(), b.g(), t), lerp_u8(a.b(), b.b(), t))
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let a = f32::from(a);
    let b = f32::from(b);
    (a + (b - a) * t.clamp(0.0, 1.0)) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chrome::ResizeDir;

    #[test]
    fn button_strip_is_three_buttons_wide() {
        assert_eq!(button_strip_width(), 3.0 * WINDOW_BUTTON_WIDTH);
    }

    #[test]
    fn lerp_u8_hits_the_endpoints_and_clamps() {
        assert_eq!(lerp_u8(0, 200, 0.0), 0);
        assert_eq!(lerp_u8(0, 200, 1.0), 200);
        assert_eq!(lerp_u8(0, 200, 0.5), 100);
        assert_eq!(lerp_u8(0, 200, 2.0), 200); // t clamped
    }

    #[test]
    fn chrome_action_variants_are_distinct_without_a_window() {
        assert_ne!(ChromeAction::Minimize, ChromeAction::ToggleMaximize);
        assert_ne!(ChromeAction::Close, ChromeAction::BeginDrag);
        assert_ne!(ChromeAction::Close, ChromeAction::ConfirmedExit);
        assert_eq!(
            ChromeAction::BeginResize(ResizeDir::North),
            ChromeAction::BeginResize(ResizeDir::North)
        );
        assert_ne!(
            ChromeAction::BeginResize(ResizeDir::East),
            ChromeAction::BeginResize(ResizeDir::West)
        );
    }
}
