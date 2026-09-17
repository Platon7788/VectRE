//! Shared modal chrome — one visual system for every dialog and tool window.
//!
//! Callers use [`frame`], [`paint_backdrop`], [`paint_modal_title`], [`show`],
//! and [`show_tool_window`] instead of copying an `egui::Window` recipe.

use egui::Margin;

/// Opaque dialog fill. Must be solid: the borderless shell frame is
/// transparent, and a see-through modal would leak the Home grid through.
pub(crate) const MODAL_BG: egui::Color32 = egui::Color32::from_rgb(0x48, 0x4C, 0x54);
/// Hairline around the window and under the title strip.
pub(crate) const MODAL_BORDER: egui::Color32 = egui::Color32::from_rgb(0x3F, 0x46, 0x54);
pub(crate) const SEPARATOR: egui::Color32 = MODAL_BORDER;
const MODAL_HEADER_BG: egui::Color32 = egui::Color32::from_rgb(0x4E, 0x53, 0x5D);

pub(crate) const MODAL_TITLE_HEIGHT: f32 = 28.0;
pub(crate) const MODAL_TITLE_TEXT_SIZE: f32 = 13.0;

const MODAL_CLOSE_ICON_RADIUS: f32 = 4.2;
const MODAL_CLOSE_BTN_WIDTH: f32 = 36.0;
const MODAL_CLOSE_HOVER_FADE: f32 = 0.08;
const MODAL_CLOSE_HOVER_ZOOM: f32 = 1.20;
const MODAL_CLOSE_BASE: egui::Color32 = egui::Color32::from_rgb(0x8A, 0x92, 0xA1);
const MODAL_CLOSE_HOT: egui::Color32 = egui::Color32::from_rgb(0xE0, 0x60, 0x60);

/// Outer corner radius. Children that share an edge with this border must
/// round only those shared corners — egui does not clip child shapes to a
/// rounded ancestor, so a square child paints a "tooth" through the curve.
pub(crate) const MODAL_CORNER_RADIUS: u8 = 10;

/// Opaque fill, border, radius, drop shadow. `inner_margin` is the one
/// per-modal choice (padded pane vs flush split).
pub(crate) fn frame(inner_margin: Margin) -> egui::Frame {
    egui::Frame::NONE
        .fill(MODAL_BG)
        .stroke(egui::Stroke::new(1.0, MODAL_BORDER))
        .corner_radius(MODAL_CORNER_RADIUS)
        .inner_margin(inner_margin)
        .shadow(egui::epaint::Shadow {
            offset: [0, 12],
            blur: 40,
            spread: 0,
            color: egui::Color32::from_black_alpha(180),
        })
}

/// Dim the shell behind a blocking dialog. `id_tag` must be unique per modal.
pub(crate) fn paint_backdrop(ctx: &egui::Context, id_tag: &str) {
    let screen = ctx.viewport_rect();
    egui::Area::new(egui::Id::new(id_tag)).order(egui::Order::Middle).fixed_pos(screen.min).show(
        ctx,
        |ui| {
            ui.painter().rect_filled(screen, 0.0, egui::Color32::from_black_alpha(140));
        },
    );
}

/// 28 px custom title strip. Call on a `ui` with zero ambient margin so the
/// band is flush with the window border. Returns `true` when ✕ was clicked.
pub(crate) fn paint_modal_title(ui: &mut egui::Ui, title: &str) -> bool {
    let (rect, _resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), MODAL_TITLE_HEIGHT),
        egui::Sense::hover(),
    );

    ui.painter().rect_filled(
        rect,
        egui::CornerRadius { nw: MODAL_CORNER_RADIUS, ne: MODAL_CORNER_RADIUS, sw: 0, se: 0 },
        MODAL_HEADER_BG,
    );
    ui.painter().hline(rect.x_range(), rect.max.y, egui::Stroke::new(1.0, SEPARATOR));

    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::new(MODAL_TITLE_TEXT_SIZE, egui::FontFamily::Name(vect_theme::UI_STRONG.into())),
        egui::Color32::from_gray(220),
    );

    let btn_rect = egui::Rect::from_min_max(
        egui::pos2(rect.max.x - MODAL_CLOSE_BTN_WIDTH, rect.min.y),
        rect.max,
    );
    let close_resp = ui.interact(btn_rect, ui.id().with("modal_close_x"), egui::Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(
        close_resp.id,
        close_resp.hovered(),
        MODAL_CLOSE_HOVER_FADE,
    );
    let r = MODAL_CLOSE_ICON_RADIUS * (1.0 + (MODAL_CLOSE_HOVER_ZOOM - 1.0) * hover_t);
    let col = lerp_close_color(MODAL_CLOSE_BASE, MODAL_CLOSE_HOT, hover_t);
    let stroke = egui::Stroke::new(1.6, col);

    let painter = ui.painter_at(btn_rect);
    let ppp = painter.pixels_per_point();
    let center = snap_pos(btn_rect.center(), ppp);
    let s = r * 0.65;
    painter.line_segment(
        [egui::pos2(center.x - s, center.y - s), egui::pos2(center.x + s, center.y + s)],
        stroke,
    );
    painter.line_segment(
        [egui::pos2(center.x + s, center.y - s), egui::pos2(center.x - s, center.y + s)],
        stroke,
    );

    close_resp.clicked()
}

fn snap_pos(p: egui::Pos2, ppp: f32) -> egui::Pos2 {
    let snap = |v: f32| ((v * ppp).floor() + 0.5) / ppp;
    egui::pos2(snap(p.x), snap(p.y))
}

fn lerp_close_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
        let a = f32::from(a);
        let b = f32::from(b);
        (a + (b - a) * t.clamp(0.0, 1.0)) as u8
    }
    egui::Color32::from_rgb(
        lerp_u8(a.r(), b.r(), t),
        lerp_u8(a.g(), b.g(), t),
        lerp_u8(a.b(), b.b(), t),
    )
}

/// Centred, fixed-size, borderless (custom title strip). Frame margin is
/// always zero so [`paint_modal_title`] runs edge-to-edge. Backdrop id is
/// `{id}_backdrop` — sharing `id` with the window fights `AreaState`.
pub(crate) fn show<R>(
    ctx: &egui::Context,
    id: &str,
    size: [f32; 2],
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    paint_backdrop(ctx, &format!("{id}_backdrop"));
    egui::Window::new(id)
        .id(egui::Id::new(id))
        .frame(frame(Margin::same(0)))
        .title_bar(false)
        .fixed_size(size)
        .resizable(false)
        .movable(true)
        .collapsible(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, add_contents)
        .and_then(|inner| inner.inner)
}

/// Tool window (Console): no dimmed backdrop, resizable + movable.
/// Geometry is persisted by egui `Memory` after the first resize.
/// The caller must fill the remaining rect after the title strip —
/// `Frame` shrinks to content, so a short body leaves a dead chrome
/// band when the user grows the window.
#[allow(clippy::too_many_arguments)]
pub(crate) fn show_tool_window<R>(
    ctx: &egui::Context,
    id: &str,
    default_pos: [f32; 2],
    default_size: [f32; 2],
    min_size: [f32; 2],
    max_size: [f32; 2],
    resizable: bool,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    egui::Window::new(id)
        .id(egui::Id::new(id))
        .frame(frame(Margin::same(0)))
        .title_bar(false)
        .default_pos(default_pos)
        .default_size(default_size)
        .min_size(min_size)
        .max_size(max_size)
        .resizable(resizable)
        .movable(true)
        .collapsible(false)
        .show(ctx, add_contents)
        .and_then(|inner| inner.inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_strip_is_28pt() {
        assert_eq!(MODAL_TITLE_HEIGHT, 28.0);
        assert_eq!(MODAL_TITLE_TEXT_SIZE, 13.0);
    }

    #[test]
    fn corner_radius_is_10() {
        assert_eq!(MODAL_CORNER_RADIUS, 10);
    }

    #[test]
    fn separator_matches_border() {
        assert_eq!(SEPARATOR, MODAL_BORDER);
        assert_eq!(MODAL_BG, egui::Color32::from_rgb(0x48, 0x4C, 0x54));
        assert_eq!(MODAL_BORDER, egui::Color32::from_rgb(0x3F, 0x46, 0x54));
    }

    #[test]
    fn frame_and_windows_paint_without_a_window() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let _ = frame(Margin::same(0));
            let _ = ui;
        })
        .drop_without_applying_deltas();

        ctx.run_ui(egui::RawInput::default(), |_ui| {
            show(&ctx, "vect_modal_size_test", [440.0, 220.0], |ui| {
                let closed = paint_modal_title(ui, "Test");
                assert!(!closed);
            });
            show_tool_window(
                &ctx,
                "vect_tool_size_test",
                [80.0, 60.0],
                [720.0, 420.0],
                [620.0, 280.0],
                [1200.0, 600.0],
                true,
                |ui| {
                    let _ = paint_modal_title(ui, "Console");
                },
            );
        })
        .drop_without_applying_deltas();
    }
}
