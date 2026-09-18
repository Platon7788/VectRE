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
const MODAL_MIN_BTN_WIDTH: f32 = 36.0;
const MODAL_CLOSE_HOVER_FADE: f32 = 0.08;
const MODAL_CLOSE_HOVER_ZOOM: f32 = 1.20;
/// Close ✕ is always red (IDA/Windows convention); hover brightens it.
const MODAL_CLOSE_BASE: egui::Color32 = egui::Color32::from_rgb(0xE0, 0x55, 0x55);
const MODAL_CLOSE_HOT: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x6B);
const MODAL_MIN_BASE: egui::Color32 = egui::Color32::from_rgb(0xB0, 0xB6, 0xC0);
const MODAL_MIN_HOT: egui::Color32 = egui::Color32::from_rgb(0xE8, 0xEC, 0xF2);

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

/// Options for [`paint_tool_title`] (graph / hex / console chrome).
#[derive(Clone, Copy)]
pub(crate) struct TitleOpts {
    /// Must match `Window::id` so title-drag can move the area next frame.
    pub area_id: egui::Id,
    pub show_minimize: bool,
    /// When true, draw the restore glyph (□) instead of minimize (—).
    pub minimized: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TitleBarResult {
    pub close: bool,
    pub minimize: bool,
}

/// 28 px custom title strip. Returns `true` when ✕ was clicked.
/// Dialogs that do not need minimize / title-drag can keep using this.
pub(crate) fn paint_modal_title(ui: &mut egui::Ui, title: &str) -> bool {
    paint_tool_title(
        ui,
        title,
        TitleOpts { area_id: ui.id(), show_minimize: false, minimized: false },
    )
    .close
}

/// Tool-window title: always-red ✕, optional minimize, title-bar-only drag.
///
/// egui forces `WindowDrag::Anywhere` when `title_bar(false)`, so we keep the
/// window `movable(false)` and move it ourselves from this strip (same
/// `pivot_pos` trick egui uses for built-in title bars).
pub(crate) fn paint_tool_title(ui: &mut egui::Ui, title: &str, opts: TitleOpts) -> TitleBarResult {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), MODAL_TITLE_HEIGHT),
        egui::Sense::hover(),
    );

    ui.painter().rect_filled(
        rect,
        egui::CornerRadius { nw: MODAL_CORNER_RADIUS, ne: MODAL_CORNER_RADIUS, sw: 0, se: 0 },
        MODAL_HEADER_BG,
    );
    ui.painter().hline(rect.x_range(), rect.max.y, egui::Stroke::new(1.0, SEPARATOR));

    let btn_w = if opts.show_minimize {
        MODAL_CLOSE_BTN_WIDTH + MODAL_MIN_BTN_WIDTH
    } else {
        MODAL_CLOSE_BTN_WIDTH
    };
    let title_drag_rect =
        egui::Rect::from_min_max(rect.min, egui::pos2(rect.max.x - btn_w, rect.max.y));
    // Id must be stable across frames and tied to the Window area id.
    let drag_resp = ui.interact(
        title_drag_rect,
        opts.area_id.with("tool_title_drag"),
        egui::Sense::click_and_drag(),
    );
    if drag_resp.hovered() || drag_resp.dragged() {
        ui.ctx().set_cursor_icon(if drag_resp.dragged() {
            egui::CursorIcon::Grabbing
        } else {
            egui::CursorIcon::Grab
        });
    }
    let delta = drag_resp.drag_delta();
    if delta != egui::Vec2::ZERO {
        let fallback = title_drag_rect.min;
        ui.ctx().data_mut(|d| {
            *d.get_temp_mut_or(opts.area_id.with("tool_pos"), fallback) += delta;
        });
    }

    // Left-aligned title so long `name:addr - Graph` strings stay readable.
    let text_pos = egui::pos2(rect.min.x + 12.0, rect.center().y);
    ui.painter().text(
        text_pos,
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::new(
            MODAL_TITLE_TEXT_SIZE,
            egui::FontFamily::Name(vect_theme::UI_STRONG.into()),
        ),
        egui::Color32::from_gray(220),
    );

    let mut result = TitleBarResult::default();

    let close_rect = egui::Rect::from_min_max(
        egui::pos2(rect.max.x - MODAL_CLOSE_BTN_WIDTH, rect.min.y),
        rect.max,
    );
    if opts.show_minimize {
        let min_rect = egui::Rect::from_min_max(
            egui::pos2(close_rect.min.x - MODAL_MIN_BTN_WIDTH, rect.min.y),
            egui::pos2(close_rect.min.x, rect.max.y),
        );
        let min_resp = ui.interact(min_rect, ui.id().with("modal_min"), egui::Sense::click());
        let hover_t = ui.ctx().animate_bool_with_time(
            min_resp.id,
            min_resp.hovered(),
            MODAL_CLOSE_HOVER_FADE,
        );
        let col = lerp_close_color(MODAL_MIN_BASE, MODAL_MIN_HOT, hover_t);
        let painter = ui.painter_at(min_rect);
        let c = snap_pos(min_rect.center(), painter.pixels_per_point());
        if opts.minimized {
            // Restore: small hollow square.
            let s = 4.5;
            painter.rect_stroke(
                egui::Rect::from_center_size(c, egui::vec2(s * 2.0, s * 2.0)),
                0.0,
                egui::Stroke::new(1.5, col),
                egui::StrokeKind::Outside,
            );
        } else {
            // Minimize: horizontal bar.
            let s = 5.5;
            painter.line_segment(
                [egui::pos2(c.x - s, c.y), egui::pos2(c.x + s, c.y)],
                egui::Stroke::new(1.8, col),
            );
        }
        if min_resp.clicked() {
            result.minimize = true;
        }
        if min_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
    }

    let close_resp = ui.interact(close_rect, ui.id().with("modal_close_x"), egui::Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(
        close_resp.id,
        close_resp.hovered(),
        MODAL_CLOSE_HOVER_FADE,
    );
    let r = MODAL_CLOSE_ICON_RADIUS * (1.0 + (MODAL_CLOSE_HOVER_ZOOM - 1.0) * hover_t);
    let col = lerp_close_color(MODAL_CLOSE_BASE, MODAL_CLOSE_HOT, hover_t);
    let stroke = egui::Stroke::new(1.7, col);
    let painter = ui.painter_at(close_rect);
    let ppp = painter.pixels_per_point();
    let center = snap_pos(close_rect.center(), ppp);
    let s = r * 0.65;
    painter.line_segment(
        [egui::pos2(center.x - s, center.y - s), egui::pos2(center.x + s, center.y + s)],
        stroke,
    );
    painter.line_segment(
        [egui::pos2(center.x + s, center.y - s), egui::pos2(center.x - s, center.y + s)],
        stroke,
    );
    if close_resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    result.close = close_resp.clicked();
    result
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
        .default_size(size)
        .min_size(size)
        .max_size(size)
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
    let area_id = egui::Id::new(id);
    let pos_id = area_id.with("tool_pos");
    // Seed / keep window position in Context data so title-drag can update it
    // without touching private AreaState APIs (egui 0.36).
    ctx.data_mut(|d| {
        d.get_temp_mut_or_insert_with(pos_id, || egui::pos2(default_pos[0], default_pos[1]));
    });
    let pos = ctx.data(|d| d.get_temp::<egui::Pos2>(pos_id).expect("tool_pos seeded"));
    egui::Window::new(id)
        .id(area_id)
        .frame(frame(Margin::same(0)))
        .title_bar(false)
        .current_pos(pos)
        .default_size(default_size)
        .min_size(min_size)
        .max_size(max_size)
        .resizable(resizable)
        // Content pans itself; only the custom title strip moves the window.
        .movable(false)
        .collapsible(false)
        .show(ctx, add_contents)
        .and_then(|inner| inner.inner)
}

/// Окна Импорты / Экспорты: ровно 640 × 700, без изменения размера; только
/// свернуть до заголовка или закрыть — так просил владелец.
pub(crate) const CATALOG_WINDOW: [f32; 2] = [640.0, 700.0];
/// Свёрнутое окно каталога — одна полоска заголовка.
pub(crate) const CATALOG_WINDOW_MINIMIZED: [f32; 2] = [640.0, MODAL_TITLE_HEIGHT];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_windows_are_640_by_700_and_collapse_to_the_title_strip() {
        assert_eq!(CATALOG_WINDOW, [640.0, 700.0]);
        assert_eq!(CATALOG_WINDOW_MINIMIZED, [640.0, MODAL_TITLE_HEIGHT]);
    }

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
