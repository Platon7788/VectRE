//! Цвета макета `docs/superpowers/ui-shell-preview.html`. Главное окно —
//! плотный фон, без Mica.

use egui::{Color32, Context, Stroke, Theme, Visuals};

pub const BG: Color32 = Color32::from_rgb(0x0e, 0x11, 0x14);
pub const BG2: Color32 = Color32::from_rgb(0x16, 0x1b, 0x20);
pub const BG3: Color32 = Color32::from_rgb(0x1c, 0x23, 0x29);
pub const LINE: Color32 = Color32::from_rgb(0x2a, 0x33, 0x3c);
pub const TEXT: Color32 = Color32::from_rgb(0xd7, 0xdd, 0xe3);
pub const DIM: Color32 = Color32::from_rgb(0x8b, 0x98, 0xa5);
pub const MUTE: Color32 = Color32::from_rgb(0x5c, 0x6b, 0x78);
pub const AMBER: Color32 = Color32::from_rgb(0xe0, 0xa0, 0x4a);
pub const TEAL: Color32 = Color32::from_rgb(0x5e, 0xc8, 0xb8);
pub const FN: Color32 = Color32::from_rgb(0xc9, 0xa0, 0x6a);
pub const SEL: Color32 = Color32::from_rgb(0x24, 0x30, 0x38);
pub const TAB: Color32 = Color32::from_rgb(0x12, 0x17, 0x1b);

pub fn apply(ctx: &Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG2;
    visuals.window_fill = BG2;
    visuals.extreme_bg_color = BG;
    visuals.faint_bg_color = BG3;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, DIM);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.selection.bg_fill = SEL;
    visuals.selection.stroke = Stroke::new(1.0, AMBER);
    visuals.hyperlink_color = TEAL;
    ctx.set_visuals_of(Theme::Dark, visuals.clone());
    ctx.set_visuals(visuals);
}
