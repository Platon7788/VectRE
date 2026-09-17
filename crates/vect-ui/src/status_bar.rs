//! Bottom status bar. Left → right:
//! - version + separator
//! - free-form status text
//! - (right-anchored) Console toggle button
//!
//! Console click flips [`StatusBar::console_open`]; `App` attaches the
//! Console tool window to that flag.
//!
//! # Vertical centering
//!
//! All text is painted **directly via `Painter::text` with
//! `Align2::LEFT_CENTER` at `rect.center().y`**, not laid out through
//! `ui.label`. The console toggle button is the one interactive element —
//! it still goes through `ui.allocate_rect(..., Sense::click())`.

use egui::{
    Align2, CornerRadius, FontId, Frame, Painter, Panel, Pos2, Rect, Sense, Stroke, Ui, Vec2, pos2,
};
use egui_material_icons::MaterialIcon;
use egui_material_icons::icons::ICON_MONITOR_HEART;
use vect_theme::{Rgba8, Tokens};

use crate::analysis::AnalysisState;
use crate::i18n::{Key, Locale};

const STATUS_HEIGHT: f32 = 26.0;
const FONT_SIZE: f32 = 11.0;
/// Horizontal gap between adjacent labels / separators.
const PAD: f32 = 12.0;

/// Vertical nudge applied to every text baseline in the bar.
///
/// `Align2::LEFT_CENTER` anchors the galley's **geometric** centre at
/// `pos.y`, but the galley includes descender space at the bottom.
/// For proportional 11-pt Latin text on a 26-pixel bar the ink's
/// optical centre sits ~1 px above the galley's geometric centre.
/// Nudging the anchor up by one pixel puts the ink centre on the
/// bar's centre pixel.
const TEXT_Y_NUDGE: f32 = -1.0;

/// Fixed size of the console-toggle button (square, icon-only).
const BTN_SIZE: f32 = 20.0;

/// `v{CARGO_PKG_VERSION}` as painted on the left of the bar.
#[must_use]
pub fn version_text(version: &str) -> String {
    format!("v{version}")
}

/// Crate version baked in at compile time (`vect-ui` package).
#[must_use]
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub struct StatusBar<'a> {
    pub version: &'a str,
    /// `None` renders the localized Ready label; `Some` is passed through.
    pub status_text: Option<&'a str>,
    /// Mutable reference to the shell's console-window open flag.
    pub console_open: &'a mut bool,
    /// When `Some` and busy, paints an IDA-like progress strip. Click toggles HUD.
    pub analysis: Option<&'a AnalysisState>,
    pub locale: Locale,
}

impl StatusBar<'_> {
    /// Returns `true` when the analysis progress strip was clicked.
    pub fn show(&mut self, ui: &mut Ui, tokens: &Tokens) -> bool {
        let mut strip_clicked = false;
        Panel::bottom("vect_status")
            .exact_size(STATUS_HEIGHT)
            .frame(
                Frame::NONE
                    .fill(tokens.chrome.to_color32())
                    .stroke(Stroke::new(1.0, tokens.hair.to_color32())),
            )
            .show(ui, |ui| {
                let rect = ui.max_rect();
                let y = rect.center().y + TEXT_Y_NUDGE;
                let painter = ui.painter().clone();

                let mut x = rect.left() + PAD;

                let ver = version_text(self.version);
                x += paint_text(&painter, pos2(x, y), &ver, tokens.muted);
                x += PAD;
                x += paint_text(&painter, pos2(x, y), "\u{2502}", tokens.hair);
                x += PAD;
                let ready = self.locale.t(Key::StatusReady);
                let status = self.status_text.unwrap_or(ready);
                let status_w = paint_text(&painter, pos2(x, y), status, tokens.ink_dim);
                x += status_w + PAD;

                let xr = rect.right() - PAD;
                let btn_rect =
                    Rect::from_center_size(pos2(xr - BTN_SIZE / 2.0, y), Vec2::splat(BTN_SIZE));

                if let Some(state) = self.analysis.filter(|s| s.is_busy()) {
                    let strip_right = btn_rect.left() - PAD;
                    if strip_right > x + 40.0 {
                        let strip_rect = Rect::from_min_max(
                            pos2(x, rect.top()),
                            pos2(strip_right, rect.bottom()),
                        );
                        if crate::analysis::paint_status_strip(
                            ui,
                            tokens,
                            self.locale,
                            state,
                            strip_rect,
                        ) {
                            strip_clicked = true;
                        }
                    }
                }

                let btn_resp = ui.allocate_rect(btn_rect, Sense::click());
                paint_console_button(
                    &painter,
                    ui.ctx(),
                    &btn_resp,
                    btn_rect,
                    tokens,
                    *self.console_open,
                );
                if btn_resp.clicked() {
                    *self.console_open = !*self.console_open;
                }
                let _ = btn_resp.on_hover_text(self.locale.t(Key::Console));
            });
        strip_clicked
    }
}

/// Paint left-aligned + vertically-centred text at `pos`. Returns the
/// drawn glyph run's width so callers can advance a cursor.
fn paint_text(painter: &Painter, pos: Pos2, text: &str, color: Rgba8) -> f32 {
    let rect = painter.text(
        pos,
        Align2::LEFT_CENTER,
        text,
        FontId::proportional(FONT_SIZE),
        color.to_color32(),
    );
    rect.width()
}

/// Paint the console-toggle button — subtle accent fill when the
/// console window is open, hover wash otherwise. Icon is glyph-centred
/// via `Align2::CENTER_CENTER`.
fn paint_console_button(
    painter: &Painter,
    ctx: &egui::Context,
    resp: &egui::Response,
    rect: Rect,
    tokens: &Tokens,
    open: bool,
) {
    let hover_t = ctx.animate_bool_with_time(resp.id, resp.hovered(), 0.08);
    if open {
        painter.rect_filled(rect, CornerRadius::same(3), tokens.accent.alpha(60).to_color32());
    } else if hover_t > 0.0 {
        let a = (140.0 * hover_t) as u8;
        painter.rect_filled(rect, CornerRadius::same(3), tokens.hair.alpha(a).to_color32());
    }
    // Accent glyph (not ink/muted grey) so the console control matches
    // the multicolored nav rail. Open = full accent on the wash; closed
    // keeps the hue at a slightly softer alpha.
    let fg = if open { tokens.accent.to_color32() } else { tokens.accent.alpha(200).to_color32() };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        ICON_MONITOR_HEART.codepoint,
        icon_font(ICON_MONITOR_HEART, BTN_SIZE - 4.0),
        fg,
    );
}

fn icon_font(icon: MaterialIcon, size: f32) -> FontId {
    FontId::new(size, icon.font_family())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_string_contains_crate_version() {
        let painted = version_text(crate_version());
        assert!(painted.contains(env!("CARGO_PKG_VERSION")));
        assert!(painted.starts_with('v'));
        assert_eq!(painted, format!("v{}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn status_bar_height_is_26pt() {
        assert_eq!(STATUS_HEIGHT, 26.0);
    }

    #[test]
    fn paints_without_a_window() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut console_open = false;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            StatusBar {
                version: crate_version(),
                status_text: None,
                console_open: &mut console_open,
                analysis: None,
                locale: Locale::En,
            }
            .show(ui, &vect_theme::NXT_DARK);
        })
        .drop_without_applying_deltas();
        assert!(!console_open);
    }
}
