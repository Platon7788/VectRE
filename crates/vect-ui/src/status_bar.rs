//! Bottom status bar. Left → right:
//! - version + separator
//! - free-form status text
//! - (right-anchored) Console toggle button
//! - (left of it, MG-6) «MCP» dot with the call count of the last 60 s while
//!   the GUI MCP host is running; click opens the Console on the MCP channel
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

/// Радиус точки «MCP».
const DOT_R: f32 = 3.5;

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
    /// Mutable reference to the shell's console-window open flag. Task 4
    /// will open the modal; this task only paints the button and flips
    /// the bool.
    pub console_open: &'a mut bool,
    /// MG-6: GUI-хост MCP слушает — вызовов за последние 60 с; `None` —
    /// хост выключен, точки нет.
    pub mcp: Option<u32>,
    /// Клик по точке «MCP» — открыть консоль на канале MCP.
    pub open_mcp: &'a mut bool,
    /// MCP-1: подпись «Агенты» (за кем следует пользователь); `None` — нет.
    pub agents: Option<&'a str>,
    /// Клик по «Агенты» — открыть/закрыть панель агентов.
    pub toggle_agents: &'a mut bool,
    pub locale: Locale,
}

impl StatusBar<'_> {
    pub fn show(&mut self, ui: &mut Ui, tokens: &Tokens) {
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
                paint_text(&painter, pos2(x, y), status, tokens.ink_dim);

                let xr = rect.right() - PAD;
                let btn_rect =
                    Rect::from_center_size(pos2(xr - BTN_SIZE / 2.0, y), Vec2::splat(BTN_SIZE));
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

                if let Some(calls) = self.mcp {
                    let label = format!("MCP {calls}");
                    let galley = painter.layout_no_wrap(
                        label.clone(),
                        FontId::proportional(FONT_SIZE),
                        tokens.ink_dim.to_color32(),
                    );
                    let w = DOT_R * 2.0 + 5.0 + galley.size().x;
                    let right = btn_rect.left() - PAD;
                    let rect = Rect::from_min_max(
                        pos2(right - w - 4.0, rect.top() + 3.0),
                        pos2(right + 4.0, rect.bottom() - 3.0),
                    );
                    let resp = ui.allocate_rect(rect, Sense::click());
                    if resp.hovered() {
                        painter.rect_filled(
                            rect,
                            CornerRadius::same(3),
                            tokens.hair.alpha(140).to_color32(),
                        );
                    }
                    // Зелёная — вызовы за минуту были, приглушённая — тишина.
                    let dot = if calls > 0 { tokens.ok } else { tokens.muted };
                    let x0 = right - w;
                    painter.circle_filled(pos2(x0 + DOT_R, y + 1.0), DOT_R, dot.to_color32());
                    paint_text(&painter, pos2(x0 + DOT_R * 2.0 + 5.0, y), &label, tokens.ink_dim);
                    if resp.clicked() {
                        *self.open_mcp = true;
                    }
                    let hint = self.locale.t(Key::McpStatusHint).replace("{n}", &calls.to_string());
                    let _ = resp.on_hover_text(hint);
                    // MCP-1: «Агенты» — левее точки MCP.
                    if let Some(label) = self.agents {
                        let galley = painter.layout_no_wrap(
                            label.to_owned(),
                            FontId::proportional(FONT_SIZE),
                            tokens.ink_dim.to_color32(),
                        );
                        let right = x0 - PAD;
                        let w = galley.size().x;
                        let chip = Rect::from_min_max(
                            pos2(right - w - 4.0, rect.top() + 3.0),
                            pos2(right + 4.0, rect.bottom() - 3.0),
                        );
                        let resp = ui.allocate_rect(chip, Sense::click());
                        if resp.hovered() {
                            painter.rect_filled(
                                chip,
                                CornerRadius::same(3),
                                tokens.hair.alpha(140).to_color32(),
                            );
                        }
                        paint_text(&painter, pos2(right - w, y), label, tokens.ink_dim);
                        if resp.clicked() {
                            *self.toggle_agents = true;
                        }
                        let _ = resp.on_hover_text(self.locale.t(Key::AgentsPanelHint));
                    }
                }
            });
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
        let mut open_mcp = false;
        let mut toggle_agents = false;
        // Без хоста и с ним (точка «MCP» с числом вызовов, «Агенты»).
        for mcp in [None, Some(0), Some(42)] {
            ctx.run_ui(egui::RawInput::default(), |ui| {
                StatusBar {
                    version: crate_version(),
                    status_text: None,
                    console_open: &mut console_open,
                    mcp,
                    open_mcp: &mut open_mcp,
                    agents: mcp.map(|_| "Agents"),
                    toggle_agents: &mut toggle_agents,
                    locale: Locale::En,
                }
                .show(ui, &vect_theme::NXT_DARK);
            })
            .drop_without_applying_deltas();
        }
        assert!(!console_open && !open_mcp && !toggle_agents);
    }
}
