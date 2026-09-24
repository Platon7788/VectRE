//! Map palette tokens onto egui's `Style`/`Visuals`.
//!
//! Called once at startup — from the shell's `resumed` hook — and any time
//! the skin swaps at runtime.

use crate::tokens::Tokens;
use egui::{CornerRadius, Stroke, Style, Visuals};

/// Apply the skin's tokens to egui's own widget palette.
///
/// Most of the app paints itself, but text selection, scrollbars and the
/// text cursor come from `Visuals`. Left at defaults they are the one thing
/// that would still look like a stock egui window.
pub fn apply(ctx: &egui::Context, t: &Tokens) {
    let mut style = Style::default();
    let mut v = Visuals::dark();
    // epaint defaults `subpixel_binning` to `true` — its own doc comment
    // admits this "lead[s] to text looking more blurry" (renders each
    // glyph at up to 4 fractional horizontal offsets for smoother kerning,
    // at the cost of sharpness). The original NxT app's Dear ImGui font
    // config does the opposite on purpose (`pixel_snap_h(true)`, no
    // sub-pixel positioning at all) — disabling it here is what actually
    // fixes the "fonts look softer than the original" comparison, not a
    // font-file or hinting difference (hinting is already on by default
    // in both and stays on).
    v.text_options.subpixel_binning = false;

    v.override_text_color = Some(t.ink.to_color32());
    v.panel_fill = t.ground.to_color32();
    v.window_fill = t.ground.to_color32();
    // Plain `egui::Window`s we don't paint custom chrome for — a
    // third-party one we can't reach into, or one of ours that stays
    // resizable/collapsible instead of going through a modal frame —
    // otherwise pick up egui's default plain grey `window_stroke`, which
    // clashes with the app's cool-toned palette. `hair` is the border
    // colour every other bordered surface in the shell already uses.
    v.window_stroke = Stroke::new(1.0, t.hair.to_color32());
    v.extreme_bg_color = t.surface.to_color32();
    v.faint_bg_color = t.surface.to_color32();
    v.selection.bg_fill = t.accent.alpha(60).to_color32();
    // Text on the selection: the pack's `selection_ink` (AA on the fill),
    // not the accent (~2:1 on its own translucent fill).
    v.selection.stroke = Stroke::new(1.0, t.selection_ink.to_color32());
    v.hyperlink_color = t.accent.to_color32();

    let radius = CornerRadius::same(t.corner as u8);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = radius;
        w.bg_fill = t.surface.to_color32();
        w.weak_bg_fill = t.surface.to_color32();
        w.bg_stroke = Stroke::new(1.0, t.hair.to_color32());
        w.fg_stroke = Stroke::new(1.0, t.ink.to_color32());
    }
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, t.accent.alpha(140).to_color32());
    v.widgets.active.bg_stroke = Stroke::new(1.0, t.accent.to_color32());

    style.visuals = v;
    style.spacing.item_spacing = egui::vec2(6.0, 6.0);

    // Tooltip policy lives here, once, for the whole app — not in a per-call
    // wrapper. The icon-only nav rail leans on tooltips to name its glyphs,
    // so shorten the hover delay from egui's default 0.5 s to feel responsive.
    style.interaction.tooltip_delay = 0.3;

    // Pin the look. The app follows the skin, not the OS theme — a window
    // that flips palette when Windows switches to light mode is not a brand,
    // it is a default.
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|s| *s = style.clone());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NXT_DARK;

    #[test]
    fn apply_does_not_need_a_window() {
        let ctx = egui::Context::default();
        apply(&ctx, &NXT_DARK);
        let style = ctx.global_style();
        assert!(!style.visuals.text_options.subpixel_binning);
        assert_eq!(style.visuals.panel_fill, NXT_DARK.ground.to_color32());
    }
}
