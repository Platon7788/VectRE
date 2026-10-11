//! Map palette tokens onto egui's `Style`/`Visuals`.
//!
//! Called once at startup — from the shell's `resumed` hook — and any time
//! the skin swaps at runtime.

use crate::tokens::Tokens;
use egui::Style;

/// Apply the skin's tokens to egui's own widget palette.
///
/// Most of the app paints itself, but text selection, scrollbars, menus,
/// buttons and the text cursor come from `Visuals`. Left at defaults they
/// are the one thing that would still look like a stock egui window.
pub fn apply(ctx: &egui::Context, t: &Tokens) {
    let style = style(t);
    // Pin the look. The app follows the skin, not the OS theme — a window
    // that flips palette when Windows switches to light mode is not a brand,
    // it is a default.
    ctx.set_theme(egui_theme::preference(&t.palette()));
    ctx.all_styles_mut(|s| *s = style.clone());
}

/// The app's `Style` (UI-6, UIB-3): the pack's own `Visuals`
/// (`egui_theme::style_onto` — fills, strokes and text per widget state,
/// windows, menus, selection, all from the palette) plus our three tweaks
/// on top: crisp glyphs, our item spacing, a shorter tooltip delay.
#[must_use]
pub fn style(t: &Tokens) -> Style {
    let mut style = Style::default();
    egui_theme::style_onto(&mut style, &t.palette());
    // epaint defaults `subpixel_binning` to `true` — its own doc comment
    // admits this "lead[s] to text looking more blurry" (each glyph at up to
    // 4 fractional horizontal offsets). The original NxT app's Dear ImGui
    // font config does the opposite on purpose (`pixel_snap_h(true)`);
    // disabling it here is what fixes the "fonts look softer than the
    // original" comparison, not a font-file or hinting difference.
    style.visuals.text_options.subpixel_binning = false;
    style.spacing.item_spacing = egui::vec2(6.0, 6.0);
    // Tooltip policy lives here, once, for the whole app — not in a per-call
    // wrapper. The icon-only nav rail leans on tooltips to name its glyphs,
    // so shorten the hover delay from egui's default 0.5 s.
    style.interaction.tooltip_delay = 0.3;
    style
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

    /// The visuals are the kit's for the palette, field for field; only our
    /// three tweaks differ from `egui_theme::style`.
    #[test]
    fn the_style_is_the_kit_style_plus_our_three_tweaks() {
        let ours = style(&NXT_DARK);
        let mut kit = egui_theme::style(&NXT_DARK.palette());
        kit.visuals.text_options.subpixel_binning = false;
        kit.spacing.item_spacing = egui::vec2(6.0, 6.0);
        kit.interaction.tooltip_delay = 0.3;
        assert_eq!(format!("{:?}", ours.visuals), format!("{:?}", kit.visuals));
        assert_eq!(ours.spacing.item_spacing, kit.spacing.item_spacing);
        assert!((ours.interaction.tooltip_delay - 0.3).abs() < f32::EPSILON);
        // Text on the selection is the pack's `selection_ink` (AA on the fill).
        assert_eq!(ours.visuals.selection.stroke.color, NXT_DARK.selection_ink.to_color32());
    }
}
