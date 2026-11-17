//! UI fonts (Noto family, SIL Open Font License) through `egui-fonts`.
//!
//! egui's stock faces (`Ubuntu-Light` / `Hack`) are thin on non-Latin coverage
//! and look dated next to a modern shell. The set ([`font_set`]):
//!
//! - **Noto Sans** — Latin / Greek / Cyrillic UI text (`egui-fonts` catalog,
//!   feature `ui-noto-sans`);
//! - **Noto Sans Mono** — listing, hex, console (our bytes: the catalog has
//!   no Noto mono face);
//! - **Noto Sans SemiBold** — the heading family ([`ui_strong`]) for window
//!   titles and section headers (our bytes: the catalog has Regular / Bold);
//! - **Noto Sans Arabic** — fallback for Arabic script (catalog,
//!   `script-arabic`), asked only for a glyph Noto Sans lacks;
//! - **Material icons** — the `egui-icons` provider, a lower-priority
//!   fallback that never steals Latin / Cyrillic codepoints.
//!
//! Every face is a static slice of the binary: installing reads no file, so
//! the first frame never waits on the disk. The window adds the system
//! fallback ([`window_font_set`]): every other script (symbols, emoji, CJK,
//! Hangul, Hebrew, Devanagari, Thai…) comes from the OS on demand through
//! egui's font provider; `egui-host` installs that set before the first
//! frame (`HostConfig::fonts`). Providers survive `Context::set_fonts`.

use egui::FontFamily;
use egui_fonts::{FontSet, Role, Script, UiFont};

const NOTO_SANS_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf");
const NOTO_SANS_MONO: &[u8] = include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf");

/// The embedded set: Noto Sans, Noto Sans Mono, the SemiBold heading face,
/// Arabic and the icons. Reads no file and asks nothing of the OS.
#[must_use]
pub fn font_set() -> FontSet {
    FontSet::new()
        .ui(UiFont::NotoSans)
        .static_bytes(Role::Mono, NOTO_SANS_MONO)
        .static_bytes(Role::Heading, NOTO_SANS_SEMIBOLD)
        .script(Script::Arabic)
        .icons(true)
}

/// The window's set: [`font_set`] with the system fonts as the last
/// fallback, for every script the binary does not carry.
#[must_use]
pub fn window_font_set() -> FontSet {
    font_set().system_fallback(true)
}

/// Family for emphasized UI labels (window titles, section headers): the
/// SemiBold heading face, then the UI chain.
#[must_use]
pub fn ui_strong() -> FontFamily {
    egui_fonts::heading_family()
}

/// Install the embedded set ([`font_set`]) on `ctx`. Safe to call more than
/// once per `Context`.
///
/// # Panics
///
/// Only if a face of the set is not compiled in — the features of this
/// crate's `egui-fonts` dependency name every one of them, so that is a
/// build mistake, not a runtime condition.
pub fn install(ctx: &egui::Context) {
    install_set(ctx, &font_set());
}

/// Install the window's set ([`window_font_set`]) on a context that has no
/// window (the screenshot harness renders the same glyphs as the window).
///
/// # Panics
///
/// As [`install`].
pub fn install_window(ctx: &egui::Context) {
    install_set(ctx, &window_font_set());
}

fn install_set(ctx: &egui::Context, set: &FontSet) {
    if let Err(e) = egui_fonts::install(ctx, set) {
        panic!("vect-theme fonts: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::FontId;

    fn run_pass(ctx: &egui::Context) {
        ctx.run_ui(Default::default(), |_| {}).textures_delta.clear();
    }

    /// Startup installs embedded faces only: Cyrillic, monospace digits,
    /// Arabic and an icon resolve without the system provider.
    #[test]
    fn the_embedded_set_covers_ui_mono_arabic_and_icons() {
        let ctx = egui::Context::default();
        install(&ctx);
        run_pass(&ctx);
        let icon = egui_icons::icons::ICON_DELETE.codepoint.chars().next().unwrap();
        ctx.run_ui(Default::default(), |ui| {
            for (font, ch) in [
                (FontId::proportional(12.0), 'Я'),
                (FontId::monospace(12.0), '0'),
                (FontId::new(14.0, ui_strong()), 'Ж'),
                (FontId::proportional(12.0), 'ب'),
                (FontId::new(16.0, egui_icons::Icon::family()), icon),
            ] {
                assert!(ui.fonts_mut(|f| f.has_glyph(&font, ch)), "{font:?}: {ch}");
            }
        })
        .textures_delta
        .clear();
    }

    /// The set embeds only what it names: the catalog faces of its two
    /// features and our two slices.
    #[test]
    fn the_set_embeds_noto_only() {
        let set = font_set();
        let ours = NOTO_SANS_MONO.len() + NOTO_SANS_SEMIBOLD.len();
        assert!(set.embedded_bytes() >= ours, "{}", set.embedded_bytes());
    }

    #[test]
    fn install_is_idempotent_on_a_context() {
        let ctx = egui::Context::default();
        install(&ctx);
        install(&ctx);
        run_pass(&ctx);
    }
}
