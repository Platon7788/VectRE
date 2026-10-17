//! Embedded UI fonts (Noto family, SIL Open Font License).
//!
//! egui's stock faces (`Ubuntu-Light` / `Hack`) are thin on non-Latin coverage
//! and look dated next to a modern shell. We install Noto as the primary
//! proportional and monospace families:
//!
//! - **Noto Sans** — Latin / Greek / Cyrillic UI text
//! - **Noto Sans Arabic** — Arabic (and related) fallback for RTL scripts
//! - **Noto Sans Mono** — listing, hex, console
//! - **Noto Sans SemiBold** — optional `FontFamily::Name("ui-strong")` for titles
//!
//! [`install`] touches **embedded fonts only** — zero file reads — so the
//! first frame never waits on the disk. Every other script (symbols, emoji,
//! CJK, Hangul, Hebrew, Devanagari, Thai…) comes from the system on demand
//! through egui 0.37's official font provider, installed by the window
//! (`egui_host::fonts::install`, EGUI-37). Until EGUI-37 this crate kept
//! its own table of system faces and a background loader (THM-2); the
//! provider replaces both and survives `set_fonts`.
//!
//! Resulting order for `Proportional` (and likewise `Monospace`):
//!
//! 1. Noto Sans (Mono), Noto Sans Arabic — embedded, from [`install`];
//! 2. egui's built-ins — `Ubuntu-Light`/`Hack` and `egui-icons` (egui
//!    feature `default_fonts`; egui 0.37 no longer bundles an emoji face);
//! 3. Material icons (`egui_material_icons::initialize`, called after
//!    [`install`]);
//! 4. system faces found by the provider, per missing glyph.
//!
//! Call [`install`] once at startup **before** `egui_material_icons::initialize`,
//! so icon glyphs stay a lower-priority fallback and never steal Cyrillic /
//! Latin codepoints.

use egui::{FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

const NOTO_SANS: &[u8] = include_bytes!("../assets/fonts/NotoSans-Regular.ttf");
const NOTO_SANS_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf");
const NOTO_SANS_ARABIC: &[u8] = include_bytes!("../assets/fonts/NotoSansArabic-Regular.ttf");
const NOTO_SANS_MONO: &[u8] = include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf");

/// Named family for emphasized UI labels (modal titles, section headers).
pub const UI_STRONG: &str = "ui-strong";

/// Install the embedded fonts as the app's primary faces. Reads no files.
/// Safe to call more than once per `Context`.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(embedded_definitions());
}

/// egui's defaults with Noto spliced in front: Noto, then Arabic, then the
/// built-ins (Ubuntu/Hack, egui-icons) as the tail.
fn embedded_definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert("NotoSans".to_owned(), Arc::new(FontData::from_static(NOTO_SANS)));
    fonts
        .font_data
        .insert("NotoSansSemiBold".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_SEMIBOLD)));
    fonts
        .font_data
        .insert("NotoSansArabic".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_ARABIC)));
    fonts
        .font_data
        .insert("NotoSansMono".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_MONO)));

    {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
    }
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "NotoSansMono".to_owned());

    fonts.families.insert(
        FontFamily::Name(UI_STRONG.into()),
        vec!["NotoSansSemiBold".to_owned(), "NotoSans".to_owned(), "NotoSansArabic".to_owned()],
    );
    fonts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_pass(ctx: &egui::Context) {
        ctx.run_ui(Default::default(), |_| {}).textures_delta.clear();
    }

    #[test]
    fn noto_is_proportional_and_monospace_primary() {
        let fonts = embedded_definitions();
        let prop = &fonts.families[&FontFamily::Proportional];
        assert_eq!(prop[..2], ["NotoSans", "NotoSansArabic"]);
        // egui's built-ins stay as the tail (0.37: Ubuntu-Light, egui-icons;
        // emoji come from the system provider).
        assert!(prop.iter().any(|n| n == "Ubuntu-Light"), "{prop:?}");
        let mono = &fonts.families[&FontFamily::Monospace];
        assert_eq!(mono[0], "NotoSansMono");
    }

    /// Startup installs embedded faces only: every face is a static slice
    /// of the binary, nothing is read from disk.
    #[test]
    fn install_reads_no_file() {
        let fonts = embedded_definitions();
        let ours = ["NotoSans", "NotoSansSemiBold", "NotoSansArabic", "NotoSansMono"];
        for name in ours {
            assert!(fonts.font_data.contains_key(name), "{name}");
        }
        let defaults = FontDefinitions::default();
        assert_eq!(fonts.font_data.len(), defaults.font_data.len() + ours.len());
    }

    #[test]
    fn install_is_idempotent_on_a_context() {
        let ctx = egui::Context::default();
        install(&ctx);
        install(&ctx);
        run_pass(&ctx);
    }
}
