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
//! Call [`install`] once at startup **before** `egui_material_icons::initialize`,
//! so icon glyphs stay a lowest-priority Proportional fallback and never steal
//! Cyrillic / Latin codepoints.

use egui::{FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

const NOTO_SANS: &[u8] = include_bytes!("../assets/fonts/NotoSans-Regular.ttf");
const NOTO_SANS_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf");
const NOTO_SANS_ARABIC: &[u8] = include_bytes!("../assets/fonts/NotoSansArabic-Regular.ttf");
const NOTO_SANS_MONO: &[u8] = include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf");

/// Named family for emphasized UI labels (modal titles, section headers).
pub const UI_STRONG: &str = "ui-strong";

/// Install Noto as the app's primary fonts. Safe to call once per `Context`.
pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "NotoSans".to_owned(),
        Arc::new(FontData::from_static(NOTO_SANS)),
    );
    fonts.font_data.insert(
        "NotoSansSemiBold".to_owned(),
        Arc::new(FontData::from_static(NOTO_SANS_SEMIBOLD)),
    );
    fonts.font_data.insert(
        "NotoSansArabic".to_owned(),
        Arc::new(FontData::from_static(NOTO_SANS_ARABIC)),
    );
    fonts.font_data.insert(
        "NotoSansMono".to_owned(),
        Arc::new(FontData::from_static(NOTO_SANS_MONO)),
    );

    // Try Noto Sans first; Arabic file covers scripts the LGC cut lacks;
    // stock Ubuntu / emoji remain as further fallbacks.
    {
        let prop = fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
    }
    {
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        mono.insert(0, "NotoSansMono".to_owned());
    }

    fonts.families.insert(
        FontFamily::Name(UI_STRONG.into()),
        vec![
            "NotoSansSemiBold".to_owned(),
            "NotoSans".to_owned(),
            "NotoSansArabic".to_owned(),
        ],
    );

    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions_with_noto() -> FontDefinitions {
        let mut fonts = FontDefinitions::default();
        fonts.font_data.insert(
            "NotoSans".to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS)),
        );
        fonts.font_data.insert(
            "NotoSansArabic".to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_ARABIC)),
        );
        fonts.font_data.insert(
            "NotoSansMono".to_owned(),
            Arc::new(FontData::from_static(NOTO_SANS_MONO)),
        );
        let prop = fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        mono.insert(0, "NotoSansMono".to_owned());
        fonts
    }

    #[test]
    fn noto_is_proportional_and_monospace_primary() {
        let fonts = definitions_with_noto();
        let prop = &fonts.families[&FontFamily::Proportional];
        assert_eq!(prop[0], "NotoSans");
        assert_eq!(prop[1], "NotoSansArabic");
        let mono = &fonts.families[&FontFamily::Monospace];
        assert_eq!(mono[0], "NotoSansMono");
    }

    #[test]
    fn install_is_idempotent_on_a_context() {
        let ctx = egui::Context::default();
        install(&ctx);
        install(&ctx);
    }
}
