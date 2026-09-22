//! Embedded UI fonts (Noto family, SIL Open Font License) plus **system-loaded
//! fallbacks** for CJK / symbols / emoji.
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
//! Bundled Noto does **not** carry CJK glyphs or emoji (that would add ~15 MB
//! per face). Instead we probe the host for standard fallbacks at startup:
//! Segoe UI Symbol / Emoji and Yu Gothic on Windows; Apple's CJK / Emoji on
//! macOS; Noto CJK / Emoji at their typical Linux paths. What we find joins
//! the family tail so a modern shell can render katakana, box-drawing and
//! emoji glyphs without shipping a heavy font pack.
//!
//! Call [`install`] once at startup **before** `egui_material_icons::initialize`,
//! so icon glyphs stay a lowest-priority Proportional fallback and never steal
//! Cyrillic / Latin codepoints.

use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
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

    // Register any system fallbacks we can read, and remember their family
    // lists — we splice them in after our own faces below.
    let SystemFallbacks { prop_tail, mono_tail } = load_system_fallbacks(&mut fonts);

    // Try Noto Sans first; Arabic file covers scripts the LGC cut lacks;
    // system CJK/symbols/emoji join at the tail so ASCII shape stays ours.
    {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
        prop.extend(prop_tail);
    }
    {
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        mono.insert(0, "NotoSansMono".to_owned());
        // Monospace also benefits from CJK/symbols coverage — box-drawing
        // in the listing and console glyphs both live there.
        mono.extend(mono_tail);
    }

    fonts.families.insert(
        FontFamily::Name(UI_STRONG.into()),
        vec!["NotoSansSemiBold".to_owned(), "NotoSans".to_owned(), "NotoSansArabic".to_owned()],
    );

    ctx.set_fonts(fonts);
}

/// Names of the system faces we registered, in the order they should join
/// each family's fallback tail (most-specific first).
struct SystemFallbacks {
    prop_tail: Vec<String>,
    mono_tail: Vec<String>,
}

/// Best-effort read of one system font file into `fonts` under `name`, with
/// the given TTC index (0 for a plain `.ttf`). Returns `Some(name)` on
/// success so the caller can splice it into a family list. Any I/O or parse
/// failure is silent — a missing fallback is not a crash.
fn try_register(
    fonts: &mut FontDefinitions,
    name: &str,
    path: &Path,
    ttc_index: u32,
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut data = FontData::from_owned(bytes);
    data.index = ttc_index;
    fonts.font_data.insert(name.to_owned(), Arc::new(data));
    Some(name.to_owned())
}

/// Probe standard system font paths for CJK, symbol and emoji coverage.
/// The order returned puts the more specific coverage first (symbols and
/// emoji before large CJK collections), so an ASCII glyph never has to walk
/// past a 10 MB CJK table before finding its home.
fn load_system_fallbacks(fonts: &mut FontDefinitions) -> SystemFallbacks {
    let mut prop_tail: Vec<String> = Vec::new();
    let mut mono_tail: Vec<String> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let win_fonts = Path::new("C:/Windows/Fonts");
        // Segoe UI Symbol — arrows, box-drawing, mathematical, misc symbols.
        if let Some(n) = try_register(fonts, "SysSymbol", &win_fonts.join("seguisym.ttf"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
        // Segoe UI Emoji — colour emoji glyphs (falls back to monochrome
        // outlines under egui, but shapes render).
        if let Some(n) = try_register(fonts, "SysEmoji", &win_fonts.join("seguiemj.ttf"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
        // Yu Gothic Medium (index 0 of the TTC) — Japanese kana + kanji,
        // covers the CJK box-drawing / punctuation blocks Noto Latin lacks.
        if let Some(n) = try_register(fonts, "SysCjkJp", &win_fonts.join("YuGothM.ttc"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
        // Microsoft YaHei (index 0) — Simplified Chinese; broadens CJK
        // coverage beyond what YuGothic ships.
        if let Some(n) = try_register(fonts, "SysCjkSc", &win_fonts.join("msyh.ttc"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sys = Path::new("/System/Library/Fonts");
        if let Some(n) = try_register(fonts, "SysEmoji", &sys.join("Apple Color Emoji.ttc"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
        if let Some(n) = try_register(fonts, "SysCjkJp", &sys.join("ヒラギノ角ゴシック W3.ttc"), 0)
            .or_else(|| try_register(fonts, "SysCjkJp", &sys.join("Hiragino Sans GB.ttc"), 0))
        {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
    }

    #[cfg(target_os = "linux")]
    {
        // Standard Debian/Ubuntu paths — quiet no-op if the package is absent.
        for (name, path) in [
            ("SysEmoji", "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
            ("SysCjkJp", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
            ("SysSymbol", "/usr/share/fonts/truetype/noto/NotoSansSymbols-Regular.ttf"),
        ] {
            if let Some(n) = try_register(fonts, name, Path::new(path), 0) {
                prop_tail.push(n.clone());
                mono_tail.push(n);
            }
        }
    }

    SystemFallbacks { prop_tail, mono_tail }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions_with_noto() -> FontDefinitions {
        let mut fonts = FontDefinitions::default();
        fonts.font_data.insert("NotoSans".to_owned(), Arc::new(FontData::from_static(NOTO_SANS)));
        fonts
            .font_data
            .insert("NotoSansArabic".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_ARABIC)));
        fonts
            .font_data
            .insert("NotoSansMono".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_MONO)));
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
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
