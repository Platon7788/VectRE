//! Thin Color32 views of [`vect_theme::NXT_DARK`].
//!
//! Analysis panes used to ship a second near-black palette (`#0e1114` /
//! `#161b20`). Every value here is taken from the same tokens as chrome
//! so those fills cannot drift again. Do not add hex literals to this file.

use egui::Color32;
use vect_theme::NXT_DARK;

#[must_use]
pub fn ground() -> Color32 {
    NXT_DARK.ground.to_color32()
}

#[must_use]
pub fn surface() -> Color32 {
    NXT_DARK.surface.to_color32()
}

/// Tab strip / inactive tab — the chrome band, not a darker private fill.
#[must_use]
pub fn chrome_bg() -> Color32 {
    NXT_DARK.chrome.to_color32()
}

#[must_use]
pub fn hair() -> Color32 {
    NXT_DARK.hair.to_color32()
}

#[must_use]
pub fn ink() -> Color32 {
    NXT_DARK.ink.to_color32()
}

#[must_use]
pub fn ink_dim() -> Color32 {
    NXT_DARK.ink_dim.to_color32()
}

#[must_use]
pub fn muted() -> Color32 {
    NXT_DARK.muted.to_color32()
}

#[must_use]
pub fn warn() -> Color32 {
    NXT_DARK.warn.to_color32()
}

#[must_use]
pub fn danger() -> Color32 {
    NXT_DARK.danger.to_color32()
}

#[must_use]
pub fn hero_crest() -> Color32 {
    NXT_DARK.hero_crest.to_color32()
}

#[must_use]
pub fn ok() -> Color32 {
    NXT_DARK.ok.to_color32()
}

#[must_use]
pub fn accent() -> Color32 {
    NXT_DARK.accent.to_color32()
}

/// Row / node selection wash. Same recipe as [`vect_theme::style::apply`].
#[must_use]
pub fn selection() -> Color32 {
    NXT_DARK.accent.alpha(60).to_color32()
}

/// Тема таблиц `egui-vtable` из тех же токенов: фон — `surface`, текст —
/// `ink` / `ink_dim`, сетка — `hair`, выделение — как у строк листинга,
/// hover — тот же акцент слабее, шапка — полоса `chrome`. Числа и адреса —
/// моноширинным 12 (как листинг), подписи — пропорциональным 12 (как
/// заголовки блоков).
#[must_use]
pub fn table_theme() -> egui_vtable::TableTheme {
    egui_vtable::TableTheme {
        bg: surface(),
        fg: ink(),
        fg_dim: ink_dim(),
        hair: hair(),
        selection: selection(),
        hover: NXT_DARK.accent.alpha(28).to_color32(),
        header_bg: chrome_bg(),
        accent: accent(),
        font_mono: egui::FontId::monospace(12.0),
        font_ui: egui::FontId::proportional(12.0),
    }
}

/// Тема листинга `egui-listing` из тех же токенов: фон — `surface`, текст —
/// `ink` / `ink_dim`, линии — `hair`, выделение и hover — как у таблиц,
/// прилипающий заголовок — полоса `chrome`, адрес — `ink_dim`, байты —
/// `muted`. Цвета классов токенов (мнемоника, регистр, число, символ, метка,
/// строка, ключевое слово, комментарий) — из `dark()` крейта: на нашем фоне
/// они читаются, а вторая палитра подсветки кода ни к чему.
#[must_use]
pub fn listing_theme() -> egui_listing::ListingTheme {
    egui_listing::ListingTheme {
        bg: surface(),
        fg: ink(),
        fg_dim: ink_dim(),
        hair: hair(),
        accent: accent(),
        selection: selection(),
        hover: NXT_DARK.accent.alpha(28).to_color32(),
        sticky_bg: chrome_bg(),
        addr: ink_dim(),
        bytes: muted(),
        arrow_active: accent(),
        progress: accent(),
        bookmark: warn(),
        ..egui_listing::ListingTheme::dark()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vect_theme::NXT_DARK;

    #[test]
    fn aliases_are_nxt_dark_not_the_old_near_black() {
        assert_eq!(ground(), NXT_DARK.ground.to_color32());
        assert_eq!(surface(), NXT_DARK.surface.to_color32());
        assert_eq!(chrome_bg(), NXT_DARK.chrome.to_color32());
        assert_eq!(hair(), NXT_DARK.hair.to_color32());
        assert_eq!(ink(), NXT_DARK.ink.to_color32());
        assert_eq!(ink_dim(), NXT_DARK.ink_dim.to_color32());
        assert_eq!(muted(), NXT_DARK.muted.to_color32());
        assert_eq!(warn(), NXT_DARK.warn.to_color32());
        assert_eq!(danger(), NXT_DARK.danger.to_color32());
        assert_eq!(hero_crest(), NXT_DARK.hero_crest.to_color32());
        assert_eq!(selection(), NXT_DARK.accent.alpha(60).to_color32());

        let old_bg = Color32::from_rgb(0x0e, 0x11, 0x14);
        let old_bg2 = Color32::from_rgb(0x16, 0x1b, 0x20);
        let old_bg3 = Color32::from_rgb(0x1c, 0x23, 0x29);
        let old_tab = Color32::from_rgb(0x12, 0x17, 0x1b);
        assert_ne!(ground(), old_bg);
        assert_ne!(surface(), old_bg2);
        assert_ne!(surface(), old_bg3);
        assert_ne!(chrome_bg(), old_tab);
        assert_eq!(ground(), Color32::from_rgb(0x2F, 0x34, 0x3E));
        assert_eq!(surface(), Color32::from_rgb(0x31, 0x35, 0x3D));
    }

    #[test]
    fn listing_theme_is_the_app_palette_with_the_crates_token_hues() {
        // Фон/текст/выделение/акцент — токены каркаса (как у таблиц);
        // цвета классов токенов — из `dark()` крейта: на нашем фоне они
        // читаются, а придумывать вторую палитру подсветки не нужно.
        let t = listing_theme();
        let dark = egui_listing::ListingTheme::dark();
        assert_eq!(t.bg, surface());
        assert_eq!(t.fg, ink());
        assert_eq!(t.fg_dim, ink_dim());
        assert_eq!(t.hair, hair());
        assert_eq!(t.accent, accent());
        assert_eq!(t.selection, selection());
        assert_eq!(t.hover, NXT_DARK.accent.alpha(28).to_color32());
        assert_eq!(t.sticky_bg, chrome_bg());
        assert_eq!(t.addr, ink_dim());
        assert_eq!(t.bytes, muted());
        assert_eq!(t.arrow_active, accent());
        assert_eq!(t.progress, accent());
        assert_eq!(t.bookmark, warn());
        for (ours, theirs) in [
            (t.mnemonic, dark.mnemonic),
            (t.register, dark.register),
            (t.immediate, dark.immediate),
            (t.address, dark.address),
            (t.symbol, dark.symbol),
            (t.label, dark.label),
            (t.string, dark.string),
            (t.keyword, dark.keyword),
            (t.punct, dark.punct),
            (t.comment, dark.comment),
            (t.plain, dark.plain),
            (t.function, dark.function),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(t.font_family, egui::FontFamily::Monospace);
        assert_eq!(t.font(12.0), egui::FontId::monospace(12.0), "the listing font as before");
    }

    #[test]
    fn table_theme_uses_the_app_palette() {
        // `egui-vtable` не изобретает цвета: таблицы красятся теми же
        // токенами, что и остальной каркас, шрифт чисел — моноширинный
        // листинга (12), заголовок — шрифт блоков (12).
        let t = table_theme();
        assert_eq!(t.bg, surface());
        assert_eq!(t.fg, ink());
        assert_eq!(t.fg_dim, ink_dim());
        assert_eq!(t.hair, hair());
        assert_eq!(t.selection, selection());
        assert_eq!(t.header_bg, chrome_bg());
        assert_eq!(t.accent, accent());
        assert_eq!(t.hover, NXT_DARK.accent.alpha(28).to_color32());
        assert_eq!(t.font_mono, egui::FontId::monospace(12.0));
        assert_eq!(t.font_ui, egui::FontId::proportional(12.0));
    }
}
