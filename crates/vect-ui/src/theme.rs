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
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "первый потребитель — таблицы Сегментов/Функций (A8)")
)]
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
