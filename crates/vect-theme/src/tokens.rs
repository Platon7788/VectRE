//! Palette tokens. Источник цветов — пак `Night Rider` из
//! `egui-custom-mods/Theme/NightRider`: наши поля `ground/surface/hair/ink/…`
//! берутся из `egui_theme_night_rider::PALETTE`, а несемантические
//! (`chrome`, `hero_base`, `hero_crest`) выводятся из того же пака (`well`,
//! `surface`, `accent`) — чтобы весь каркас крутился на одной палитре и не
//! разъезжался при её смене.

use egui::Color32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgba8(pub u8, pub u8, pub u8, pub u8);

impl Rgba8 {
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(r, g, b, 255)
    }

    #[must_use]
    pub const fn alpha(self, a: u8) -> Self {
        Self(self.0, self.1, self.2, a)
    }

    #[must_use]
    pub fn to_color32(self) -> Color32 {
        Color32::from_rgba_unmultiplied(self.0, self.1, self.2, self.3)
    }
}

/// The full palette. `Tokens` intentionally exposes every field as `pub` —
/// this is a data record, not an object, and pattern-matching on it is how
/// the style layer maps semantic roles onto egui `Visuals`.
#[derive(Debug, Clone, Copy)]
pub struct Tokens {
    pub ground: Rgba8,
    pub surface: Rgba8,
    pub hair: Rgba8,
    /// The app-chrome band — titlebar, status bar, nav rail. One tone
    /// darker than `ground`/`surface` so those bands read as a distinct
    /// frame around the content instead of blending into it.
    pub chrome: Rgba8,

    pub ink: Rgba8,
    pub ink_dim: Rgba8,
    pub muted: Rgba8,

    pub accent: Rgba8,
    /// Text / caret on the selection fill (`accent` α60). Pack token, AA
    /// contrast (≥ 4.5:1) on it — the accent itself was ~2:1 there.
    pub selection_ink: Rgba8,
    pub cta: Rgba8,
    pub cta_ink: Rgba8,

    pub ok: Rgba8,
    pub warn: Rgba8,
    pub danger: Rgba8,

    pub hero_base: Rgba8,
    pub hero_crest: Rgba8,

    pub corner: f32,
}

/// Токены Night Rider: чарколь `#20/30/1A/48` (`ground/surface/well/hair`) с
/// приглушённым стальным акцентом `#476BA2`. Значения физически берутся из
/// `egui_theme_night_rider::PALETTE` — источник истины один. Поля, которых
/// нет в `ThemePalette`, выводятся из той же палитры:
///
/// - `chrome` — та же полоса, что `well` (глубокий тон под статус-бар/шапки
///   таблиц): темнее `ground` и `surface`, отделяет каркасные ленты от
///   контента, как раньше делал `STATUSBAR_BG` E-NxT.
/// - `hero_base` — `surface` (та же приподнятая карточка, что везде).
/// - `hero_crest` — светло-стальной оттенок из семьи акцента (`#8AB0D0`):
///   собственный «гребень» hero-баннера и подсказки-иконки (например,
///   `NavItem::Strings`), заметно отличный от `accent`, но в его же
///   голубой семье, чтобы баннер не жил чужой палитрой.
///
/// Значения `cta`/`cta_ink` совпадают с `accent`/белым текстом на акценте
/// пака.
pub const NXT_DARK: Tokens = {
    let p = &egui_theme_night_rider::PALETTE;
    Tokens {
        ground: Rgba8(p.ground.0, p.ground.1, p.ground.2, p.ground.3),
        surface: Rgba8(p.surface.0, p.surface.1, p.surface.2, p.surface.3),
        hair: Rgba8(p.hair.0, p.hair.1, p.hair.2, p.hair.3),
        chrome: Rgba8(p.well.0, p.well.1, p.well.2, p.well.3),

        ink: Rgba8(p.ink.0, p.ink.1, p.ink.2, p.ink.3),
        ink_dim: Rgba8(p.ink_dim.0, p.ink_dim.1, p.ink_dim.2, p.ink_dim.3),
        muted: Rgba8(p.muted.0, p.muted.1, p.muted.2, p.muted.3),

        accent: Rgba8(p.accent.0, p.accent.1, p.accent.2, p.accent.3),
        selection_ink: Rgba8(
            p.selection_ink.0,
            p.selection_ink.1,
            p.selection_ink.2,
            p.selection_ink.3,
        ),
        cta: Rgba8(p.cta.0, p.cta.1, p.cta.2, p.cta.3),
        cta_ink: Rgba8(p.cta_ink.0, p.cta_ink.1, p.cta_ink.2, p.cta_ink.3),

        ok: Rgba8(p.ok.0, p.ok.1, p.ok.2, p.ok.3),
        warn: Rgba8(p.warn.0, p.warn.1, p.warn.2, p.warn.3),
        danger: Rgba8(p.danger.0, p.danger.1, p.danger.2, p.danger.3),

        hero_base: Rgba8(p.surface.0, p.surface.1, p.surface.2, p.surface.3),
        hero_crest: Rgba8::rgb(0x8A, 0xB0, 0xD0),

        corner: p.corner,
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgb_is_opaque() {
        assert_eq!(Rgba8::rgb(0x0C, 0x10, 0x16), Rgba8(0x0C, 0x10, 0x16, 255));
    }

    #[test]
    fn alpha_changes_only_the_alpha_channel() {
        assert_eq!(Rgba8::rgb(10, 20, 30).alpha(128), Rgba8(10, 20, 30, 128));
    }

    #[test]
    fn to_color32_keeps_alpha_and_premultiplies() {
        let c = Rgba8(255, 255, 255, 128).to_color32();
        assert_eq!(c.a(), 128);
        // Premultiplied: no channel may exceed the alpha.
        assert!(c.r() <= 128 && c.g() <= 128 && c.b() <= 128);
        // Fully opaque round-trips exactly.
        let o = Rgba8::rgb(0x57, 0xC4, 0xE5).to_color32();
        assert_eq!((o.r(), o.g(), o.b(), o.a()), (0x57, 0xC4, 0xE5, 255));
    }

    #[test]
    fn nxt_dark_tracks_night_rider_pack_field_for_field() {
        // `NXT_DARK` — не хардкод, а слепок `egui_theme_night_rider::PALETTE`
        // c нашими доп. полями, выведенными из той же палитры. Тест ловит
        // расхождение, если апстрим пака поменяет цвет: у нас не должно быть
        // «отставшей» копии.
        let t = NXT_DARK;
        let p = &egui_theme_night_rider::PALETTE;
        for (ours, theirs) in [
            (t.ground, p.ground),
            (t.surface, p.surface),
            (t.hair, p.hair),
            (t.chrome, p.well),
            (t.ink, p.ink),
            (t.ink_dim, p.ink_dim),
            (t.muted, p.muted),
            (t.accent, p.accent),
            (t.selection_ink, p.selection_ink),
            (t.cta, p.cta),
            (t.cta_ink, p.cta_ink),
            (t.ok, p.ok),
            (t.warn, p.warn),
            (t.danger, p.danger),
            (t.hero_base, p.surface),
        ] {
            assert_eq!((ours.0, ours.1, ours.2, ours.3), (theirs.0, theirs.1, theirs.2, theirs.3));
        }
        assert_eq!(t.corner, p.corner);
        // Стальной акцент Night Rider (`#476BA2`) — обязательный признак пака.
        assert_eq!(t.accent, Rgba8::rgb(0x47, 0x6B, 0xA2));
        // `hero_crest` — светло-стальной из семьи accent, но отличный от него,
        // иначе баннер / иконка Strings совпали бы с обычным акцентом.
        assert_eq!(t.hero_crest, Rgba8::rgb(0x8A, 0xB0, 0xD0));
        assert_ne!(t.hero_crest, t.accent);
        assert_eq!(t.ground.3, 255);
        assert_eq!(t.surface.3, 255);
    }
}
