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
#[derive(Debug, Clone, Copy, PartialEq)]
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
    /// Тёмная палитра (`ThemePalette::is_dark`): мосты и `Visuals` пака
    /// выбирают по нему свои пресеты.
    pub is_dark: bool,
}

/// Токен пака в наш `Rgba8` (тот же смысл, другой тип).
const fn rgba(c: egui_theme::Rgba8) -> Rgba8 {
    Rgba8(c.0, c.1, c.2, c.3)
}

/// Наш `Rgba8` обратно в токен пака.
const fn kit(c: Rgba8) -> egui_theme::Rgba8 {
    egui_theme::Rgba8(c.0, c.1, c.2, c.3)
}

impl Tokens {
    /// Токены из палитры пака: поля `ThemePalette` один в один; полей,
    /// которых в палитре нет, — выводятся из неё (см. [`NXT_DARK`]).
    #[must_use]
    pub const fn from_palette(p: &egui_theme::ThemePalette) -> Self {
        Self {
            ground: rgba(p.ground),
            surface: rgba(p.surface),
            hair: rgba(p.hair),
            chrome: rgba(p.well),
            ink: rgba(p.ink),
            ink_dim: rgba(p.ink_dim),
            muted: rgba(p.muted),
            accent: rgba(p.accent),
            selection_ink: rgba(p.selection_ink),
            cta: rgba(p.cta),
            cta_ink: rgba(p.cta_ink),
            ok: rgba(p.ok),
            warn: rgba(p.warn),
            danger: rgba(p.danger),
            hero_base: rgba(p.surface),
            hero_crest: Rgba8::rgb(0x8A, 0xB0, 0xD0),
            corner: p.corner,
            is_dark: p.is_dark,
        }
    }

    /// Палитра пака, из которой собраны токены (обратное
    /// [`Self::from_palette`]): из неё строятся `Visuals` ([`crate::apply`]),
    /// мосты виджетных тем и смысловые цвета ([`crate::Semantic`]).
    #[must_use]
    pub const fn palette(&self) -> egui_theme::ThemePalette {
        egui_theme::ThemePalette {
            ground: kit(self.ground),
            surface: kit(self.surface),
            well: kit(self.chrome),
            hair: kit(self.hair),
            ink: kit(self.ink),
            ink_dim: kit(self.ink_dim),
            muted: kit(self.muted),
            accent: kit(self.accent),
            selection_ink: kit(self.selection_ink),
            cta: kit(self.cta),
            cta_ink: kit(self.cta_ink),
            ok: kit(self.ok),
            warn: kit(self.warn),
            danger: kit(self.danger),
            corner: self.corner,
            is_dark: self.is_dark,
        }
    }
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
///   собственный «гребень» hero-баннера и подсказки-иконки, заметно
///   отличный от `accent`, но в его же голубой семье, чтобы баннер не жил
///   чужой палитрой.
///
/// Значения `cta`/`cta_ink` совпадают с `accent`/белым текстом на акценте
/// пака.
pub const NXT_DARK: Tokens = Tokens::from_palette(&egui_theme_night_rider::PALETTE);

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
        assert!(t.is_dark);
    }

    #[test]
    fn the_palette_round_trips_through_tokens() {
        let p = egui_theme_night_rider::PALETTE;
        let back = Tokens::from_palette(&p).palette();
        for (a, b) in [
            (back.ground, p.ground),
            (back.surface, p.surface),
            (back.well, p.well),
            (back.hair, p.hair),
            (back.ink, p.ink),
            (back.ink_dim, p.ink_dim),
            (back.muted, p.muted),
            (back.accent, p.accent),
            (back.selection_ink, p.selection_ink),
            (back.cta, p.cta),
            (back.cta_ink, p.cta_ink),
            (back.ok, p.ok),
            (back.warn, p.warn),
            (back.danger, p.danger),
        ] {
            assert_eq!(a, b);
        }
        assert_eq!((back.corner, back.is_dark), (p.corner, p.is_dark));
    }
}
