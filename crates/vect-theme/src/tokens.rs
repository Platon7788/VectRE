//! Palette tokens. Hex values inherited from E-NxT `e-nxt-theme`
//! (`crates/theme/src/tokens.rs`) so VectRE chrome matches that shell.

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
    pub cta: Rgba8,
    pub cta_ink: Rgba8,

    pub ok: Rgba8,
    pub warn: Rgba8,
    pub danger: Rgba8,

    pub hero_base: Rgba8,
    pub hero_crest: Rgba8,

    pub corner: f32,
}

/// Dark instrument panel, pinned to the original NxT app's live Dear ImGui
/// palette (`Dear-imgui-custom-mod/crate/src/theme/dark.rs`) — including the
/// background now, not just the semantic accent/status colours: `ground`
/// `BG` `#2f343e`, `surface` `BG_CHILD` `#31353d`, `hair` `BORDER` `#3f4654`,
/// `ink` `FG` `#e0e4ea`, `accent` `#5b9bd5`, `danger` `#e06060`, `warn`
/// `#d9a643`, `ok` (`SUCCESS`) `#5fb870`, `muted` (`FG_MUTED`) `#8a92a1`.
/// Previously this used a much darker, near-black "cool-industrial" ground
/// inherited from Vectcore `brand-nxt`, which had drifted from the app this
/// UI is being ported from — confirmed against screenshots of the original
/// app's actual rendered background, not just its source. Splash and the
/// analysis workspace now use these same tokens (no second near-black
/// palette in `vect-ui`).
/// `ink_dim` has no original counterpart (the original only has two text
/// tiers, `ink`/`muted`) — kept as E-NxT's own in-between tier.
pub const NXT_DARK: Tokens = Tokens {
    ground: Rgba8::rgb(0x2F, 0x34, 0x3E),
    surface: Rgba8::rgb(0x31, 0x35, 0x3D),
    hair: Rgba8::rgb(0x3F, 0x46, 0x54),
    // Original `STATUSBAR_BG` — used there for *both* `nav_colors().bg`
    // and `statusbar_colors().bg`, i.e. one shared chrome tone.
    chrome: Rgba8::rgb(0x2B, 0x2F, 0x38),

    ink: Rgba8::rgb(0xE0, 0xE4, 0xEA),
    ink_dim: Rgba8::rgb(0xA9, 0xB6, 0xC4),
    muted: Rgba8::rgb(0x8A, 0x92, 0xA1),

    accent: Rgba8::rgb(0x5B, 0x9B, 0xD5),
    cta: Rgba8::rgb(0xE9, 0xEE, 0xF4),
    cta_ink: Rgba8::rgb(0x0C, 0x10, 0x16),

    ok: Rgba8::rgb(0x5F, 0xB8, 0x70),
    warn: Rgba8::rgb(0xD9, 0xA6, 0x43),
    danger: Rgba8::rgb(0xE0, 0x60, 0x60),

    hero_base: Rgba8::rgb(0x25, 0x35, 0x46),
    hero_crest: Rgba8::rgb(0x57, 0xC4, 0xE5),

    corner: 6.0,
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
    fn nxt_dark_tokens_exist() {
        let t = NXT_DARK;
        assert_eq!(t.ground, Rgba8::rgb(0x2F, 0x34, 0x3E));
        assert_eq!(t.chrome, Rgba8::rgb(0x2B, 0x2F, 0x38));
        assert_eq!(t.danger, Rgba8::rgb(0xE0, 0x60, 0x60));
        assert_eq!(t.corner, 6.0);
        assert_eq!(t.ground.3, 255);
        assert_eq!(t.surface.3, 255);
    }
}
