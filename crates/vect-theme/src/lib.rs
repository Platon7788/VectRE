//! Palette tokens and their mapping onto egui's `Style`/`Visuals`.
//!
//! All colours live in one place. Widgets pull tokens by name, so a new skin
//! repaints the whole window without a single widget knowing.

#![forbid(unsafe_code)]

pub mod fonts;
pub mod style;
pub mod tokens;

pub use fonts::{UI_STRONG, install as install_fonts, spawn_fallback_fonts};
pub use style::apply;
pub use tokens::{NXT_DARK, Rgba8, Tokens};
