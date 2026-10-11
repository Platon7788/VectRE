//! Palette tokens and their mapping onto egui's `Style`/`Visuals`.
//!
//! All colours live in one place. Widgets pull tokens by name, so a new skin
//! repaints the whole window without a single widget knowing. Pack colours
//! are [`Tokens`]; VectRE's own semantic colours that no pack carries
//! (agents, «packed», log levels, …) are [`Semantic`], derived from the
//! same palette.

#![forbid(unsafe_code)]

pub mod fonts;
pub mod semantic;
pub mod style;
pub mod tokens;

pub use fonts::{UI_STRONG, install as install_fonts, spawn_fallback_fonts};
pub use semantic::{LevelColors, Semantic, Tone, lift};
pub use style::apply;
pub use tokens::{NXT_DARK, Rgba8, Tokens};
