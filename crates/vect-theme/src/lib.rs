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

pub use fonts::{
    font_set, install as install_fonts, install_window as install_window_fonts, ui_strong,
    window_font_set,
};
pub use semantic::{LevelColors, Semantic, lift};
pub use style::apply;
pub use tokens::{NXT_DARK, Rgba8, Tokens};
