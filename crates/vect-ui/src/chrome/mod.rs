//! Borderless window chrome on `egui_host::chrome` (EGUI-37): the host's
//! titlebar and resize zones with VectRE's theme and localized button
//! names. The host's chrome is the E-NxT design VectRE drew by hand until
//! then (`chrome/titlebar.rs`, `chrome/resize.rs`) — same sizes, glyphs and
//! hover lift — so only the colours and labels live here.
//!
//! - [`style`] — the theme's tokens as `ChromeStyle`;
//! - [`titlebar`] — the top bar: wordmark, window buttons, drag zone;
//! - [`win32`] — the owner-less message box for a console-less release
//!   build. DWM shadow, dark mode and round corners belong to the host
//!   (`egui_host::ChromeConfig`, HOST-1).
//!
//! Nothing here subclasses the HWND or intercepts `WM_NCHITTEST`.

pub mod win32;

use egui::{Frame, Panel, Stroke, Ui};
use egui_host::chrome::{ChromeLabels, ChromeStyle, TitleBar};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};

/// Titlebar height in points (`ChromeStyle::height`); tool windows keep
/// below it (`windows.rs`).
pub const TITLEBAR_HEIGHT: f32 = 28.0;

/// The host's chrome in the theme's colours: bar — `chrome`, title and
/// glyphs — `ink` (rest — its dimmed form), close on hover — `danger`.
/// Sizes are the host's defaults (the same E-NxT numbers VectRE used).
#[must_use]
pub fn style(tokens: &Tokens) -> ChromeStyle {
    ChromeStyle {
        height: TITLEBAR_HEIGHT,
        bg: tokens.chrome.to_color32(),
        fg: tokens.ink.to_color32(),
        hover: tokens.ink.to_color32(),
        close_hover: tokens.danger.to_color32(),
        ..ChromeStyle::default()
    }
}

/// Draw the titlebar as a top panel; its commands (drag, minimize,
/// maximize, close) go to `frame`. A hairline closes the bar from below.
pub fn titlebar(ui: &mut Ui, frame: &mut egui_host::Frame, style: &ChromeStyle, locale: Locale) {
    let labels = ChromeLabels {
        minimize: locale.t(Key::WinMinimize),
        maximize: locale.t(Key::WinMaximize),
        restore: locale.t(Key::WinRestore),
        close: locale.t(Key::WinClose),
    };
    let bar = TitleBar { labels, ..TitleBar::new("VectRE", style) };
    let hair = crate::theme::tokens().hair.to_color32();
    Panel::top("vect_titlebar")
        .exact_size(style.height)
        .show_separator_line(false)
        .frame(Frame::NONE)
        .show(ui, |ui| {
            let rect = egui_host::chrome::title_bar(ui, frame, &bar).rect;
            ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair));
        });
}
