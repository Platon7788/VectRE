//! Borderless window chrome on `egui_host::chrome` (EGUI-37): the host's
//! titlebar and resize zones with VectRE's theme and localized button
//! names. The host's chrome is the E-NxT design VectRE drew by hand until
//! then (`chrome/titlebar.rs`, `chrome/resize.rs`) — same sizes, glyphs and
//! hover lift — so only the colours and labels live here.
//!
//! - [`style`] — the theme's tokens as `ChromeStyle`;
//! - [`titlebar`] — the top bar: wordmark, the main menu (`egui_menu`,
//!   UI-M1), trailing icon buttons, window buttons, drag zone;
//! - [`win32`] — the owner-less message box for a console-less release
//!   build. DWM shadow, dark mode and round corners belong to the host
//!   (`egui_host::ChromeConfig`, HOST-1).
//!
//! Nothing here subclasses the HWND or intercepts `WM_NCHITTEST`.

pub mod win32;

use egui::{FontId, Frame, Panel, Stroke, Ui};
use egui_host::chrome::{
    ChromeLabels, ChromeStyle, IconButton, TitleBar, TitleLayout, title_bar_with,
};
use egui_icons::Icon;
use egui_menu::{Menu, MenuBar, MenuStyle};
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

/// A button of the titlebar's trailing slot (left of the window buttons): an
/// egui-icons glyph, its accessible name / tooltip and the action it yields.
pub struct Trailing<'a, A> {
    pub glyph: &'a str,
    pub label: &'a str,
    pub action: A,
}

/// The main menu's look on the bar: labels in the bar's `ink` (rest — dimmed
/// like the window glyphs, hover — full), disabled — `muted`; as tall as the
/// bar.
#[must_use]
pub fn menu_style(tokens: &Tokens) -> MenuStyle {
    MenuStyle {
        fg: tokens.ink.to_color32().gamma_multiply(0.8),
        fg_hover: tokens.ink.to_color32(),
        fg_disabled: tokens.muted.to_color32().gamma_multiply(0.6),
        height: TITLEBAR_HEIGHT,
        ..MenuStyle::from_visuals(&egui::Visuals::dark())
    }
}

/// Draw the titlebar as a top panel: wordmark, the main menu (`menus`,
/// UI-M1) right of it, `trailing` icon buttons and the window buttons. Its
/// window commands (drag, minimize, maximize, close) go to `frame`; the
/// menu's chosen action (click, keyboard, shortcut — the bar owns the
/// program's global hotkeys, Alt / F10 activate it) or a trailing button's
/// is returned. A hairline closes the bar from below.
pub fn titlebar<A: Clone>(
    ui: &mut Ui,
    frame: &mut egui_host::Frame,
    style: &ChromeStyle,
    locale: Locale,
    menus: &[Menu<A>],
    trailing: &[Trailing<'_, A>],
) -> Option<A> {
    let labels = ChromeLabels {
        minimize: locale.t(Key::WinMinimize),
        maximize: locale.t(Key::WinMaximize),
        restore: locale.t(Key::WinRestore),
        close: locale.t(Key::WinClose),
    };
    let bar = TitleBar { labels, ..TitleBar::new("VectRE", style) };
    let tokens = crate::theme::tokens();
    let hair = tokens.hair.to_color32();
    let menu_style = menu_style(tokens);
    let mut picked = None;
    let mut clicked = None;
    Panel::top("vect_titlebar")
        .exact_size(style.height)
        .show_separator_line(false)
        .frame(Frame::NONE)
        .show(ui, |ui| {
            let rect = title_bar_with(ui, frame, &bar, TitleLayout::default(), |slots| {
                slots.menu(|ui| {
                    picked = MenuBar::new("vect_main_menu")
                        .style(menu_style)
                        .alt_activation(true)
                        .shortcuts(true)
                        .overflow_label(locale.t(Key::MenuMore))
                        .show(ui, menus)
                        .action;
                });
                // Right to left: the first button is the rightmost.
                slots.trailing(|ui| {
                    let font = FontId::new(IconButton::MAX_GLYPH_SIZE, Icon::family());
                    for t in trailing {
                        let button = IconButton::new(t.glyph, t.label).font(font.clone());
                        if button.show(ui, style).clicked() {
                            clicked = Some(t.action.clone());
                        }
                    }
                });
            })
            .rect;
            ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair));
        });
    picked.or(clicked)
}
