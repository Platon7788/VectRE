//! Exit confirmation. Close / Alt+F4 / titlebar ✕ open this; confirming
//! yields [`ConfirmKind::ExitApp`] for the event loop to turn into
//! [`crate::chrome::titlebar::ChromeAction::ConfirmedExit`].
//!
//! Chrome is [`crate::modal::show`]. Colours come from [`vect_theme::NXT_DARK`]
//! — Cancel is a quiet outline, Exit is the filled warn CTA. Copy goes
//! through [`crate::i18n`].

use vect_theme::Tokens;

use crate::i18n::{Key, Locale};

pub(crate) const SIZE: [f32; 2] = [420.0, 180.0];

const BUTTON_MIN_WIDTH: f32 = 88.0;
const BUTTON_HEIGHT: f32 = 32.0;
const BUTTON_GAP: f32 = 10.0;
const FOOTER_RESERVE: f32 = BUTTON_HEIGHT + 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Titlebar ✕, Alt+F4, or the OS close — not destructive to project files.
    ExitApp,
}

#[derive(Debug, Default)]
pub struct ConfirmState {
    pub open: bool,
    pub kind: Option<ConfirmKind>,
    /// First frame after [`Self::open`]: put keyboard focus on Cancel.
    focus_cancel: bool,
}

impl ConfirmState {
    pub fn open(&mut self, kind: ConfirmKind) {
        self.open = true;
        self.kind = Some(kind);
        self.focus_cancel = true;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.kind = None;
        self.focus_cancel = false;
    }
}

/// Render the confirmation modal. `Some(kind)` on the confirm click.
pub fn show(ctx: &egui::Context, state: &mut ConfirmState, locale: Locale) -> Option<ConfirmKind> {
    if !state.open {
        return None;
    }
    let kind = state.kind?;

    let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    let enter = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));

    let mut chosen: Option<ConfirmKind> = None;
    let mut is_open = !escape;
    let tokens = &vect_theme::NXT_DARK;

    crate::modal::show(ctx, "vect_confirm_dialog", SIZE, |ui| {
        if crate::modal::paint_modal_title(ui, locale.t(Key::ConfirmExitTitle)) {
            is_open = false;
        }

        egui::Frame::NONE.inner_margin(egui::Margin::symmetric(24, 18)).show(ui, |ui| {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(locale.t(Key::ConfirmExitBody))
                    .size(13.5)
                    .color(tokens.ink_dim.to_color32()),
            );

            let remaining = ui.available_height();
            if remaining > FOOTER_RESERVE {
                ui.add_space(remaining - FOOTER_RESERVE);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = BUTTON_GAP;
                let confirm_resp = ui.add(exit_button(tokens, locale.t(Key::ConfirmExitCta)));
                let cancel_resp = ui.add(cancel_button(tokens, locale.t(Key::ConfirmCancel)));

                if state.focus_cancel {
                    cancel_resp.request_focus();
                    state.focus_cancel = false;
                }

                if confirm_resp.clicked() {
                    chosen = Some(kind);
                }
                if cancel_resp.clicked() {
                    is_open = false;
                }
                if enter {
                    if confirm_resp.has_focus() {
                        chosen = Some(kind);
                    } else {
                        is_open = false;
                    }
                }
            });
        });
    });

    if !is_open {
        state.close();
    }
    if chosen.is_some() {
        state.close();
    }
    chosen
}

fn cancel_button(tokens: &Tokens, label: &'static str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label).color(tokens.ink.to_color32()))
        .fill(egui::Color32::TRANSPARENT)
        .stroke(egui::Stroke::new(1.0, tokens.hair.to_color32()))
        .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_HEIGHT))
        .corner_radius(tokens.corner)
}

fn exit_button(tokens: &Tokens, label: &'static str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label).color(tokens.cta_ink.to_color32()).strong())
        .fill(tokens.warn.to_color32())
        .stroke(egui::Stroke::NONE)
        .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_HEIGHT))
        .corner_radius(tokens.corner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_input(key: egui::Key) -> egui::RawInput {
        egui::RawInput {
            events: vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::default(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn confirm_constants() {
        let t = vect_theme::NXT_DARK;
        assert_eq!(SIZE, [420.0, 180.0]);
        assert_eq!(Locale::En.t(Key::ConfirmExitTitle), "Exit VectRE?");
        assert!(!Locale::En.t(Key::ConfirmExitBody).is_empty());
        assert_eq!(Locale::En.t(Key::ConfirmExitCta), "Exit");
        assert_eq!(Locale::En.t(Key::ConfirmCancel), "Cancel");
        assert_eq!(Locale::Ru.t(Key::ConfirmExitTitle), "Выйти из VectRE?");
        assert_eq!(Locale::Ru.t(Key::ConfirmExitCta), "Выйти");
        assert_eq!(Locale::Ru.t(Key::ConfirmCancel), "Отмена");
        assert_eq!(BUTTON_MIN_WIDTH, 88.0);
        assert_eq!(BUTTON_HEIGHT, 32.0);
        assert_eq!(t.warn.to_color32(), egui::Color32::from_rgb(0xD9, 0xA6, 0x43));
        assert_eq!(t.accent.to_color32(), egui::Color32::from_rgb(0x5B, 0x9B, 0xD5));
        assert_eq!(t.danger.to_color32(), egui::Color32::from_rgb(0xE0, 0x60, 0x60));
        assert_eq!(t.ink.to_color32(), egui::Color32::from_rgb(0xE0, 0xE4, 0xEA));
        assert_eq!(t.cta_ink.to_color32(), egui::Color32::from_rgb(0x0C, 0x10, 0x16));
        assert_eq!(t.hair.to_color32(), egui::Color32::from_rgb(0x3F, 0x46, 0x54));
    }

    #[test]
    fn only_kind_is_exit_app() {
        let k = ConfirmKind::ExitApp;
        assert_eq!(k, ConfirmKind::ExitApp);
    }

    #[test]
    fn open_close_without_a_window() {
        let mut s = ConfirmState::default();
        assert!(!s.open);
        assert!(!s.focus_cancel);
        s.open(ConfirmKind::ExitApp);
        assert!(s.open);
        assert!(s.focus_cancel);
        assert_eq!(s.kind, Some(ConfirmKind::ExitApp));
        s.close();
        assert!(!s.open);
        assert!(!s.focus_cancel);
        assert!(s.kind.is_none());
    }

    #[test]
    fn closed_show_returns_none() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        let mut s = ConfirmState::default();
        assert!(show(&ctx, &mut s, Locale::En).is_none());
    }

    #[test]
    fn paints_open_without_a_window() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        ctx.run_ui(egui::RawInput::default(), |_ui| {
            assert!(show(&ctx, &mut s, Locale::Ru).is_none());
        })
        .drop_without_applying_deltas();
        assert!(s.open, "paint alone does not confirm");
        assert!(!s.focus_cancel, "first paint claims default focus");
    }

    #[test]
    fn escape_cancels_without_confirming() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        ctx.run_ui(key_input(egui::Key::Escape), |_ui| {
            assert!(show(&ctx, &mut s, Locale::En).is_none());
        })
        .drop_without_applying_deltas();
        assert!(!s.open);
    }

    #[test]
    fn enter_on_default_cancels() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        ctx.run_ui(key_input(egui::Key::Enter), |_ui| {
            assert!(show(&ctx, &mut s, Locale::En).is_none());
        })
        .drop_without_applying_deltas();
        assert!(!s.open);
    }
}
