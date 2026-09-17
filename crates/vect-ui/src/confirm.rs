//! Exit confirmation. Close / Alt+F4 / titlebar ✕ open this; confirming
//! yields [`ConfirmKind::ExitApp`] for the event loop to turn into
//! [`crate::chrome::titlebar::ChromeAction::ConfirmedExit`].

#[allow(dead_code)] // same palette as E-NxT; exit is non-destructive
const DANGER: egui::Color32 = egui::Color32::from_rgb(0xE0, 0x60, 0x60);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x5B, 0x9B, 0xD5);
/// Non-destructive confirm (exit) — distinct from danger-red and accent Cancel.
const ORANGE: egui::Color32 = egui::Color32::from_rgb(0xD9, 0xA6, 0x43);
const BUTTON_TEXT: egui::Color32 = egui::Color32::from_rgb(0xE0, 0xE4, 0xEA);

pub(crate) const SIZE: [f32; 2] = [440.0, 220.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Titlebar ✕, Alt+F4, or the OS close — not destructive to project files.
    ExitApp,
}

#[derive(Debug, Default)]
pub struct ConfirmState {
    pub open: bool,
    pub kind: Option<ConfirmKind>,
}

impl ConfirmState {
    pub fn open(&mut self, kind: ConfirmKind) {
        self.open = true;
        self.kind = Some(kind);
    }

    pub fn close(&mut self) {
        self.open = false;
        self.kind = None;
    }
}

/// Render the confirmation modal. `Some(kind)` on the confirm click.
pub fn show(
    ctx: &egui::Context,
    state: &mut ConfirmState,
    locale: crate::i18n::Locale,
) -> Option<ConfirmKind> {
    if !state.open {
        return None;
    }
    let kind = state.kind?;

    let mut chosen: Option<ConfirmKind> = None;
    let mut is_open = true;

    crate::modal::show(ctx, "vect_confirm_dialog", SIZE, |ui| {
        if crate::modal::paint_modal_title(ui, locale.t(crate::i18n::Key::ConfirmExitTitle)) {
            is_open = false;
        }

        egui::Frame::NONE.inner_margin(egui::Margin::symmetric(24, 20)).show(ui, |ui| {
            ui.add_space(14.0);
            ui.label(
                egui::RichText::new(locale.t(crate::i18n::Key::ConfirmExitBody))
                    .size(13.5)
                    .color(egui::Color32::from_gray(200)),
            );

            let footer_reserve = 52.0;
            let remaining = ui.available_height();
            if remaining > footer_reserve {
                ui.add_space(remaining - footer_reserve);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let confirm_btn = egui::Button::new(
                    egui::RichText::new(locale.t(crate::i18n::Key::ConfirmExitCta))
                        .color(BUTTON_TEXT)
                        .strong(),
                )
                .fill(ORANGE);
                if ui.add(confirm_btn).clicked() {
                    chosen = Some(kind);
                }
                let cancel_btn = egui::Button::new(
                    egui::RichText::new(locale.t(crate::i18n::Key::ConfirmCancel))
                        .color(BUTTON_TEXT),
                )
                .fill(ACCENT);
                if ui.add(cancel_btn).clicked() {
                    state.close();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_constants() {
        use crate::i18n::{Key, Locale};
        assert_eq!(SIZE, [440.0, 220.0]);
        assert_eq!(Locale::En.t(Key::ConfirmExitTitle), "Exit VectRE?");
        assert!(!Locale::En.t(Key::ConfirmExitBody).is_empty());
        assert_eq!(Locale::En.t(Key::ConfirmExitCta), "Exit");
        assert_eq!(Locale::En.t(Key::ConfirmCancel), "Cancel");
        assert_eq!(Locale::Ru.t(Key::ConfirmExitTitle), "Выйти из VectRE?");
        assert_eq!(ORANGE, egui::Color32::from_rgb(0xD9, 0xA6, 0x43));
        assert_eq!(DANGER, egui::Color32::from_rgb(0xE0, 0x60, 0x60));
        assert_eq!(ACCENT, egui::Color32::from_rgb(0x5B, 0x9B, 0xD5));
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
        s.open(ConfirmKind::ExitApp);
        assert!(s.open);
        assert_eq!(s.kind, Some(ConfirmKind::ExitApp));
        s.close();
        assert!(!s.open);
        assert!(s.kind.is_none());
    }

    #[test]
    fn closed_show_returns_none() {
        let ctx = egui::Context::default();
        let mut s = ConfirmState::default();
        assert!(show(&ctx, &mut s, crate::i18n::Locale::En).is_none());
    }

    #[test]
    fn paints_open_without_a_window() {
        let ctx = egui::Context::default();
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        ctx.run_ui(egui::RawInput::default(), |_ui| {
            assert!(show(&ctx, &mut s, crate::i18n::Locale::Ru).is_none());
        })
        .drop_without_applying_deltas();
        assert!(s.open, "paint alone does not confirm");
    }
}
