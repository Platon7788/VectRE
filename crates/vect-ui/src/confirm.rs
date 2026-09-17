//! Confirmation dialogs: app exit and sample-tab close.

use vect_theme::Tokens;

use crate::i18n::{Key, Locale};

pub(crate) const SIZE: [f32; 2] = [440.0, 200.0];

const BUTTON_MIN_WIDTH: f32 = 88.0;
const BUTTON_HEIGHT: f32 = 32.0;
const BUTTON_GAP: f32 = 10.0;
const FOOTER_RESERVE: f32 = BUTTON_HEIGHT + 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Titlebar x, Alt+F4, or the OS close.
    ExitApp,
    /// Close a sample workspace tab (no unsaved data).
    CloseTab { image_id: u64 },
    /// Close tab with unsaved function index / edits — offer save.
    CloseTabDirty { image_id: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmChoice {
    /// Primary action (Exit, Close, or Save-and-close).
    Confirm,
    /// Dirty close: discard without saving.
    Discard,
}

#[derive(Debug, Default)]
pub struct ConfirmState {
    pub open: bool,
    pub kind: Option<ConfirmKind>,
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

/// Render the confirmation modal. Returns `(kind, choice)` on an action click.
pub fn show(
    ctx: &egui::Context,
    state: &mut ConfirmState,
    locale: Locale,
) -> Option<(ConfirmKind, ConfirmChoice)> {
    if !state.open {
        return None;
    }
    let kind = state.kind?;

    let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    let enter = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));

    let mut chosen: Option<(ConfirmKind, ConfirmChoice)> = None;
    let mut is_open = !escape;
    let tokens = &vect_theme::NXT_DARK;

    let (title, body) = match kind {
        ConfirmKind::ExitApp => (locale.t(Key::ConfirmExitTitle), locale.t(Key::ConfirmExitBody)),
        ConfirmKind::CloseTab { .. } => (locale.t(Key::CloseTabTitle), locale.t(Key::CloseTabBody)),
        ConfirmKind::CloseTabDirty { .. } => {
            (locale.t(Key::CloseTabTitle), locale.t(Key::CloseTabDirtyBody))
        }
    };

    crate::modal::show(ctx, "vect_confirm_dialog", SIZE, |ui| {
        if crate::modal::paint_modal_title(ui, title) {
            is_open = false;
        }

        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(24, 18))
            .show(ui, |ui| {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(body)
                        .size(13.5)
                        .color(tokens.ink_dim.to_color32()),
                );

                let remaining = ui.available_height();
                if remaining > FOOTER_RESERVE {
                    ui.add_space(remaining - FOOTER_RESERVE);
                }

                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = BUTTON_GAP;

                        match kind {
                            ConfirmKind::ExitApp => {
                                let exit = primary_btn(
                                    ui,
                                    tokens,
                                    locale.t(Key::ConfirmExitCta),
                                    tokens.warn.to_color32(),
                                );
                                let cancel = outline_btn(ui, tokens, locale.t(Key::ConfirmCancel));
                                if state.focus_cancel {
                                    cancel.request_focus();
                                    state.focus_cancel = false;
                                }
                                if exit.clicked() || (enter && !cancel.has_focus()) {
                                    chosen = Some((kind, ConfirmChoice::Confirm));
                                    is_open = false;
                                } else if cancel.clicked() || (enter && cancel.has_focus()) {
                                    is_open = false;
                                }
                            }
                            ConfirmKind::CloseTab { .. } => {
                                let close = primary_btn(
                                    ui,
                                    tokens,
                                    locale.t(Key::CloseTabConfirm),
                                    tokens.warn.to_color32(),
                                );
                                let cancel = outline_btn(ui, tokens, locale.t(Key::ConfirmCancel));
                                if state.focus_cancel {
                                    cancel.request_focus();
                                    state.focus_cancel = false;
                                }
                                if close.clicked() || (enter && !cancel.has_focus()) {
                                    chosen = Some((kind, ConfirmChoice::Confirm));
                                    is_open = false;
                                } else if cancel.clicked() || (enter && cancel.has_focus()) {
                                    is_open = false;
                                }
                            }
                            ConfirmKind::CloseTabDirty { .. } => {
                                let save = primary_btn(
                                    ui,
                                    tokens,
                                    locale.t(Key::CloseTabSave),
                                    tokens.ok.to_color32(),
                                );
                                let discard =
                                    outline_btn(ui, tokens, locale.t(Key::CloseTabDiscard));
                                let cancel = outline_btn(ui, tokens, locale.t(Key::ConfirmCancel));
                                if state.focus_cancel {
                                    cancel.request_focus();
                                    state.focus_cancel = false;
                                }
                                if save.clicked() {
                                    chosen = Some((kind, ConfirmChoice::Confirm));
                                    is_open = false;
                                }
                                if discard.clicked() {
                                    chosen = Some((kind, ConfirmChoice::Discard));
                                    is_open = false;
                                }
                                if cancel.clicked() {
                                    is_open = false;
                                }
                            }
                        }
                    });
                });
            });
    });

    if !is_open {
        state.close();
    }
    chosen
}

fn primary_btn(
    ui: &mut egui::Ui,
    tokens: &Tokens,
    label: &str,
    fill: egui::Color32,
) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(tokens.ink.to_color32()))
            .fill(fill)
            .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_HEIGHT)),
    )
}

fn outline_btn(ui: &mut egui::Ui, tokens: &Tokens, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(label).color(tokens.ink_dim.to_color32()))
            .fill(egui::Color32::TRANSPARENT)
            .stroke(egui::Stroke::new(1.0, tokens.hair.to_color32()))
            .min_size(egui::vec2(BUTTON_MIN_WIDTH, BUTTON_HEIGHT)),
    )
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
        assert!(SIZE[0] > 0.0 && SIZE[1] > 0.0);
    }

    #[test]
    fn only_kind_is_exit_app_or_close_tab() {
        let _ = ConfirmKind::ExitApp;
        let _ = ConfirmKind::CloseTab { image_id: 1 };
        let _ = ConfirmKind::CloseTabDirty { image_id: 1 };
    }

    #[test]
    fn open_close_without_a_window() {
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        assert!(s.open);
        s.close();
        assert!(!s.open);
    }

    #[test]
    fn closed_show_returns_none() {
        let ctx = egui::Context::default();
        let mut s = ConfirmState::default();
        assert!(show(&ctx, &mut s, Locale::En).is_none());
    }

    #[test]
    fn paints_open_without_a_window() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::CloseTabDirty { image_id: 7 });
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
        // First frame: claim focus on Cancel.
        ctx.run_ui(egui::RawInput::default(), |_ui| {
            let _ = show(&ctx, &mut s, Locale::En);
        })
        .drop_without_applying_deltas();
        assert!(s.open);
        // Enter with Cancel focused closes without confirming.
        ctx.run_ui(key_input(egui::Key::Enter), |_ui| {
            assert!(show(&ctx, &mut s, Locale::En).is_none());
        })
        .drop_without_applying_deltas();
        assert!(!s.open);
    }
}
