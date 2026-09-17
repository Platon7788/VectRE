//! Project modal: create / open `.vectre`, open scratch file, recent list.
//! Title strip is painted by the caller via [`crate::modal::paint_modal_title`].

use std::path::{Path, PathBuf};

use egui::{FontId, Frame, Margin, RichText, Sense, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;

/// Fixed modal size.
pub(crate) const SIZE: [f32; 2] = [520.0, 440.0];

/// Transient fields for the Project modal form.
#[derive(Debug, Clone)]
pub struct ProjectModalState {
    pub new_name: String,
    pub path_input: String,
}

impl Default for ProjectModalState {
    fn default() -> Self {
        Self { new_name: "project.vectre".into(), path_input: String::new() }
    }
}

/// What the modal asks the app to do this frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectAction {
    None,
    Open(PathBuf),
    Create(PathBuf),
}

/// Draw the project form. Mutates `state` for text fields.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    settings: &Settings,
    state: &mut ProjectModalState,
) -> ProjectAction {
    let mut action = ProjectAction::None;
    Frame::NONE.inner_margin(Margin::symmetric(24, 20)).show(ui, |ui| {
        ui.label(
            RichText::new(locale.t(Key::ProjectRecent))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(6.0);
        if settings.application.recent_projects.is_empty() {
            ui.label(
                RichText::new(locale.t(Key::ProjectRecentEmpty))
                    .font(FontId::proportional(12.0))
                    .color(tokens.muted.to_color32()),
            );
        } else {
            for path in &settings.application.recent_projects {
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 22.0),
                    Sense::click(),
                );
                if resp.hovered() {
                    ui.painter().rect_filled(rect, 4.0, crate::theme::selection());
                }
                ui.painter().text(
                    egui::pos2(rect.left() + 6.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    path,
                    FontId::proportional(12.0),
                    tokens.ink.to_color32(),
                );
                if resp.clicked() {
                    action = ProjectAction::Open(PathBuf::from(path));
                }
            }
        }

        ui.add_space(16.0);
        ui.label(
            RichText::new(locale.t(Key::ProjectNew))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(locale.t(Key::ProjectName))
                    .font(FontId::proportional(12.0))
                    .color(tokens.muted.to_color32()),
            );
            ui.add(
                TextEdit::singleline(&mut state.new_name)
                    .desired_width(220.0)
                    .hint_text("project.vectre"),
            );
            if ui.button(locale.t(Key::ProjectCreate)).clicked() {
                let name = ensure_vectre_suffix(state.new_name.trim());
                if !name.is_empty() {
                    let path = settings.resolved_projects_dir().join(name);
                    action = ProjectAction::Create(path);
                }
            }
        });
        ui.label(
            RichText::new(settings.resolved_projects_dir().display().to_string())
                .font(FontId::proportional(11.0))
                .color(tokens.muted.to_color32()),
        );

        ui.add_space(16.0);
        ui.label(
            RichText::new(locale.t(Key::ProjectPath))
                .font(FontId::proportional(13.0))
                .color(tokens.ink_dim.to_color32()),
        );
        ui.add_space(4.0);
        ui.add(
            TextEdit::singleline(&mut state.path_input)
                .desired_width(ui.available_width())
                .hint_text(locale.t(Key::ProjectPathHint)),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button(locale.t(Key::ProjectOpen)).clicked() {
                let raw = state.path_input.trim();
                if !raw.is_empty() {
                    action = ProjectAction::Open(PathBuf::from(raw));
                }
            }
            if ui.button(locale.t(Key::ProjectOpenFile)).clicked() {
                let raw = state.path_input.trim();
                if !raw.is_empty() {
                    action = ProjectAction::Open(PathBuf::from(raw));
                }
            }
        });
    });
    action
}

fn ensure_vectre_suffix(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let p = Path::new(name);
    if p.extension().and_then(|e| e.to_str()) == Some("vectre") {
        name.to_owned()
    } else {
        format!("{name}.vectre")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_fixed() {
        assert_eq!(SIZE, [520.0, 440.0]);
    }

    #[test]
    fn ensure_vectre_suffix_adds_extension() {
        assert_eq!(ensure_vectre_suffix("foo"), "foo.vectre");
        assert_eq!(ensure_vectre_suffix("foo.vectre"), "foo.vectre");
        assert_eq!(ensure_vectre_suffix(""), "");
    }

    #[test]
    fn paints_without_a_window() {
        let ctx = egui::Context::default();
        let settings = Settings::default();
        let mut state = ProjectModalState::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let tokens = vect_theme::NXT_DARK;
            let _ = show(ui, &tokens, Locale::Ru, &settings, &mut state);
        })
        .drop_without_applying_deltas();
    }
}
