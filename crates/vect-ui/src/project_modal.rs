//! Project Hub — switch projects and manage samples.
//!
//! Left: recent / open / new / close. Right: samples in the current project
//! (add, remove, activate). Destructive actions ask inline confirmation.

use std::cell::Cell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use egui::{FontId, Frame, Margin, RichText, Sense, TextEdit, Ui};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;
use crate::view::{ImageTab, LoadState, ViewState};

/// Fixed hub size — dual column.
pub(crate) const SIZE: [f32; 2] = [720.0, 480.0];

/// Transient fields for the Project Hub form.
#[derive(Debug, Clone)]
pub struct ProjectModalState {
    pub new_name: String,
    pub rename_to: String,
    pub pending_remove: Option<u64>,
    pub pending_delete_project: bool,
}

impl Default for ProjectModalState {
    fn default() -> Self {
        Self {
            new_name: "project.vectre".into(),
            rename_to: String::new(),
            pending_remove: None,
            pending_delete_project: false,
        }
    }
}

/// What the hub asks the app to do this frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProjectAction {
    #[default]
    None,
    Open(PathBuf),
    Create(PathBuf),
    CloseProject,
    AddSample,
    AddSamples,
    RemoveSample(u64),
    SelectSample(u64),
    RenameProject { from: PathBuf, to: PathBuf },
    DeleteProject(PathBuf),
    /// Close hub and keep changes already applied.
    Accept,
    /// Close hub; clear pending confirmations.
    Cancel,
}

/// Draw the Project Hub.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    settings: &Settings,
    view: &ViewState,
    state: &mut ProjectModalState,
    analysis_unlocked: &HashSet<u64>,
) -> ProjectAction {
    let action = Cell::new(ProjectAction::None);
    Frame::NONE.inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        let full = ui.available_width();
        let left_w = (full * 0.38).clamp(220.0, 280.0);
        ui.columns(2, |cols| {
            cols[0].set_width(left_w);
            let a = show_projects_column(&mut cols[0], tokens, locale, settings, view, state);
            action.set(merge(action.take(), a));
            let b = show_samples_column(
                &mut cols[1],
                tokens,
                locale,
                view,
                state,
                analysis_unlocked,
            );
            action.set(merge(action.take(), b));
        });
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if ui
                .add_sized([100.0, 24.0], egui::Button::new(locale.t(Key::HubAccept)))
                .clicked()
            {
                action.set(ProjectAction::Accept);
            }
            if ui
                .add_sized([88.0, 24.0], egui::Button::new(locale.t(Key::HubCancel)))
                .clicked()
            {
                action.set(ProjectAction::Cancel);
            }
        });
    });
    action.into_inner()
}

fn merge(a: ProjectAction, b: ProjectAction) -> ProjectAction {
    if b == ProjectAction::None { a } else { b }
}

fn show_projects_column(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    settings: &Settings,
    view: &ViewState,
    state: &mut ProjectModalState,
) -> ProjectAction {
    let mut action = ProjectAction::None;
    ui.label(
        RichText::new(locale.t(Key::HubProjects))
            .size(12.0)
            .color(tokens.ink_dim.to_color32())
            .strong(),
    );
    ui.add_space(8.0);

    if let Some(path) = view.project_path() {
        ui.label(
            RichText::new(locale.t(Key::HubCurrent))
                .size(11.0)
                .color(tokens.muted.to_color32()),
        );
        ui.label(
            RichText::new(path.display().to_string())
                .size(12.0)
                .color(tokens.ink.to_color32()),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if ui
                .add_sized([88.0, 22.0], egui::Button::new(locale.t(Key::HubClose)))
                .clicked()
            {
                action = ProjectAction::CloseProject;
            }
            if ui
                .add_sized([88.0, 22.0], egui::Button::new(locale.t(Key::HubDelete)))
                .clicked()
            {
                state.pending_delete_project = true;
            }
        });
        if state.pending_delete_project {
            ui.add_space(4.0);
            ui.label(
                RichText::new(locale.t(Key::HubDeleteConfirm))
                    .size(11.0)
                    .color(tokens.warn.to_color32()),
            );
            ui.horizontal(|ui| {
                if ui.button(locale.t(Key::HubConfirmYes)).clicked() {
                    action = ProjectAction::DeleteProject(path.to_path_buf());
                    state.pending_delete_project = false;
                }
                if ui.button(locale.t(Key::ConfirmCancel)).clicked() {
                    state.pending_delete_project = false;
                }
            });
        }
        ui.add_space(8.0);
        if state.rename_to.is_empty() {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                state.rename_to = stem.to_owned();
            }
        }
        ui.label(
            RichText::new(locale.t(Key::HubRename))
                .size(11.0)
                .color(tokens.muted.to_color32()),
        );
        ui.horizontal(|ui| {
            ui.add(TextEdit::singleline(&mut state.rename_to).desired_width(140.0));
            if ui.button(locale.t(Key::HubRenameApply)).clicked() {
                let name = state.rename_to.trim();
                if !name.is_empty() {
                    let mut to = path.with_file_name(name);
                    if to.extension().and_then(|e| e.to_str()) != Some("vectre") {
                        to.set_extension("vectre");
                    }
                    if to != path {
                        action = ProjectAction::RenameProject {
                            from: path.to_path_buf(),
                            to,
                        };
                    }
                }
            }
        });
    } else {
        ui.label(
            RichText::new(locale.t(Key::HubNoProject))
                .size(12.0)
                .color(tokens.muted.to_color32()),
        );
    }

    ui.add_space(12.0);
    ui.label(
        RichText::new(locale.t(Key::ProjectRecent))
            .size(11.0)
            .color(tokens.muted.to_color32())
            .strong(),
    );
    ui.add_space(4.0);
    if settings.application.recent_projects.is_empty() {
        ui.label(
            RichText::new(locale.t(Key::ProjectRecentEmpty))
                .size(11.0)
                .color(tokens.muted.to_color32()),
        );
    } else {
        egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
            for path in &settings.application.recent_projects {
                let on = view.project_path().map(|p| p.to_string_lossy() == path.as_str()).unwrap_or(false);
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 22.0),
                    Sense::click(),
                );
                if on || resp.hovered() {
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
        });
    }

    ui.add_space(12.0);
    ui.label(
        RichText::new(locale.t(Key::ProjectNew))
            .size(11.0)
            .color(tokens.muted.to_color32())
            .strong(),
    );
    ui.horizontal(|ui| {
        ui.add(TextEdit::singleline(&mut state.new_name).desired_width(140.0).hint_text("project.vectre"));
        if ui.button(locale.t(Key::ProjectCreate)).clicked() {
            let name = ensure_vectre_suffix(state.new_name.trim());
            if !name.is_empty() {
                action = ProjectAction::Create(settings.resolved_projects_dir().join(name));
            }
        }
    });
    ui.add_space(6.0);
    if ui.button(locale.t(Key::HomeOpenProject)).clicked() {
        if let Some(path) = pick_vectre(settings) {
            action = ProjectAction::Open(path);
        }
    }
    action
}

fn show_samples_column(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    view: &ViewState,
    state: &mut ProjectModalState,
    analysis_unlocked: &HashSet<u64>,
) -> ProjectAction {
    let mut action = ProjectAction::None;
    ui.label(
        RichText::new(locale.t(Key::HubSamples))
            .size(12.0)
            .color(tokens.ink_dim.to_color32())
            .strong(),
    );
    ui.add_space(6.0);

    if view.project_path().is_none() {
        ui.label(
            RichText::new(locale.t(Key::HubSamplesNeedProject))
                .size(12.0)
                .color(tokens.muted.to_color32()),
        );
        return action;
    }

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui
            .add_sized([108.0, 22.0], egui::Button::new(locale.t(Key::HubAddSample)))
            .clicked()
        {
            action = ProjectAction::AddSample;
        }
        if ui
            .add_sized([128.0, 22.0], egui::Button::new(locale.t(Key::HubAddSamples)))
            .clicked()
        {
            action = ProjectAction::AddSamples;
        }
    });
    ui.add_space(6.0);

    let current = view.current_tab();
    let images: Vec<&ImageTab> = view.images().iter().collect();
    if images.is_empty() {
        ui.label(
            RichText::new(locale.t(Key::HubSamplesEmpty))
                .size(12.0)
                .color(tokens.muted.to_color32()),
        );
    } else {
        egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
            for img in images {
                let on = current == Some(img.image_id);
                let unlocked = analysis_unlocked.contains(&img.image_id);
                let analyzed = matches!(
                    view.functions_of(img.image_id),
                    Some(LoadState::Ready(_))
                );
                let status = if analyzed {
                    locale.t(Key::HubSampleAnalyzed)
                } else if unlocked {
                    locale.t(Key::HubSampleUnlocked)
                } else {
                    locale.t(Key::HubSampleIdle)
                };
                let sha = if img.has_stored_hash() {
                    img.short_sha()
                } else {
                    String::new()
                };

                let row_h = 40.0;
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), row_h),
                    Sense::click(),
                );
                if on || resp.hovered() {
                    ui.painter()
                        .rect_filled(rect, 4.0, crate::theme::selection());
                }
                // Text block leaves room for the delete control on the right.
                let text_w = (rect.width() - 64.0).max(80.0);
                let title = if sha.is_empty() {
                    format!("{} · {}", img.name, img.kind.as_str())
                } else {
                    format!("{} · {} · {}", img.name, img.kind.as_str(), sha)
                };
                ui.painter().text(
                    egui::pos2(rect.left() + 8.0, rect.top() + 12.0),
                    egui::Align2::LEFT_CENTER,
                    title,
                    FontId::proportional(12.0),
                    tokens.ink.to_color32(),
                );
                ui.painter().text(
                    egui::pos2(rect.left() + 8.0, rect.top() + 28.0),
                    egui::Align2::LEFT_CENTER,
                    status,
                    FontId::proportional(10.0),
                    tokens.muted.to_color32(),
                );
                let _ = text_w;
                if resp.clicked() {
                    action = ProjectAction::SelectSample(img.image_id);
                }
                let del = egui::Rect::from_min_size(
                    egui::pos2(rect.right() - 58.0, rect.center().y - 11.0),
                    egui::vec2(52.0, 22.0),
                );
                if ui
                    .put(del, egui::Button::new(locale.t(Key::HubRemoveSample)).small())
                    .clicked()
                {
                    state.pending_remove = Some(img.image_id);
                }
            }
        });
    }

    if let Some(id) = state.pending_remove {
        ui.add_space(6.0);
        ui.label(
            RichText::new(locale.t(Key::HubRemoveConfirm))
                .size(11.0)
                .color(tokens.warn.to_color32()),
        );
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if ui
                .add_sized([72.0, 22.0], egui::Button::new(locale.t(Key::HubConfirmYes)))
                .clicked()
            {
                action = ProjectAction::RemoveSample(id);
                state.pending_remove = None;
            }
            if ui
                .add_sized([72.0, 22.0], egui::Button::new(locale.t(Key::ConfirmCancel)))
                .clicked()
            {
                state.pending_remove = None;
            }
        });
    }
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

fn pick_vectre(settings: &Settings) -> Option<PathBuf> {
    let start = settings.resolved_projects_dir();
    let mut dialog = rfd::FileDialog::new()
        .set_title("VectRE")
        .add_filter("VectRE project", &["vectre"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    dialog.pick_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_fixed() {
        assert_eq!(SIZE, [720.0, 480.0]);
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
        let view = ViewState::new();
        let mut state = ProjectModalState::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let tokens = vect_theme::NXT_DARK;
            let unlocked = HashSet::new();
            let _ = show(ui, &tokens, Locale::Ru, &settings, &view, &mut state, &unlocked);
        })
        .drop_without_applying_deltas();
    }
}
