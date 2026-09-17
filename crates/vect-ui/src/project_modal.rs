//! Project Hub — two panes: projects | samples of the focused project.
//!
//! Left: recent / current projects (toolbar: new, open, rename, delete, close).
//! Right: samples of the focused project (toolbar: add, add many).
//! Footer: Cancel (discard hub edits) / Accept (open focused project, optional sample).

use std::cell::Cell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use egui::{Align2, FontId, Frame, Margin, RichText, Sense, TextEdit, Ui, Vec2};
use egui_material_icons::MaterialIcon;
use egui_material_icons::icons::{
    ICON_CLOSE, ICON_CREATE_NEW_FOLDER, ICON_DELETE, ICON_EDIT, ICON_FOLDER_OPEN, ICON_LIBRARY_ADD,
    ICON_NOTE_ADD,
};
use vect_project::{ImageRecord, Project};
use vect_theme::Tokens;

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;
use crate::view::{LoadState, ViewState};

/// Hub size — dual column lists.
pub(crate) const SIZE: [f32; 2] = [800.0, 460.0];

/// Transient fields for the Project Hub.
#[derive(Debug, Clone)]
pub struct ProjectModalState {
    /// Project highlighted on the left (Accept opens it if different from workspace).
    pub focused_project: Option<PathBuf>,
    /// Sample highlighted on the right (Accept may activate it after open).
    pub focused_sample: Option<u64>,
    pub new_name: String,
    pub rename_to: String,
    pub show_new: bool,
    pub show_rename: bool,
    pub pending_remove: Option<u64>,
    pub pending_delete_project: bool,
}

impl Default for ProjectModalState {
    fn default() -> Self {
        Self {
            focused_project: None,
            focused_sample: None,
            new_name: "project".into(),
            rename_to: String::new(),
            show_new: false,
            show_rename: false,
            pending_remove: None,
            pending_delete_project: false,
        }
    }
}

impl ProjectModalState {
    /// Reset ephemeral hub edits (Cancel / ✕).
    pub fn discard_edits(&mut self) {
        self.show_new = false;
        self.show_rename = false;
        self.pending_remove = None;
        self.pending_delete_project = false;
        self.rename_to.clear();
        self.new_name = "project".into();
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
    /// Activate / unlock this sample (also used after Accept when a sample is focused).
    SelectSample(u64),
    /// Open project if needed, then put sample into analysis tabs.
    OpenAndSelect {
        path: PathBuf,
        sample: u64,
    },
    RenameProject {
        from: PathBuf,
        to: PathBuf,
    },
    DeleteProject(PathBuf),
    /// Commit focus: open focused project if needed, then optional sample; close hub.
    Accept,
    /// Close hub; discard pending hub edits.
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
    if state.focused_project.is_none() {
        state.focused_project = view.project_path().map(Path::to_path_buf);
    }

    let action = Cell::new(ProjectAction::None);
    Frame::NONE.inner_margin(Margin::symmetric(14, 12)).show(ui, |ui| {
        let full = ui.available_width();
        let left_w = (full * 0.48).clamp(280.0, 360.0);
        let list_h = (ui.available_height() - 52.0).max(200.0);

        ui.columns(2, |cols| {
            cols[0].set_width(left_w);
            let a = show_projects_pane(&mut cols[0], tokens, locale, settings, view, state, list_h);
            action.set(merge(action.take(), a));
            let b = show_samples_pane(
                &mut cols[1],
                tokens,
                locale,
                view,
                state,
                analysis_unlocked,
                list_h,
            );
            action.set(merge(action.take(), b));
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let accept = egui::Button::new(
                RichText::new(locale.t(Key::HubAccept)).color(tokens.ok.to_color32()),
            );
            if ui.add_sized([108.0, 26.0], accept).clicked() {
                action.set(ProjectAction::Accept);
            }
            let cancel = egui::Button::new(
                RichText::new(locale.t(Key::HubCancel)).color(tokens.warn.to_color32()),
            );
            if ui.add_sized([96.0, 26.0], cancel).clicked() {
                action.set(ProjectAction::Cancel);
            }
        });
    });
    action.into_inner()
}

fn merge(a: ProjectAction, b: ProjectAction) -> ProjectAction {
    if b == ProjectAction::None { a } else { b }
}

fn show_projects_pane(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    settings: &Settings,
    view: &ViewState,
    state: &mut ProjectModalState,
    list_h: f32,
) -> ProjectAction {
    let mut action = ProjectAction::None;
    pane_header(ui, tokens, locale.t(Key::HubProjects));

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let accent = tokens.accent.to_color32();
        let warn = tokens.warn.to_color32();
        let danger = tokens.danger.to_color32();
        let muted = tokens.muted.to_color32();
        let has_focus = state.focused_project.is_some();
        let can_close = view.project_path().is_some();

        if mat_icon_btn(ui, ICON_CREATE_NEW_FOLDER, accent, locale.t(Key::ProjectCreate), true)
            .clicked()
        {
            state.show_new = !state.show_new;
            state.show_rename = false;
            state.pending_delete_project = false;
        }
        if mat_icon_btn(ui, ICON_FOLDER_OPEN, accent, locale.t(Key::HomeOpenProject), true)
            .clicked()
        {
            if let Some(path) = pick_vectre(settings) {
                state.focused_project = Some(path.clone());
                state.focused_sample = None;
                action = ProjectAction::Open(path);
            }
        }
        if mat_icon_btn(ui, ICON_EDIT, warn, locale.t(Key::HubRename), has_focus).clicked() {
            state.show_rename = !state.show_rename;
            state.show_new = false;
            state.pending_delete_project = false;
            if state.show_rename {
                if let Some(path) = state.focused_project.as_ref() {
                    state.rename_to =
                        path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_owned();
                }
            }
        }
        if mat_icon_btn(ui, ICON_DELETE, danger, locale.t(Key::HubDelete), has_focus).clicked() {
            state.pending_delete_project = !state.pending_delete_project;
            state.show_rename = false;
            state.show_new = false;
        }
        if mat_icon_btn(ui, ICON_CLOSE, muted, locale.t(Key::HubClose), can_close).clicked() {
            action = ProjectAction::CloseProject;
            state.focused_project = None;
            state.focused_sample = None;
        }
    });

    if state.show_new {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut state.new_name).desired_width(140.0).hint_text("project"),
            );
            ui.label(RichText::new(".vectre").size(12.0).color(tokens.muted.to_color32()));
            if ui.add_sized([72.0, 22.0], egui::Button::new(locale.t(Key::ProjectCreate))).clicked()
            {
                let name = ensure_vectre_suffix(state.new_name.trim());
                if !name.is_empty() {
                    let path = settings.resolved_projects_dir().join(name);
                    state.focused_project = Some(path.clone());
                    state.show_new = false;
                    action = ProjectAction::Create(path);
                }
            }
        });
    }

    if state.show_rename {
        ui.add_space(4.0);
        if let Some(path) = state.focused_project.clone() {
            if state.rename_to.is_empty() {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    state.rename_to = stem.to_owned();
                }
            }
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(locale.t(Key::HubRename))
                        .size(11.0)
                        .color(tokens.muted.to_color32()),
                );
                ui.add(TextEdit::singleline(&mut state.rename_to).desired_width(120.0));
                ui.label(RichText::new(".vectre").size(12.0).color(tokens.muted.to_color32()));
                if ui.small_button(locale.t(Key::HubRenameApply)).clicked() {
                    let name = state.rename_to.trim();
                    if !name.is_empty() {
                        let file = ensure_vectre_suffix(name);
                        let to = path.with_file_name(file);
                        if to != path {
                            action =
                                ProjectAction::RenameProject { from: path.clone(), to: to.clone() };
                            state.focused_project = Some(to);
                            state.show_rename = false;
                        }
                    }
                }
            });
        } else {
            ui.label(
                RichText::new(locale.t(Key::HubNoProject))
                    .size(11.0)
                    .color(tokens.muted.to_color32()),
            );
        }
    }

    if state.pending_delete_project {
        ui.add_space(4.0);
        if let Some(path) = state.focused_project.clone() {
            ui.label(
                RichText::new(locale.t(Key::HubDeleteConfirm))
                    .size(11.0)
                    .color(tokens.warn.to_color32()),
            );
            ui.label(
                RichText::new(path.display().to_string())
                    .size(11.0)
                    .color(tokens.danger.to_color32()),
            );
            ui.horizontal(|ui| {
                if ui
                    .add_sized(
                        [88.0, 22.0],
                        egui::Button::new(
                            RichText::new(locale.t(Key::HubConfirmYes))
                                .color(tokens.danger.to_color32()),
                        ),
                    )
                    .clicked()
                {
                    action = ProjectAction::DeleteProject(path);
                    state.pending_delete_project = false;
                    state.focused_project = None;
                }
                if ui
                    .add_sized([88.0, 22.0], egui::Button::new(locale.t(Key::ConfirmCancel)))
                    .clicked()
                {
                    state.pending_delete_project = false;
                }
            });
        } else {
            state.pending_delete_project = false;
        }
    }

    ui.add_space(6.0);
    let projects = project_rows(settings, view);
    Frame::NONE
        .stroke(egui::Stroke::new(1.0, tokens.hair.to_color32()))
        .inner_margin(Margin::symmetric(4, 4))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(list_h - 56.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if projects.is_empty() {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(locale.t(Key::ProjectRecentEmpty))
                                .size(12.0)
                                .color(tokens.muted.to_color32()),
                        );
                        return;
                    }
                    for row in &projects {
                        let focused = state.focused_project.as_ref() == Some(&row.path);
                        let is_current = view.project_path() == Some(row.path.as_path());
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 36.0),
                            Sense::click(),
                        );
                        if focused || resp.hovered() {
                            ui.painter().rect_filled(rect, 4.0, crate::theme::selection());
                        }
                        let title = if is_current {
                            format!("{} · {}", row.label, locale.t(Key::HubCurrentMark))
                        } else {
                            row.label.clone()
                        };
                        ui.painter().text(
                            egui::pos2(rect.left() + 8.0, rect.top() + 11.0),
                            egui::Align2::LEFT_CENTER,
                            title,
                            FontId::proportional(12.0),
                            tokens.ink.to_color32(),
                        );
                        ui.painter().text(
                            egui::pos2(rect.left() + 8.0, rect.top() + 26.0),
                            egui::Align2::LEFT_CENTER,
                            &row.subtitle,
                            FontId::proportional(10.0),
                            tokens.muted.to_color32(),
                        );
                        if resp.clicked() {
                            state.focused_project = Some(row.path.clone());
                            state.focused_sample = None;
                            state.show_rename = false;
                        }
                        if resp.double_clicked() {
                            state.focused_project = Some(row.path.clone());
                            action = ProjectAction::Open(row.path.clone());
                        }
                        resp.on_hover_text(row.path.display().to_string());
                    }
                });
        });

    action
}

struct ProjectRow {
    path: PathBuf,
    label: String,
    subtitle: String,
}

fn project_rows(settings: &Settings, view: &ViewState) -> Vec<ProjectRow> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(cur) = view.project_path() {
        seen.insert(cur.to_path_buf());
        out.push(ProjectRow {
            path: cur.to_path_buf(),
            label: file_stem_label(cur),
            subtitle: parent_subtitle(cur),
        });
    }
    for p in &settings.application.recent_projects {
        let path = PathBuf::from(p);
        if !seen.insert(path.clone()) {
            continue;
        }
        out.push(ProjectRow {
            label: file_stem_label(&path),
            subtitle: parent_subtitle(&path),
            path,
        });
    }
    out
}

fn file_stem_label(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn parent_subtitle(path: &Path) -> String {
    path.parent().map(|p| p.display().to_string()).unwrap_or_default()
}

fn show_samples_pane(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    view: &ViewState,
    state: &mut ProjectModalState,
    analysis_unlocked: &HashSet<u64>,
    list_h: f32,
) -> ProjectAction {
    let mut action = ProjectAction::None;
    let focused = state.focused_project.clone();
    let is_workspace = focused.as_ref().zip(view.project_path()).is_some_and(|(f, cur)| f == cur);

    let header = if let Some(path) = focused.as_ref() {
        let n = sample_count(path, view, is_workspace);
        format!("{} · {n}", locale.t(Key::HubSamples))
    } else {
        locale.t(Key::HubSamples).to_string()
    };
    pane_header(ui, tokens, &header);

    let can_edit = is_workspace;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let accent = tokens.accent.to_color32();
        let ok = tokens.ok.to_color32();
        if mat_icon_btn(ui, ICON_NOTE_ADD, accent, locale.t(Key::HubAddSample), can_edit).clicked()
        {
            action = ProjectAction::AddSample;
        }
        if mat_icon_btn(ui, ICON_LIBRARY_ADD, ok, locale.t(Key::HubAddSamples), can_edit).clicked()
        {
            action = ProjectAction::AddSamples;
        }
    });

    if focused.is_none() {
        ui.add_space(8.0);
        ui.label(
            RichText::new(locale.t(Key::HubSamplesNeedProject))
                .size(12.0)
                .color(tokens.muted.to_color32()),
        );
        return action;
    }

    if !is_workspace {
        ui.add_space(4.0);
        ui.label(
            RichText::new(locale.t(Key::HubSamplesPreviewHint))
                .size(11.0)
                .color(tokens.muted.to_color32()),
        );
    }

    ui.add_space(4.0);
    let rows = load_sample_rows(focused.as_ref().unwrap(), view, is_workspace);

    Frame::NONE
        .stroke(egui::Stroke::new(1.0, tokens.hair.to_color32()))
        .inner_margin(Margin::symmetric(4, 4))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(list_h - 56.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(locale.t(Key::HubSamplesEmpty))
                                .size(12.0)
                                .color(tokens.muted.to_color32()),
                        );
                        return;
                    }
                    for row in &rows {
                        let on = state.focused_sample == Some(row.id)
                            || (is_workspace && view.current_tab() == Some(row.id));
                        let status = if !is_workspace {
                            locale.t(Key::HubSampleIdle)
                        } else if matches!(view.functions_of(row.id), Some(LoadState::Ready(_))) {
                            locale.t(Key::HubSampleAnalyzed)
                        } else if analysis_unlocked.contains(&row.id) {
                            locale.t(Key::HubSampleUnlocked)
                        } else {
                            locale.t(Key::HubSampleIdle)
                        };

                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 40.0),
                            Sense::click(),
                        );
                        if on || resp.hovered() {
                            ui.painter().rect_filled(rect, 4.0, crate::theme::selection());
                        }
                        ui.painter().text(
                            egui::pos2(rect.left() + 8.0, rect.top() + 12.0),
                            egui::Align2::LEFT_CENTER,
                            &row.title,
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

                        if can_edit {
                            let del = egui::Rect::from_min_size(
                                egui::pos2(rect.right() - 58.0, rect.center().y - 11.0),
                                egui::vec2(52.0, 22.0),
                            );
                            if ui
                                .put(del, egui::Button::new(locale.t(Key::HubRemoveSample)).small())
                                .clicked()
                            {
                                state.pending_remove = Some(row.id);
                            }
                        }

                        if resp.clicked() {
                            state.focused_sample = Some(row.id);
                        }
                        if resp.double_clicked() {
                            state.focused_sample = Some(row.id);
                            if is_workspace {
                                action = ProjectAction::SelectSample(row.id);
                            } else if let Some(path) = focused.clone() {
                                action = ProjectAction::OpenAndSelect {
                                    path,
                                    sample: row.id,
                                };
                            }
                        }
                        resp.on_hover_text(locale.t(Key::HubSampleDblOpen));
                    }
                });
        });

    if let Some(id) = state.pending_remove {
        ui.add_space(6.0);
        ui.label(
            RichText::new(locale.t(Key::HubRemoveConfirm))
                .size(11.0)
                .color(tokens.warn.to_color32()),
        );
        ui.horizontal(|ui| {
            if ui.small_button(locale.t(Key::HubConfirmYes)).clicked() {
                action = ProjectAction::RemoveSample(id);
                state.pending_remove = None;
                if state.focused_sample == Some(id) {
                    state.focused_sample = None;
                }
            }
            if ui.small_button(locale.t(Key::ConfirmCancel)).clicked() {
                state.pending_remove = None;
            }
        });
    }

    action
}

struct SampleRow {
    id: u64,
    title: String,
}

/// Hub catalog always comes from `.vectre` — never from workspace tabs.
/// Tabs are an opt-in working set; the project file is the source of truth.
fn sample_count(path: &Path, _view: &ViewState, _is_workspace: bool) -> usize {
    peek_records(path).map(|r| r.len()).unwrap_or(0)
}

fn load_sample_rows(path: &Path, _view: &ViewState, _is_workspace: bool) -> Vec<SampleRow> {
    peek_records(path)
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let name = r
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| r.path.display().to_string());
            let sha = short_sha(&r.sha256);
            SampleRow { id: r.id, title: format_sample_title(&name, r.kind.as_str(), sha) }
        })
        .collect()
}

fn format_sample_title(name: &str, kind: &str, sha: String) -> String {
    if sha.is_empty() { format!("{name} · {kind}") } else { format!("{name} · {kind} · {sha}") }
}

fn short_sha(sha: &[u8; 32]) -> String {
    if *sha == [0u8; 32] {
        String::new()
    } else {
        sha[..4].iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn peek_records(path: &Path) -> Option<Vec<ImageRecord>> {
    Project::open(path).ok()?.images().ok()
}

fn pane_header(ui: &mut Ui, tokens: &Tokens, title: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("−").size(12.0).color(tokens.muted.to_color32()));
        ui.label(RichText::new(title).size(12.0).color(tokens.ink_dim.to_color32()).strong());
    });
    ui.add_space(6.0);
}

fn mat_icon_btn(
    ui: &mut Ui,
    icon: MaterialIcon,
    color: egui::Color32,
    tip: &str,
    enabled: bool,
) -> egui::Response {
    let size = Vec2::splat(26.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let hover = enabled && resp.hovered();
    let painter = ui.painter_at(rect);
    if hover {
        painter.rect_filled(rect.shrink(1.0), 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
    }
    let tint = if !enabled {
        egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90)
    } else if hover {
        egui::Color32::from_rgb(
            color.r().saturating_add(40).min(255),
            color.g().saturating_add(40).min(255),
            color.b().saturating_add(40).min(255),
        )
    } else {
        color
    };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon.codepoint,
        FontId::new(16.0, icon.font_family()),
        tint,
    );
    if enabled { resp.on_hover_text(tip) } else { resp.on_disabled_hover_text(tip) }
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
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter("VectRE project", &["vectre"]);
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
        assert_eq!(SIZE, [800.0, 460.0]);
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
        egui_material_icons::initialize(&ctx);
        let settings = Settings::default();
        let view = ViewState::new();
        let mut state = ProjectModalState::default();
        let unlocked = HashSet::new();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let tokens = vect_theme::NXT_DARK;
            let _ = show(ui, &tokens, Locale::Ru, &settings, &view, &mut state, &unlocked);
        })
        .drop_without_applying_deltas();
    }
}
