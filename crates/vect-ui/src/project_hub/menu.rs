//! Контекстное меню хаба: команды над проектами, семплами и свободными файлами.

use std::path::{Path, PathBuf};

use egui::{RichText, Ui};
use egui_vtree::NodeId;
use vect_theme::Tokens;

use super::Open;
use super::actions::{
    add_files_dialog, forget_projects, free_items, move_items, remove_selected, start_rename,
    tree_items,
};
use super::model::same_path;
use super::panes::tree_targets;
use super::rows::TreeWhat;
use super::{Focus, HubEnv, HubRequest, Pane, ProjectModalState, Target, focus_of, model};
use crate::i18n::{Key, Locale};

/// Команда контекстного меню.
enum MenuCmd {
    Open(Focus),
    AddFiles(PathBuf),
    Rename(NodeId),
    Remove(Pane),
    Forget,
    MoveTo(Target),
    Copy(String),
    /// SCR-2: «Импортировать сохранённый анализ» образца проекта.
    ImportStored {
        project: PathBuf,
        image_id: u64,
        sha: [u8; 32],
    },
    /// SCR-2: «Очистить сохранённый анализ…» образца — свободного или
    /// образца проекта (его хранилище другого формата иначе не убрать: знания
    /// проекта при удалении проекта в него не лягут).
    ClearStored {
        path: PathBuf,
        sha: [u8; 32],
    },
}

#[allow(clippy::too_many_lines)]
pub(super) fn context_menu(
    ui: &Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Open<'_>,
    req: &mut HubRequest,
) {
    let Some(menu) = state.menu.as_mut() else {
        return;
    };
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let pane = menu.pane;
    let pos = menu.pos;
    let t = |k: Key| locale.t(k);
    let dir = env.settings.resolved_projects_dir();
    let sel = tree_targets(state);
    // Цели «перенести в»: загруженные проекты проекции.
    let targets: Vec<(PathBuf, bool)> = state
        .view
        .projects
        .iter()
        .map(|p| (p.path.clone(), matches!(p.samples, model::SamplesView::Ready(_))))
        .collect();
    let cursor_what = match pane {
        Pane::Tree => state
            .tree
            .cursor()
            .filter(|id| state.tree.is_selected(*id))
            .and_then(|id| state.arena.get(id).map(|n| (id, n.data().what.clone()))),
        Pane::Free => None,
    };
    let free_cursor = match pane {
        Pane::Free => state
            .free_state
            .cursor()
            .and_then(|i| state.free_rows.get(i))
            .map(|r| r.meta.path.clone()),
        Pane::Tree => None,
    };
    // SCR-2: sha свободного образца под курсором, если у него есть
    // сохранённый анализ.
    let free_stored: Option<[u8; 32]> = match pane {
        Pane::Free => state
            .free_state
            .cursor()
            .and_then(|i| state.free_rows.get(i))
            .filter(|r| r.stored)
            .and_then(|r| r.sha),
        Pane::Tree => None,
    };
    let danger = tokens.danger.to_color32();
    let item = |ui: &mut Ui, text: &str, key: &str, enabled: bool| {
        ui.add_enabled(enabled, egui::Button::new(text).shortcut_text(key)).clicked()
    };
    let move_menu = |ui: &mut Ui, title: &str, own: Option<&Path>| -> Option<MenuCmd> {
        let mut out = None;
        ui.menu_button(title, |ui| {
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for (path, loaded) in &targets {
                    if own.is_some_and(|o| same_path(o, path)) {
                        continue;
                    }
                    if ui
                        .add_enabled(*loaded, egui::Button::new(model::project_label(path)))
                        .clicked()
                    {
                        out = Some(MenuCmd::MoveTo(Target::Project(path.clone())));
                    }
                }
            });
        });
        out
    };
    let mut cmd: Option<MenuCmd> = None;
    let shown = crate::overlay::menu_at(
        ui,
        egui::Id::unique("vect_hub_menu"),
        pos,
        set,
        egui::PopupCloseBehavior::CloseOnClick,
        |ui| {
            match (&cursor_what, &free_cursor) {
                (Some((id, TreeWhat::Project { path, new, missing, .. })), _) => {
                    if item(ui, t(Key::HubMenuOpen), "Enter", !new && !missing) {
                        cmd = Some(MenuCmd::Open(Focus::Project(path.clone())));
                    }
                    if item(ui, t(Key::HubAddToProjectTip), "Ins", true) {
                        cmd = Some(MenuCmd::AddFiles(path.clone()));
                    }
                    if item(ui, t(Key::HubRenameTip), "F2", sel.single_project.is_some()) {
                        cmd = Some(MenuCmd::Rename(*id));
                    }
                    ui.separator();
                    if item(ui, t(Key::HubForgetProject), "", sel.forgettable(&dir)) {
                        cmd = Some(MenuCmd::Forget);
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(t(Key::HubDeleteProject)).color(danger),
                            )
                            .shortcut_text("Del"),
                        )
                        .clicked()
                    {
                        cmd = Some(MenuCmd::Remove(Pane::Tree));
                    }
                    ui.separator();
                    if item(ui, t(Key::HubCopyPath), "", true) {
                        cmd = Some(MenuCmd::Copy(path.display().to_string()));
                    }
                }
                (Some((_, TreeWhat::Sample { project, meta, image_id, pending, stored })), _) => {
                    if item(ui, t(Key::HubMenuOpen), "Enter", true)
                        && let Some((_, what)) = &cursor_what
                    {
                        cmd = Some(MenuCmd::Open(focus_of(what)));
                    }
                    // SCR-2: сохранённый анализ образца без проекта — в эту запись.
                    if *stored
                        && let (Some(id), None, Some(sha)) = (image_id, pending, meta.sha256)
                        && item(ui, t(Key::HubImportStored), "", true)
                    {
                        cmd = Some(MenuCmd::ImportStored {
                            project: project.clone(),
                            image_id: *id,
                            sha,
                        });
                    }
                    if *stored
                        && let Some(sha) = meta.sha256
                        && ui
                            .add(egui::Button::new(
                                RichText::new(t(Key::HubClearStored)).color(danger),
                            ))
                            .clicked()
                    {
                        cmd = Some(MenuCmd::ClearStored { path: meta.path.clone(), sha });
                    }
                    if let Some(c) = move_menu(ui, t(Key::HubMoveTo), Some(project)) {
                        cmd = Some(c);
                    }
                    if item(ui, t(Key::HubDetach), "Del", true) {
                        cmd = Some(MenuCmd::MoveTo(Target::Free));
                    }
                    ui.separator();
                    if item(ui, t(Key::HubCopyPath), "", true) {
                        cmd = Some(MenuCmd::Copy(meta.path.display().to_string()));
                    }
                }
                (Some((_, TreeWhat::Note { project })), _) => {
                    if item(ui, t(Key::HubAddToProjectTip), "Ins", true) {
                        cmd = Some(MenuCmd::AddFiles(project.clone()));
                    }
                }
                (None, Some(path)) => {
                    if item(ui, t(Key::HubMenuOpen), "Enter", true) {
                        cmd = Some(MenuCmd::Open(Focus::Free(path.clone())));
                    }
                    if let Some(c) = move_menu(ui, t(Key::HubAttachMenu), None) {
                        cmd = Some(c);
                    }
                    if let Some(sha) = free_stored
                        && ui
                            .add(egui::Button::new(
                                RichText::new(t(Key::HubClearStored)).color(danger),
                            ))
                            .clicked()
                    {
                        cmd = Some(MenuCmd::ClearStored { path: path.clone(), sha });
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new(t(Key::HubForgetFree)).color(danger))
                                .shortcut_text("Del"),
                        )
                        .clicked()
                    {
                        cmd = Some(MenuCmd::Remove(Pane::Free));
                    }
                    ui.separator();
                    if item(ui, t(Key::HubCopyPath), "", true) {
                        cmd = Some(MenuCmd::Copy(path.display().to_string()));
                    }
                }
                (None, None) => {
                    ui.close();
                }
            }
            if cmd.is_some() {
                ui.close();
            }
        },
    );
    if shown.is_none() {
        state.menu = None;
    }
    let Some(cmd) = cmd else {
        return;
    };
    state.menu = None;
    match cmd {
        MenuCmd::Open(focus) => *req = HubRequest::Accept(Some(focus)),
        MenuCmd::AddFiles(to) => add_files_dialog(ui.ctx(), state, to),
        MenuCmd::Rename(id) => start_rename(state, id),
        MenuCmd::Remove(pane) => remove_selected(state, current, locale, pane),
        MenuCmd::Forget => forget_projects(state, current, locale, env),
        MenuCmd::MoveTo(target) => {
            let items = match pane {
                Pane::Tree => tree_items(state),
                Pane::Free => free_items(state),
            };
            move_items(state, current, locale, items, &target);
        }
        MenuCmd::Copy(text) => ui.ctx().copy_text(text),
        MenuCmd::ImportStored { project, image_id, sha } => {
            *req = HubRequest::ImportStored { project, image_id, sha };
        }
        MenuCmd::ClearStored { path, sha } => {
            if let Some(store) = env.samples_dir.map(|d| vect_project::samples::store_path(d, &sha))
            {
                state.confirm = Some(super::Confirm::ClearStored { path, sha, store });
            }
        }
    }
}
