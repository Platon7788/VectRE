//! Панели хаба: колонки, заголовки, выделение дерева, кнопка правок, подсказки, строка состояния.

use std::path::Path;

use egui::{FontId, Rect, RichText, Ui, Vec2};
use egui_material_icons::icons::{
    ICON_CLOSE, ICON_CREATE_NEW_FOLDER, ICON_DELETE, ICON_DRIVE_FILE_MOVE, ICON_EDIT,
    ICON_FOLDER_OPEN, ICON_LIBRARY_ADD, ICON_NOTE_ADD, ICON_PLAYLIST_REMOVE, ICON_REFRESH,
    ICON_UNDO,
};
use egui_vtable::{Align, ColumnDef};
use vect_theme::Tokens;

use super::Open;
use super::actions::{
    add_files_dialog, forget_projects, free_items, move_items, new_project, open_dialog, refresh,
    remove_selected, spawn_files, start_rename,
};
use super::confirm_dialog::icon_btn;
use super::model::{Op, Src, same_path};
use super::rows::TreeWhat;
use super::{
    DLG_ADD_FREE, HubEnv, HubRequest, LIST_H, Pane, ProjectModalState, Target, TreeSel, dnd, model,
    registry,
};
use crate::i18n::{Key, Locale};

pub(super) fn tree_columns(locale: Locale) -> Vec<ColumnDef> {
    vec![
        ColumnDef::new(locale.t(Key::HubColName)).stretch(1.0).min(120.0).hideable(false),
        ColumnDef::new(locale.t(Key::HubColFormat)).chars(6),
        ColumnDef::new(locale.t(Key::HubColHash)).chars(9).mono(true),
        ColumnDef::new(locale.t(Key::HubColSize)).chars(9).align(Align::Right),
        ColumnDef::new(locale.t(Key::HubColState)).stretch(0.8).min(80.0),
    ]
}

pub(super) fn free_columns(locale: Locale) -> Vec<ColumnDef> {
    vec![
        ColumnDef::new(locale.t(Key::HubColName)).stretch(1.0).min(110.0).hideable(false),
        ColumnDef::new(locale.t(Key::HubColFormat)).chars(6),
        ColumnDef::new(locale.t(Key::HubColHash)).chars(9).mono(true),
        ColumnDef::new(locale.t(Key::HubColSize)).chars(9).align(Align::Right),
        ColumnDef::new(locale.t(Key::HubColDir)).stretch(0.9).min(80.0),
    ]
}

/// Рамка списка ровно в `LIST_H`; возвращает прямоугольник виджета.
pub(super) fn list_frame<R>(
    ui: &mut Ui,
    tokens: &Tokens,
    width: f32,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Rect, R) {
    let _ = tokens;
    let inner = ui.allocate_ui(Vec2::new(width, LIST_H), |ui| {
        ui.set_min_size(Vec2::new(width, LIST_H));
        add(ui)
    });
    (inner.response.rect, inner.inner)
}

fn pane_title(ui: &mut Ui, tokens: &Tokens, title: &str) {
    ui.label(RichText::new(title).size(12.0).color(tokens.ink_dim.to_color32()).strong());
}

#[allow(clippy::too_many_arguments)]
pub(super) fn projects_header(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Open<'_>,
    busy: bool,
    req: &mut HubRequest,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        pane_title(
            ui,
            tokens,
            &format!("{} · {}", locale.t(Key::HubProjects), state.view.projects.len()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let sel = tree_targets(state);
            let on = !busy;
            let accent = tokens.accent.to_color32();
            let muted = tokens.ink_dim.to_color32();
            let danger = tokens.danger.to_color32();
            if icon_btn(ui, ICON_REFRESH, muted, locale.t(Key::HubRefresh), on).clicked() {
                refresh(state);
            }
            // MP-1: закрыть выбранный в дереве открытый проект; MP-2: без
            // выбора — только единственный открытый (не «активный» из
            // нескольких); остальные открытые остаются. Подсказка называет,
            // какой закроется.
            let closing = sel
                .target_project
                .as_deref()
                .filter(|p| current.contains(p))
                .or(current.default_target())
                .map(Path::to_path_buf);
            let close_tip = match &closing {
                Some(p) => locale
                    .t(Key::HubCloseWorkspaceNamed)
                    .replace("{name}", &model::project_label(p)),
                None => locale.t(Key::HubCloseWorkspace).to_owned(),
            };
            if icon_btn(ui, ICON_CLOSE, muted, &close_tip, on && closing.is_some()).clicked()
                && let Some(path) = closing
            {
                *req = HubRequest::CloseWorkspaceProject(path);
            }
            let forget_tip = locale.t(Key::HubForgetProject);
            let can_forget = on && sel.forgettable(&env.settings.resolved_projects_dir());
            if icon_btn(ui, ICON_PLAYLIST_REMOVE, muted, forget_tip, can_forget).clicked() {
                forget_projects(state, current, locale, env);
            }
            if icon_btn(ui, ICON_DELETE, danger, locale.t(Key::HubRemoveTip), on && sel.any)
                .clicked()
            {
                remove_selected(state, current, locale, Pane::Tree);
            }
            if icon_btn(
                ui,
                ICON_EDIT,
                muted,
                locale.t(Key::HubRenameTip),
                on && sel.single_project.is_some(),
            )
            .clicked()
                && let Some(id) = sel.single_project
            {
                start_rename(state, id);
            }
            let target = sel
                .target_project
                .clone()
                .or_else(|| current.default_target().map(Path::to_path_buf));
            let add_tip = match &target {
                Some(t) => {
                    locale.t(Key::HubAddToProjectNamed).replace("{name}", &model::project_label(t))
                }
                None => locale.t(Key::HubAddToProjectTip).to_owned(),
            };
            if icon_btn(ui, ICON_NOTE_ADD, accent, &add_tip, on && target.is_some()).clicked()
                && let Some(to) = target
            {
                add_files_dialog(ui.ctx(), state, to);
            }
            if icon_btn(ui, ICON_FOLDER_OPEN, accent, locale.t(Key::HubOpenExisting), on).clicked()
            {
                open_dialog(ui.ctx(), env.settings);
            }
            if icon_btn(ui, ICON_CREATE_NEW_FOLDER, accent, locale.t(Key::HubNewProject), on)
                .clicked()
            {
                new_project(state, env, current, locale);
            }
        });
    });
    ui.add_space(2.0);
}

pub(super) fn free_header(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &mut ProjectModalState,
    current: Open<'_>,
    busy: bool,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        pane_title(
            ui,
            tokens,
            &format!("{} · {}", locale.t(Key::HubFreeSamples), state.view.free.len()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let on = !busy;
            let has_sel = state.free_state.selection_len() > 0;
            let accent = tokens.accent.to_color32();
            let danger = tokens.danger.to_color32();
            if icon_btn(ui, ICON_DELETE, danger, locale.t(Key::HubForgetFree), on && has_sel)
                .clicked()
            {
                remove_selected(state, current, locale, Pane::Free);
            }
            let target = tree_targets(state)
                .target_project
                .or_else(|| current.default_target().map(Path::to_path_buf));
            let tip = match &target {
                Some(t) => locale.t(Key::HubAttachTo).replace("{name}", &model::project_label(t)),
                None => locale.t(Key::HubAttachNoTarget).to_owned(),
            };
            if icon_btn(ui, ICON_DRIVE_FILE_MOVE, accent, &tip, on && has_sel && target.is_some())
                .clicked()
                && let Some(to) = target
            {
                let items = free_items(state);
                move_items(state, current, locale, items, &Target::Project(to));
            }
            if icon_btn(ui, ICON_LIBRARY_ADD, accent, locale.t(Key::HubAddFree), on).clicked() {
                spawn_files(ui.ctx(), DLG_ADD_FREE, &state.samples_dir);
            }
        });
    });
    ui.add_space(2.0);
}

impl TreeSel {
    pub(super) fn forgettable(&self, dir: &Path) -> bool {
        !self.forget.is_empty()
            && self
                .forget
                .iter()
                .all(|(p, current)| !current && !p.parent().is_some_and(|d| same_path(d, dir)))
    }
}

pub(super) fn tree_targets(state: &ProjectModalState) -> TreeSel {
    let mut sel =
        TreeSel { any: false, single_project: None, target_project: None, forget: Vec::new() };
    let mut projects = 0;
    for id in state.tree.selected() {
        let Some(node) = state.arena.get(id) else { continue };
        match &node.data().what {
            TreeWhat::Project { path, current, new, .. } => {
                sel.any = true;
                projects += 1;
                sel.single_project = Some(id);
                if !new {
                    sel.forget.push((path.clone(), *current));
                } else {
                    sel.forget.push((path.clone(), true));
                }
            }
            TreeWhat::Sample { .. } => sel.any = true,
            TreeWhat::Note { .. } => {}
        }
    }
    if projects != 1 || state.tree.selection_len() != 1 {
        sel.single_project = None;
    }
    let cursor = state.tree.cursor().filter(|id| state.tree.is_selected(*id));
    sel.target_project =
        cursor.and_then(|id| state.arena.get(id)).map(|n| n.data().what.project().to_path_buf());
    sel
}

pub(super) fn pending_button(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &mut ProjectModalState,
    current: Open<'_>,
) {
    let n = state.plan.len();
    let text = if n == 0 {
        locale.t(Key::HubNoPending).to_owned()
    } else {
        locale.t(Key::HubPendingN).replace("{n}", &n.to_string())
    };
    let color = if n == 0 { tokens.muted.to_color32() } else { tokens.ok.to_color32() };
    let resp = ui.add_enabled(
        n > 0 && !state.is_busy(),
        egui::Button::new(RichText::new(text).size(12.0).color(color)).frame(n > 0),
    );
    let resp = resp.on_hover_text(locale.t(Key::HubPendingTip));
    let mut undo: Option<model::Seq> = None;
    let mut undo_all = false;
    egui::Popup::menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(
        |ui| {
            ui.set_min_width(360.0);
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for (seq, op) in state.plan.ops() {
                    ui.horizontal(|ui| {
                        if icon_btn(
                            ui,
                            ICON_UNDO,
                            tokens.ink_dim.to_color32(),
                            locale.t(Key::HubUndo),
                            true,
                        )
                        .clicked()
                        {
                            undo = Some(*seq);
                        }
                        let tone = if op.is_destructive() {
                            tokens.warn.to_color32()
                        } else {
                            tokens.ink.to_color32()
                        };
                        ui.label(RichText::new(describe(op, locale)).size(12.0).color(tone));
                    });
                }
            });
            ui.separator();
            if ui.button(locale.t(Key::HubUndoAll)).clicked() {
                undo_all = true;
                ui.close();
            }
        },
    );
    if let Some(seq) = undo {
        let _ = state.with_base(current, |plan, base| plan.undo(base, seq));
    }
    if undo_all {
        state.plan.clear();
    }
}

/// Правка словами — для списка изменений.
fn describe(op: &Op, locale: Locale) -> String {
    let t = |k: Key| locale.t(k);
    let pl = |p: &Path| model::project_label(p);
    match op {
        Op::CreateProject(p) => t(Key::HubOpCreate).replace("{name}", &pl(p)),
        Op::RenameProject { from, to } => {
            t(Key::HubOpRename).replace("{from}", &pl(from)).replace("{to}", &pl(to))
        }
        Op::DeleteProject(p) => t(Key::HubOpDelete).replace("{name}", &pl(p)),
        Op::ForgetProject(p) => t(Key::HubOpForget).replace("{name}", &pl(p)),
        Op::Attach { src: Src::Stored { project, .. }, meta, to } => t(Key::HubOpMove)
            .replace("{sample}", &meta.name())
            .replace("{from}", &pl(project))
            .replace("{to}", &pl(to)),
        Op::Attach { meta, to, .. } => {
            t(Key::HubOpAttach).replace("{sample}", &meta.name()).replace("{to}", &pl(to))
        }
        Op::Detach { project, meta, .. } => {
            t(Key::HubOpDetach).replace("{sample}", &meta.name()).replace("{from}", &pl(project))
        }
        Op::AddFree(meta) => t(Key::HubOpAddFree).replace("{sample}", &meta.name()),
        Op::ForgetFree(p) => t(Key::HubOpForgetFree).replace("{sample}", &model::file_label(p)),
    }
}

pub(super) fn empty_hint(ui: &Ui, tokens: &Tokens, rect: Rect, empty: bool, text: &str) {
    if !empty || !rect.is_positive() {
        return;
    }
    let galley = ui.painter().layout(
        text.to_owned(),
        FontId::proportional(12.0),
        tokens.muted.to_color32(),
        rect.width() - 40.0,
    );
    let pos = rect.center() - galley.size() / 2.0;
    ui.painter().galley(pos, galley, tokens.muted.to_color32());
}

pub(super) fn status_line(ui: &mut Ui, tokens: &Tokens, locale: Locale, state: &ProjectModalState) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.set_min_height(18.0);
        if let Some(exec) = &state.exec {
            let (done, total) = exec.progress();
            ui.add(egui::Spinner::new().size(12.0));
            ui.label(
                RichText::new(
                    locale
                        .t(Key::HubApplying)
                        .replace("{done}", &done.to_string())
                        .replace("{total}", &total.to_string()),
                )
                .size(12.0)
                .color(tokens.ink_dim.to_color32()),
            );
            return;
        }
        // Файлы из проводника над окном: куда они лягут.
        let files = dnd::os_hovered(ui.ctx());
        if files > 0 {
            let n = files.to_string();
            let text = match dnd::os_drop_target(state) {
                Some(p) => locale
                    .t(Key::HubDropInto)
                    .replace("{n}", &n)
                    .replace("{name}", &model::project_label(&p)),
                None => locale.t(Key::HubDropFree).replace("{n}", &n),
            };
            ui.label(RichText::new(text).size(12.0).color(tokens.accent.to_color32()));
            return;
        }
        if let Some(status) = &state.status {
            let color =
                if status.error { tokens.warn.to_color32() } else { tokens.ink_dim.to_color32() };
            ui.add(egui::Label::new(RichText::new(&status.text).size(12.0).color(color)).wrap());
            return;
        }
        // RV-D 25: битый / нечитаемый реестр свободных семплов — видно, пока
        // не появится другое сообщение.
        if let Some(problem) = state.registry.problem() {
            let text = match problem {
                registry::Problem::Corrupt { kept_as } => {
                    locale.t(Key::HubRegistryCorrupt).replace(
                        "{file}",
                        &kept_as.file_name().map_or_else(
                            || kept_as.display().to_string(),
                            |n| n.to_string_lossy().into_owned(),
                        ),
                    )
                }
                registry::Problem::Unreadable { error } => {
                    locale.t(Key::HubRegistryUnreadable).replace("{err}", error)
                }
            };
            ui.add(
                egui::Label::new(RichText::new(text).size(12.0).color(tokens.warn.to_color32()))
                    .wrap(),
            );
            return;
        }
        if let Some((done, total)) = state.filter_progress() {
            ui.add(egui::Spinner::new().size(12.0));
            let text = locale
                .t(Key::HubFilterLoading)
                .replace("{done}", &done.to_string())
                .replace("{total}", &total.to_string());
            ui.label(RichText::new(text).size(11.5).color(tokens.ink_dim.to_color32()));
            return;
        }
        let n = state.tree.selection_len() + state.free_state.selection_len();
        let mut text = locale.t(Key::HubHint).to_owned();
        if n > 1 {
            text =
                format!("{} · {text}", locale.t(Key::HubSelected).replace("{n}", &n.to_string()));
        }
        ui.add(
            egui::Label::new(RichText::new(text).size(11.5).color(tokens.muted.to_color32()))
                .truncate(),
        );
    });
}
