//! Действия хаба: события списков, перенос, удаление, переименование, диалоги файлов, клавиши.

use std::path::{Path, PathBuf};

use egui_vtree::NodeId;

use super::Open;
use super::frame::stage_deletes_after_read;
use super::model::{Op, Plan, Reject, Src, path_key, same_path};
use super::panes::tree_targets;
use super::rows::TreeWhat;
use super::{
    DLG_ADD_FREE, DLG_ADD_TO_PROJECT, DLG_OPEN, Focus, HubEnv, HubRequest, Item, Menu, Pane,
    ProjectModalState, Status, Target, dnd, focus_of, model, rows,
};
use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;

pub(super) fn on_tree_events(
    ev: &egui_vtree::TreeEvents,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    req: &mut HubRequest,
) {
    if ev.clicked.is_some() || ev.selection_changed || ev.context.is_some() {
        state.pane = Pane::Tree;
        if ev.clicked.is_some() {
            state.free_state.clear_selection();
        }
    }
    if let Some(id) = ev.toggled_expand
        && let Some(node) = state.arena.get(id)
        && let TreeWhat::Project { path, .. } = &node.data().what
    {
        let key = path_key(path);
        if node.expanded() {
            state.expanded.insert(key);
        } else {
            state.expanded.remove(&key);
        }
        state.expanded_gen += 1;
    }
    if let Some((id, col, text)) = &ev.cell_edit_committed
        && *col == rows::COL_NAME
        && let Some(TreeWhat::Project { path, .. }) =
            state.arena.get(*id).map(|n| n.data().what.clone())
    {
        rename(state, current, locale, &path, text);
    }
    let activated = ev.activated.or(ev.double_clicked);
    if let Some(id) = activated
        && !state.tree.is_editing()
        && let Some(node) = state.arena.get(id)
    {
        *req = HubRequest::Accept(Some(focus_of(&node.data().what)));
    }
    if let Some((_, pos)) = ev.context {
        state.menu = Some(Menu { pane: Pane::Tree, pos, fresh: true });
    }
}

pub(super) fn on_free_events(
    ev: &egui_vtable::TableEvents,
    state: &mut ProjectModalState,
    req: &mut HubRequest,
) {
    if ev.clicked.is_some() || ev.selection_changed || ev.context.is_some() {
        state.pane = Pane::Free;
        if ev.clicked.is_some() {
            state.tree.clear_selection();
        }
    }
    if let Some(i) = ev.activated.or(ev.double_clicked)
        && let Some(row) = state.free_rows.get(i)
    {
        *req = HubRequest::Accept(Some(Focus::Free(row.meta.path.clone())));
    }
    if let Some((i, pos)) = ev.context {
        if !state.free_state.is_selected(i) {
            state.free_state.select(i);
        }
        state.menu = Some(Menu { pane: Pane::Free, pos, fresh: true });
    }
}

/// Выделенные семплы дерева как перетаскиваемые элементы.
pub(super) fn tree_items(state: &ProjectModalState) -> Vec<Item> {
    state
        .tree
        .selected()
        .filter_map(|id| state.arena.get(id))
        .filter_map(|n| dnd::item_of(&n.data().what))
        .collect()
}

pub(super) fn free_items(state: &ProjectModalState) -> Vec<Item> {
    state
        .free_state
        .selected()
        .filter_map(|i| state.free_rows.get(i))
        .map(|r| Item::Free { meta: r.meta.clone() })
        .collect()
}

/// Разложить перенос элементов в правки плана.
pub(super) fn move_items(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    items: Vec<Item>,
    target: &Target,
) {
    let mut ops = Vec::new();
    let mut first_err = None;
    for item in items {
        match (item, target) {
            (Item::Stored { project, image_id, meta }, Target::Project(to)) => {
                if !same_path(&project, to) {
                    ops.push(Op::Attach {
                        src: Src::Stored { project, image_id },
                        meta,
                        to: to.clone(),
                    });
                }
            }
            (Item::Stored { project, image_id, meta }, Target::Free) => {
                ops.push(Op::Detach { project, image_id, meta });
            }
            (Item::Pending { seq, .. }, Target::Project(to)) => {
                let r = state.with_base(current, |plan, base| plan.retarget(base, seq, to));
                if let Err(e) = r
                    && e != Reject::SameProject
                {
                    first_err.get_or_insert(e);
                }
            }
            (Item::Pending { seq, .. }, Target::Free) => {
                if let Err(e) = state.with_base(current, |plan, base| plan.unattach(base, seq)) {
                    first_err.get_or_insert(e);
                }
            }
            (Item::Free { meta }, Target::Project(to)) => {
                ops.push(Op::Attach { src: Src::Free, meta, to: to.clone() });
            }
            (Item::Free { .. }, Target::Free) => {}
        }
    }
    if ops.is_empty() {
        state.report(locale, first_err);
    } else {
        state.stage(current, locale, ops);
        if state.status.is_none() {
            state.report(locale, first_err);
        }
    }
}

/// Del: проект — удалить файл, семпл — убрать из проекта, свободный —
/// убрать из списка. Новые (ещё не созданные) — отменить их правку.
pub(super) fn remove_selected(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    pane: Pane,
) {
    match pane {
        Pane::Tree => {
            let mut ops = Vec::new();
            let mut undo = Vec::new();
            let mut samples = Vec::new();
            let mut wait_read: Vec<PathBuf> = Vec::new();
            for id in state.tree.selected().collect::<Vec<_>>() {
                let Some(node) = state.arena.get(id) else { continue };
                match &node.data().what {
                    TreeWhat::Project { path, new: true, .. } => {
                        if let Some(seq) = create_seq(&state.plan, path) {
                            undo.push(seq);
                        }
                    }
                    TreeWhat::Project { path, .. } => {
                        // RV-H 11: семплы проекта должны быть известны —
                        // иначе сначала прочитать их, потом удалить.
                        let known = state.view.project(path).is_some_and(|p| {
                            matches!(
                                p.samples,
                                model::SamplesView::Ready(_) | model::SamplesView::Failed(_)
                            )
                        });
                        if known {
                            ops.push(Op::DeleteProject(path.clone()));
                        } else {
                            wait_read.push(path.clone());
                        }
                    }
                    TreeWhat::Sample { .. } => {}
                    TreeWhat::Note { .. } => {}
                }
            }
            samples.extend(tree_items(state));
            // Семплы удаляемых проектов уходят с проектом.
            samples.retain(|it| match it {
                Item::Stored { project, .. } => {
                    !ops.iter()
                        .any(|op| matches!(op, Op::DeleteProject(p) if same_path(p, project)))
                        && !wait_read.iter().any(|p| same_path(p, project))
                }
                _ => true,
            });
            move_items(state, current, locale, samples, &Target::Free);
            for seq in undo {
                let _ = state.with_base(current, |plan, base| plan.undo(base, seq));
            }
            state.stage(current, locale, ops);
            if let Some(first) = wait_read.first() {
                state.status = Some(Status {
                    text: locale
                        .t(Key::HubDeleteWaitsRead)
                        .replace("{name}", &model::project_label(first)),
                    error: false,
                });
            }
            for p in wait_read {
                if !state.delete_after_read.iter().any(|q| same_path(q, &p)) {
                    state.delete_after_read.push(p);
                }
            }
            stage_deletes_after_read(state, current, locale);
        }
        Pane::Free => {
            let mut ops = Vec::new();
            for i in state.free_state.selected().collect::<Vec<_>>() {
                let Some(row) = state.free_rows.get(i) else { continue };
                // Только что добавленный в свободные — отменить добавление.
                let add_seq = row.pending.filter(|seq| {
                    state.plan.ops().iter().any(|(s, op)| s == seq && matches!(op, Op::AddFree(_)))
                });
                match add_seq {
                    Some(seq) => {
                        let _ = state.with_base(current, |plan, base| plan.undo(base, seq));
                    }
                    None => ops.push(Op::ForgetFree(row.meta.path.clone())),
                }
            }
            state.free_state.clear_selection();
            state.stage(current, locale, ops);
        }
    }
}

fn create_seq(plan: &Plan, path: &Path) -> Option<model::Seq> {
    plan.ops()
        .iter()
        .find(|(_, op)| matches!(op, Op::CreateProject(p) if same_path(p, path)))
        .map(|(s, _)| *s)
}

pub(super) fn forget_projects(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    env: &HubEnv<'_>,
) {
    let sel = tree_targets(state);
    if !sel.forgettable(&env.settings.resolved_projects_dir()) {
        return;
    }
    let ops = sel.forget.into_iter().map(|(p, _)| Op::ForgetProject(p)).collect();
    state.stage(current, locale, ops);
}

pub(super) fn start_rename(state: &mut ProjectModalState, id: NodeId) {
    if let Some(node) = state.arena.get(id)
        && let TreeWhat::Project { path, .. } = &node.data().what
    {
        let name = model::project_label(path);
        state.tree.select(id);
        if !state.tree.start_editing(id, rows::COL_NAME, name) {
            tracing::warn!("project rename: the tree did not start editing");
        }
    }
}

fn rename(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    from: &Path,
    text: &str,
) {
    let file = match model::project_file_name(text) {
        Ok(f) => f,
        Err(_) => {
            state.report(locale, Some(Reject::BadName));
            return;
        }
    };
    let to = from.with_file_name(file);
    if same_path(&to, from) {
        return;
    }
    // Файл с таким именем уже на диске — отказ сразу, а не на «Принять».
    let on_disk = is_taken(&to) && !same_path(&to, from);
    if on_disk {
        state.report(locale, Some(Reject::ProjectExists));
        return;
    }
    let r = state.with_base(current, |plan, base| plan.rename(base, from, to.clone()));
    match r {
        Ok(()) => {
            let key = path_key(from);
            if state.expanded.remove(&key) {
                state.expanded.insert(path_key(&to));
                state.expanded_gen += 1;
            }
            state.select_after_build = Some(rows::project_key(&to));
            state.status = None;
        }
        Err(e) => state.report(locale, Some(e)),
    }
}

/// Имя в папке занято — файлом или ссылкой; сама ссылка не проходится.
fn is_taken(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub(super) fn new_project(
    state: &mut ProjectModalState,
    env: &HubEnv<'_>,
    current: Open<'_>,
    locale: Locale,
) {
    let dir = env.settings.resolved_projects_dir();
    let path = model::unique_project_path(&dir, &state.view, &is_taken);
    let r = state.with_base(current, |plan, base| plan.push(base, Op::CreateProject(path.clone())));
    match r {
        Ok(_) => {
            state.expanded.insert(path_key(&path));
            state.expanded_gen += 1;
            state.edit_after_build = Some(path);
            state.status = None;
        }
        Err(e) => state.report(locale, Some(e)),
    }
}

pub(super) fn refresh(state: &mut ProjectModalState) {
    state.prober.reset();
    state.forget_peeks();
    state.status = None;
    state.refresh_registry();
}

pub(super) fn open_dialog(ctx: &egui::Context, settings: &Settings) {
    let start = settings.resolved_projects_dir();
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter("VectRE project", &["vectre"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    crate::dialogs::spawn(ctx, DLG_OPEN, crate::dialogs::Kind::File, dialog);
}

pub(super) fn add_files_dialog(ctx: &egui::Context, state: &mut ProjectModalState, to: PathBuf) {
    state.add_target = Some(to);
    spawn_files(ctx, DLG_ADD_TO_PROJECT, &state.samples_dir);
}

/// Системный диалог выбора нескольких файлов (на своём потоке).
pub(super) fn spawn_files(ctx: &egui::Context, key: &str, start: &Path) {
    // Образы — фильтром по умолчанию, «Все файлы» — рядом: образ узнаётся по
    // содержимому, `.bin` и любое имя добавляются (BIN).
    let dialog = crate::dialogs::image_dialog(start, &[]);
    crate::dialogs::spawn(ctx, key, crate::dialogs::Kind::Files, dialog);
}

/// Клавиши хаба (не когда печатают в поле, не при открытом меню).
pub(super) fn keyboard(
    ctx: &egui::Context,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
) {
    if ctx.egui_wants_keyboard_input() || state.menu.is_some() || state.confirm.is_some() {
        return;
    }
    let none = egui::Modifiers::NONE;
    let cmd = egui::Modifiers::COMMAND;
    let take = |mods, key| ctx.input_mut(|i| i.consume_key(mods, key));
    if take(none, egui::Key::Delete) {
        remove_selected(state, current, locale, state.pane);
    } else if take(cmd, egui::Key::N) {
        new_project(state, env, current, locale);
    } else if take(cmd, egui::Key::O) {
        open_dialog(ctx, env.settings);
    } else if take(none, egui::Key::Insert) {
        match state.pane {
            Pane::Tree => {
                let to = tree_targets(state)
                    .target_project
                    .or_else(|| current.default_target().map(Path::to_path_buf));
                if let Some(to) = to {
                    add_files_dialog(ctx, state, to);
                }
            }
            Pane::Free => spawn_files(ctx, DLG_ADD_FREE, &state.samples_dir),
        }
    } else if take(cmd, egui::Key::Z) {
        let _ = state.with_base(current, |plan, base| plan.undo_last(base));
    } else if take(none, egui::Key::F5) {
        refresh(state);
    }
}
