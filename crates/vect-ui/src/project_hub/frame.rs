//! Кадр хаба: рисование, подготовка (пробы, диалоги, брошенные файлы), пересборка строк.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use egui::{Rect, Ui, Vec2};
use egui_vtable::{DropPositions, Selection, TableConfig, virtual_table_with};
use egui_vtree::{TreeConfig, virtual_tree_with};
use vect_theme::Tokens;

use super::Open;
use super::actions::{keyboard, on_free_events, on_tree_events};
use super::menu::context_menu;
use super::model::{Op, SampleMeta, Src, View, path_key};
use super::panes::{
    empty_hint, free_columns, free_header, list_frame, pending_button, projects_header,
    status_line, tree_columns,
};
use super::rows::{BuildCtx, Palette, WorkState};
use super::{
    DLG_ADD_FREE, DLG_ADD_TO_PROJECT, DLG_OPEN, FILTER_PEEKS, HubEnv, HubRequest, LIST_H, Pane,
    ProjectModalState, SamplesPeek, Status, dnd, model, rows, split,
};
use crate::i18n::{Key, Locale};
use crate::view::{LoadState, ViewState};

/// Нарисовать хаб. Возвращает просьбу к App.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
) -> HubRequest {
    let ctx = ui.ctx().clone();
    // MP-1: открытые проекты — все «текущие» в дереве; активный — цель
    // действий по умолчанию.
    let all = env.view.project_paths();
    let current = Open { active: env.view.active_project(), all: &all };
    let mut req = HubRequest::None;
    let busy = state.is_busy();

    dnd::sync(&ctx, state);
    state.stores_known = env.samples_dir.is_some();
    prepare(&ctx, env, state, current, locale, &mut req);

    // Фильтр и отложенные изменения.
    // Общее поле фильтра (лупа, счёт «N из M» обоих списков, очистка, Esc).
    let (shown, total) = {
        let rules = dnd::Rules::new(state.drag.as_ref(), &state.view, locale);
        let tree = state.tree.matched_len_with(&state.arena, &rules);
        let free_cols = super::panes::free_columns(locale);
        let free = state.free_state.filtered_len_with(
            &state.free_rows,
            &rules,
            state.rows_version,
            &free_cols,
        );
        (tree + free, state.arena.len() + state.free_rows.len())
    };
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            pending_button(ui, tokens, locale, state, current);
            let before = state.filter.clone();
            crate::vtable::filter_bar_counted(
                ui,
                locale,
                locale.t(Key::HubFilterHint),
                &mut state.filter,
                shown,
                total,
            );
            if state.filter != before {
                let f = state.filter.clone();
                state.tree.set_filter(&f);
                state.free_state.set_filter(&f);
            }
        });
    });
    ui.add_space(6.0);

    // SET-1: ширины списков — от сплиттера между ними (до самих списков:
    // отпускание применяется в этом же кадре).
    let full = ui.available_width();
    let gap = split::GAP;
    let top = ui.cursor().min;
    let (left_w, right_w) = split::show(
        ui,
        &mut state.split,
        env.settings.layout.hub_split,
        top,
        full,
        locale.t(Key::HubSplitter),
    );
    let mut tree_rect = Rect::NOTHING;
    let mut free_rect = Rect::NOTHING;
    let mut tree_ev = None;
    let mut free_ev = None;

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(
            Vec2::new(left_w, LIST_H + 60.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(left_w);
                projects_header(ui, tokens, locale, env, state, current, busy, &mut req);
                let (rect, ev) = list_frame(ui, tokens, left_w, |ui| {
                    let cols = tree_columns(locale);
                    let cfg = TreeConfig {
                        selection: Selection::Multi,
                        copy_overflow: crate::vtable::COPY_OVERFLOW,
                        text_editable: !busy,
                        keyboard_nav: true,
                        row_h: 22.0,
                        columns_menu_title: locale.t(Key::HubColumns),
                        // Двойной клик по проекту — «открыть», не раскрыть.
                        double_click_toggles: false,
                        drag_rows: !busy,
                        accept_drops: !busy,
                        // Цель — проект строки: рамка «внутрь», без линий
                        // «между» (порядка семплов в проекте нет).
                        drop_positions: DropPositions::INTO,
                        ..Default::default()
                    };
                    let theme = crate::theme::table_theme();
                    let rules = dnd::Rules::new(state.drag.as_ref(), &state.view, locale);
                    virtual_tree_with(
                        ui,
                        dnd::tree_id(),
                        &mut state.arena,
                        &rules,
                        &cols,
                        &cfg,
                        theme,
                        &mut state.tree,
                    )
                });
                tree_rect = rect;
                tree_ev = Some(ev);
            },
        );
        ui.allocate_ui_with_layout(
            Vec2::new(right_w, LIST_H + 60.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(right_w);
                free_header(ui, tokens, locale, state, current, busy);
                let (rect, ev) = list_frame(ui, tokens, right_w, |ui| {
                    let cols = free_columns(locale);
                    let cfg = TableConfig {
                        selection: Selection::Multi,
                        copy_overflow: crate::vtable::COPY_OVERFLOW,
                        row_h: 22.0,
                        borders: egui_vtable::Borders {
                            outer: true,
                            inner_h: false,
                            inner_v: false,
                        },
                        columns_menu_title: locale.t(Key::HubColumns),
                        drag_rows: !busy,
                        accept_drops: !busy,
                        // Цель — весь список свободных: строка под
                        // указателем рамкой «внутрь».
                        drop_positions: DropPositions::INTO,
                        ..Default::default()
                    };
                    let theme = crate::theme::table_theme();
                    let rules = dnd::Rules::new(state.drag.as_ref(), &state.view, locale);
                    virtual_table_with(
                        ui,
                        dnd::free_id(),
                        &state.free_rows,
                        &rules,
                        state.rows_version,
                        &cols,
                        &cfg,
                        theme,
                        &mut state.free_state,
                    )
                });
                free_rect = rect;
                free_ev = Some(ev);
            },
        );
    });
    state.split.set_block_height(tree_rect.bottom().max(free_rect.bottom()) - top.y);

    let tree_ev = tree_ev.unwrap_or_default();
    let free_ev = free_ev.unwrap_or_default();
    // UI-3: отказы копирования и прерванная правка имени — уведомлением.
    crate::notice::tree_events(&ctx, crate::notice::Surface::HubProjects, &tree_ev);
    crate::notice::table_events(&ctx, crate::notice::Surface::HubFree, &free_ev);
    on_tree_events(&tree_ev, state, current, locale, &mut req);
    empty_hint(ui, tokens, tree_rect, state.arena.is_empty(), locale.t(Key::HubProjectsEmpty));
    on_free_events(&free_ev, state, &mut req);
    empty_hint(ui, tokens, free_rect, state.free_rows.is_empty(), locale.t(Key::HubFreeEmpty));
    if !busy {
        dnd::on_tree(&ctx, &tree_ev, state, current, locale);
        dnd::on_free(&ctx, &free_ev, state, current, locale);
        dnd::feedback(&ctx, locale, state, [tree_rect, free_rect]);
        context_menu(ui, tokens, locale, env, state, current, &mut req);
        keyboard(&ctx, env, state, current, locale);
    }
    status_line(ui, tokens, locale, state);
    req
}

/// Всё, что готовится до рисования: пробы, диалоги, брошенные файлы,
/// список проектов, пересборка строк.
fn prepare(
    ctx: &egui::Context,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    req: &mut HubRequest,
) {
    // Пробы файлов: хэши свободных семплов — в реестр.
    let got = state.prober.poll();
    let mut learned = false;
    for (path, stat) in got {
        learned |= state.registry.learn(&path, stat.kind, stat.sha256);
    }
    if learned {
        state.save_registry();
    }

    state.samples_dir = env.settings.resolved_artifacts_dir();
    // Проекты: текущий, недавние, каталог проектов.
    let dir = env.settings.resolved_projects_dir();
    if state.fresh {
        state.prober.reset();
        state.forget_peeks();
        state.refresh_registry();
    }
    state.prober.want_scan(ctx, &dir);
    let mut seen: HashSet<String> = HashSet::new();
    let mut projects: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if seen.insert(path_key(&p)) {
            projects.push(p);
        }
    };
    for c in current.all {
        push(c.clone());
    }
    for p in &env.settings.application.recent_projects {
        push(PathBuf::from(p));
    }
    if let Some(found) = state.prober.scanned(&dir) {
        for p in found {
            push(p.clone());
        }
    }
    state.projects = projects;
    if state.fresh {
        state.expanded.clear();
        for c in current.all {
            state.expanded.insert(path_key(c));
        }
        state.expanded_gen += 1;
    }
    // Раскрытые проекты должны быть прочитаны. Раскрытие помнится по пути
    // в дереве (у переименованного в плане — новый), читается файл на
    // диске (старый путь).
    let mut to_peek: Vec<PathBuf> =
        state.projects.iter().filter(|p| state.expanded.contains(&path_key(p))).cloned().collect();
    to_peek.extend(
        state
            .view
            .projects
            .iter()
            .filter(|p| !p.new && p.was.is_some() && state.expanded.contains(&path_key(&p.path)))
            .map(|p| p.disk_path().to_path_buf()),
    );
    for p in to_peek {
        state.want_peek(&p);
    }
    // Фильтр ищет по семплам *всех* проектов: непрочитанные читаются в
    // фоне — писателем `.vectre` (единственный владелец файлов проектов,
    // UI-C-2), не больше `FILTER_PEEKS` разом, чтобы запись пользователя
    // не ждала за сотней чтений. Дерево раскрывает предков совпадений само.
    if !state.filter.trim().is_empty() {
        let in_flight = state.peeks.values().filter(|p| matches!(p, SamplesPeek::Loading)).count()
            + state.peek_wanted.len();
        let unread: Vec<PathBuf> = state
            .projects
            .iter()
            .filter(|p| !state.peeks.contains_key(*p) && !state.peek_wanted.contains(p))
            .take(FILTER_PEEKS.saturating_sub(in_flight))
            .cloned()
            .collect();
        for p in unread {
            state.want_peek(&p);
        }
    }
    for p in state.projects.clone() {
        state.prober.want(ctx, &p, false);
    }

    // Диалоги.
    if let Some(Some(path)) = crate::dialogs::take_one(DLG_OPEN) {
        state.expanded.insert(path_key(&path));
        state.expanded_gen += 1;
        state.select_after_build = Some(rows::project_key(&path));
        *req = HubRequest::RememberProject(path);
    }
    if let Some(paths) = crate::dialogs::take(DLG_ADD_TO_PROJECT)
        && let Some(to) = state.add_target.take()
    {
        paths.iter().for_each(|p| state.choose(p));
        let ops = paths
            .into_iter()
            .map(|p| Op::Attach { src: Src::File, meta: SampleMeta::of_path(p), to: to.clone() })
            .collect();
        state.stage(current, locale, ops);
    }
    if let Some(paths) = crate::dialogs::take(DLG_ADD_FREE) {
        paths.iter().for_each(|p| state.choose(p));
        let ops = paths.into_iter().map(|p| Op::AddFree(SampleMeta::of_path(p))).collect();
        state.stage(current, locale, ops);
    }
    // Брошенные из проводника: в выделенный проект или в свободные.
    // Указателя над окном во время перетаскивания из проводника Windows не
    // сообщает (winit шлёт только `HoveredFile`/`DroppedFile`), поэтому
    // цель — выделение, а не строка под указателем; куда лягут файлы,
    // пока их несут, пишет строка состояния.
    if !state.os_drops.is_empty() {
        let paths = std::mem::take(&mut state.os_drops);
        paths.iter().for_each(|p| state.choose(p));
        let target = dnd::os_drop_target(state);
        let ops = paths
            .into_iter()
            .filter(|p| !dnd::is_project_file(Some(p)))
            .map(|p| match &target {
                Some(to) => {
                    Op::Attach { src: Src::File, meta: SampleMeta::of_path(p), to: to.clone() }
                }
                None => Op::AddFree(SampleMeta::of_path(p)),
            })
            .collect();
        state.stage(current, locale, ops);
    }

    // База сменилась под планом — снять невозможные правки.
    let base_key = {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        state.peeks_gen.hash(&mut h);
        state.registry.version().hash(&mut h);
        state.projects.hash(&mut h);
        current.hash(&mut h);
        h.finish()
    };
    if state.base_seen != Some(base_key) {
        state.base_seen = Some(base_key);
        let dropped = state.with_base(current, |plan, base| plan.normalize(base));
        if dropped > 0 {
            state.status =
                Some(Status { text: locale.t(Key::HubPlanDropped).to_owned(), error: true });
        }
    }

    stage_deletes_after_read(state, current, locale);
    rebuild(ctx, env, state, current, locale);
    state.fresh = false;
}

/// RV-H 11: удаления, ждавшие чтения списков семплов, — в план, когда
/// списки прочитаны (или оказались нечитаемыми); ещё не запрошенный —
/// запросить.
pub(super) fn stage_deletes_after_read(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
) {
    if state.delete_after_read.is_empty() {
        return;
    }
    let view = state.with_base(current, |plan, base| plan.project(base));
    let mut ops = Vec::new();
    let mut peek = Vec::new();
    state.delete_after_read.retain(|path| {
        let Some(p) = view.project(path) else {
            return false;
        };
        match p.samples {
            model::SamplesView::Ready(_) | model::SamplesView::Failed(_) => {
                ops.push(Op::DeleteProject(path.clone()));
                false
            }
            model::SamplesView::Unknown => {
                peek.push(p.disk_path().to_path_buf());
                true
            }
            model::SamplesView::Loading => true,
        }
    });
    for p in peek {
        state.want_peek(&p);
    }
    if !ops.is_empty() {
        state.stage(current, locale, ops);
    }
}

/// Пересобрать строки, если что-то из входов изменилось.
fn rebuild(
    ctx: &egui::Context,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
) {
    // RV-H 28: состояние семплов текущего проекта («Открыт», «Разблокирован»,
    // «Проанализирован») — ровно то, что читает `work` ниже, а не счётчики
    // вкладок: готовые функции образа их не меняют.
    let work_fp = work_fingerprint(&state.view, env.view, env.unlocked);
    // Цвета строк — из темы: смена темы при открытом хабе тоже пересборка.
    let palette = Palette {
        accent: crate::theme::accent(),
        ok: crate::theme::ok(),
        warn: crate::theme::warn(),
        danger: crate::theme::danger(),
    };
    let key = {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        state.plan.version().hash(&mut h);
        state.peeks_gen.hash(&mut h);
        state.registry.version().hash(&mut h);
        state.prober.version().hash(&mut h);
        state.projects.hash(&mut h);
        state.expanded_gen.hash(&mut h);
        locale.code().hash(&mut h);
        current.hash(&mut h);
        work_fp.hash(&mut h);
        state.stores_gen.hash(&mut h);
        env.samples_dir.hash(&mut h);
        [palette.accent, palette.ok, palette.warn, palette.danger].hash(&mut h);
        h.finish()
    };
    if state.built == Some(key) {
        return;
    }
    // Идёт перетаскивание — пересборка всё равно (RV-H 27): что тащат,
    // захвачено в `dnd::Drag`, свои узлы виджет узнаёт по ключам строк.
    state.built = Some(key);
    state.view = state.with_base(current, |plan, base| plan.project(base));

    // Пробы для всех видимых семплов (один раз на путь; свободным — с хэшем).
    for p in &state.view.projects {
        if let model::SamplesView::Ready(samples) = &p.samples {
            for s in samples {
                state.prober.want_recorded(ctx, &s.meta.path, false);
            }
        }
    }
    for f in &state.view.free {
        state.prober.want_recorded(ctx, &f.meta.path, f.meta.sha256.is_none());
    }

    let work = |project: &Path, record: u64| work_state(env.view, env.unlocked, project, record);
    let expanded_set = &state.expanded;
    let expanded = |p: &Path| expanded_set.contains(&path_key(p));
    // SCR-2: отметка «сохранённый анализ» — есть ли файл хранилища
    // (`stat` на строку при пересборке, не на кадр).
    let stored = |sha: &[u8; 32]| {
        let path = vect_project::samples::store_path(env.samples_dir?, sha);
        path.is_file().then_some(path)
    };
    let cx = BuildCtx {
        locale,
        palette,
        prober: &state.prober,
        work: &work,
        expanded: &expanded,
        stored: &stored,
    };
    let mut arena = rows::build_tree(&state.view, &cx);
    let free_rows = rows::build_free(&state.view, &cx);

    // Выделение, якорь, курсор и прокрутка — через пересборку по ключам
    // строк (egui-vtree `remap_selection_by_key`); раскрытие — по `state.expanded`,
    // как его собрал `build_tree`.
    let _ = state.tree.remap_selection_by_key(&state.arena, &mut arena);
    let new_ids = rows::keys_of(&arena);
    state.arena = arena;
    state.free_rows = free_rows;
    state.rows_version += 1;

    // Строка может появиться не в этой пересборке (проект, добавленный в
    // недавние, придёт в список кадром позже) — ждём её, а не теряем.
    if let Some(key) = state.select_after_build {
        if let Some(&id) = new_ids.get(&key) {
            state.tree.select(id);
            state.tree.scroll_to_node(id);
            state.free_state.clear_selection();
            state.pane = Pane::Tree;
            state.select_after_build = None;
        } else if let Some(i) = state.free_rows.iter().position(|r| r.key == key) {
            state.free_state.select(i);
            state.free_state.scroll_to_row(i);
            state.tree.clear_selection();
            state.pane = Pane::Free;
            state.select_after_build = None;
        }
    }
    if let Some(path) = state.edit_after_build.clone()
        && let Some(&id) = new_ids.get(&rows::project_key(&path))
    {
        state.edit_after_build = None;
        state.tree.select(id);
        state.tree.scroll_to_node(id);
        if !state.tree.start_editing(id, rows::COL_NAME, model::project_label(&path)) {
            tracing::warn!("project rename: the tree did not start editing");
        }
        state.free_state.clear_selection();
        state.pane = Pane::Tree;
    }
    if state.tree.selection_len() == 0
        && state.free_state.selection_len() == 0
        && let Some(c) = current.active
        && let Some(&id) = new_ids.get(&rows::project_key(c))
    {
        state.tree.select(id);
        state.tree.scroll_to_node(id);
    }
}

/// Состояние семпла (запись `record` открытого проекта `project`) в
/// рабочей области — по id его вкладки (MP-1: слот проекта и запись).
fn work_state(
    view: &ViewState,
    unlocked: &HashSet<u64>,
    project: &Path,
    record: u64,
) -> Option<WorkState> {
    let id = view.tab_id_in(project, record)?;
    if matches!(view.functions_of(id), Some(LoadState::Ready(_))) {
        Some(WorkState::Analyzed)
    } else if unlocked.contains(&id) {
        Some(WorkState::Unlocked)
    } else if view.images().iter().any(|i| i.image_id == id) {
        Some(WorkState::Open)
    } else {
        None
    }
}

/// Отпечаток состояний семплов, которые сборка строк спрашивает у
/// [`work_state`]: сохранённые семплы текущего проекта прошлой проекции.
/// Сменилась проекция — сменились и другие части ключа пересборки, так что
/// прошлой достаточно.
fn work_fingerprint(projection: &View, view: &ViewState, unlocked: &HashSet<u64>) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in projection.projects.iter().filter(|p| p.current) {
        if let model::SamplesView::Ready(samples) = &p.samples {
            for s in samples.iter().filter(|s| s.pending.is_none()) {
                if let Some(id) = s.image_id {
                    (id, work_state(view, unlocked, &p.path, id)).hash(&mut h);
                }
            }
        }
    }
    h.finish()
}
