//! Project Hub — управление проектами и семплами.
//!
//! Слева — дерево `egui-vtree`: проекты (текущий подсвечен и раскрыт),
//! под ними их семплы с форматом, хэшем, размером и состоянием. Справа —
//! таблица `egui-vtable` свободных семплов (не в проекте). Сверху общий
//! фильтр и счётчик отложенных изменений.
//!
//! **Правки отложенные**: создание, переименование, удаление проекта,
//! добавление, перенос и удаление семплов копятся в плане
//! ([`model::Plan`]) и видны в дереве/таблице сразу (зелёным), но файлы
//! не меняются до «Принять». «Отмена» (Esc, крестик в заголовке) забывает
//! план — с подтверждением, если он не пуст; «Принять» исполняет его по шагу через
//! писателя `.vectre` ([`exec::Exec`]) и, если всё удалось, открывает
//! выбранное (проект, семпл проекта или свободный семпл). Разрушительные
//! правки (удаление файла проекта, потеря аннотаций семпла при переносе
//! или удалении из проекта) подтверждаются перед исполнением.
//!
//! Действия: перетаскивание семплов дерево ↔ таблица и между проектами
//! (родной drag & drop виджетов, [`dnd`]), контекстное меню, кнопки
//! панелей, клавиши (Del, F2, Enter, Ctrl+N, Ctrl+O, Ins, Ctrl+Z, F5).
//! Файлы с диска — через системный диалог или перетаскиванием из
//! проводника: в выделенный проект или в свободные.

mod dnd;
mod exec;
mod model;
mod probe;
mod registry;
mod rows;

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use egui::{Align2, FontId, Pos2, Rect, RichText, Sense, TextEdit, Ui, Vec2};
use egui_material_icons::MaterialIcon;
use egui_material_icons::icons::{
    ICON_CLOSE, ICON_CREATE_NEW_FOLDER, ICON_DELETE, ICON_DRIVE_FILE_MOVE, ICON_EDIT,
    ICON_FOLDER_OPEN, ICON_LIBRARY_ADD, ICON_NOTE_ADD, ICON_PLAYLIST_REMOVE, ICON_REFRESH,
    ICON_SEARCH, ICON_UNDO,
};
use egui_vtable::{
    Align, ColumnDef, DropPositions, Selection, TableConfig, TableState, virtual_table_with,
};
use egui_vtree::{NodeId, TreeArena, TreeConfig, TreeState, virtual_tree_with};
use vect_theme::Tokens;

pub(crate) use exec::{Claim, HUB_TAG, is_hub_tag};
use exec::{Exec, Next};
pub(crate) use model::same_path;
pub(crate) use model::{Action, Effect, FreeEntry};
use model::{Base, Op, Plan, Reject, SampleMeta, Src, View, path_key};
use probe::Prober;
use registry::FreeRegistry;
use rows::{BuildCtx, FreeRow, Palette, TreeRow, TreeWhat, WorkState};

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;
use crate::view::{ImageTab, LoadState, ViewState};

/// Ширина карточки хаба.
pub(crate) const WIDTH: f32 = 1040.0;
/// Высота дерева и таблицы. Отведена заранее, а не взята из
/// `available_height`: в карточке `egui-modal` (авто-высота, якорь по
/// центру) та зависит от прошлого кадра, и список, заполняющий её, растил
/// бы карточку кадр за кадром.
const LIST_H: f32 = 360.0;
/// Сколько списков семплов проектов читается разом, пока фильтр ищет по
/// всем проектам.
const FILTER_PEEKS: usize = 4;

const DLG_OPEN: &str = "hub.open_project";
const DLG_ADD_TO_PROJECT: &str = "hub.add_to_project";
const DLG_ADD_FREE: &str = "hub.add_free";

/// Состояние списка образов одного проекта (читает писатель `.vectre`).
#[derive(Debug, Clone)]
pub enum SamplesPeek {
    Loading,
    Ready(Vec<ImageTab>),
    Failed(String),
}

/// Что открыть после «Принять».
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Focus {
    Project(PathBuf),
    Sample { project: PathBuf, image_id: u64 },
    Free(PathBuf),
}

/// Что хаб просит у App в этом кадре.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HubRequest {
    #[default]
    None,
    /// Принять: исполнить план и открыть выбранное.
    Accept(Option<Focus>),
    /// Существующий `.vectre` добавлен в список (в недавние проекты).
    RememberProject(PathBuf),
    /// Закрыть проект рабочей области (файлы не меняются).
    CloseWorkspaceProject,
}

/// Итог подтверждения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Apply(Option<Focus>),
    Discard,
}

#[derive(Debug, Clone)]
enum Confirm {
    Apply {
        focus: Option<Focus>,
        /// Удаляемые проекты и что станет с их семплами (RV-H 11).
        deletes: Vec<model::Deletion>,
    },
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Pane {
    #[default]
    Tree,
    Free,
}

/// Что тащат (или переносят меню / кнопкой).
#[derive(Debug, Clone)]
enum Item {
    Stored {
        project: PathBuf,
        image_id: u64,
        meta: SampleMeta,
    },
    /// Отложенный перенос/добавление в `project`.
    Pending {
        project: PathBuf,
        seq: model::Seq,
    },
    Free {
        meta: SampleMeta,
    },
}

/// Куда кладут.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Project(PathBuf),
    Free,
}

#[derive(Debug, Clone, Copy)]
struct Menu {
    pane: Pane,
    pos: Pos2,
    fresh: bool,
}

#[derive(Debug, Clone)]
struct Status {
    text: String,
    error: bool,
}

/// Состояние хаба между кадрами.
pub struct ProjectModalState {
    /// Образы проектов, прочитанные писателем `.vectre`.
    peeks: HashMap<PathBuf, SamplesPeek>,
    peek_wanted: Vec<PathBuf>,
    peeks_gen: u64,
    plan: Plan,
    registry: FreeRegistry,
    prober: Prober,
    /// Известные проекты этого кадра (текущий, недавние, каталог).
    projects: Vec<PathBuf>,
    filter: String,
    tree: TreeState,
    arena: TreeArena<TreeRow>,
    free_state: TableState,
    free_rows: Vec<FreeRow>,
    rows_version: u64,
    built: Option<u64>,
    /// Ключ базы, на которой план последний раз проверялся.
    base_seen: Option<u64>,
    view: View,
    /// Раскрытые проекты ([`path_key`]); `None` в начале — раскрыть текущий.
    expanded: HashSet<String>,
    expanded_gen: u64,
    pane: Pane,
    menu: Option<Menu>,
    /// Идущее перетаскивание семплов ([`dnd`]).
    drag: Option<dnd::Drag>,
    status: Option<Status>,
    exec: Option<Exec>,
    accept_focus: Option<Option<Focus>>,
    confirm: Option<Confirm>,
    /// После пересборки: открыть редактор имени этого проекта.
    edit_after_build: Option<PathBuf>,
    /// После пересборки: выделить строку с этим ключом.
    select_after_build: Option<u64>,
    /// RV-H 11: удалить эти проекты, как только прочитаются их списки
    /// семплов (без списка удаление не ставится — семплы бы пропали).
    delete_after_read: Vec<PathBuf>,
    add_target: Option<PathBuf>,
    os_drops: Vec<PathBuf>,
    /// Хаб только что открыт: выделить текущий проект, пересканировать.
    fresh: bool,
    /// Откуда открывать диалог выбора семплов.
    samples_dir: PathBuf,
}

impl Default for ProjectModalState {
    fn default() -> Self {
        Self::with_registry(None)
    }
}

impl std::fmt::Debug for ProjectModalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectModalState")
            .field("peeks", &self.peeks.len())
            .field("plan", &self.plan.len())
            .field("free", &self.registry.entries().len())
            .finish_non_exhaustive()
    }
}

impl ProjectModalState {
    /// Хаб с реестром свободных семплов из `path` (`None` — без диска).
    #[must_use]
    pub fn with_registry(path: Option<PathBuf>) -> Self {
        Self {
            peeks: HashMap::new(),
            peek_wanted: Vec::new(),
            peeks_gen: 0,
            plan: Plan::default(),
            registry: FreeRegistry::load(path),
            prober: Prober::default(),
            projects: Vec::new(),
            filter: String::new(),
            tree: TreeState::new(),
            arena: TreeArena::new(),
            free_state: TableState::new(),
            free_rows: Vec::new(),
            rows_version: 0,
            built: None,
            base_seen: None,
            view: View::default(),
            expanded: HashSet::new(),
            expanded_gen: 0,
            pane: Pane::Tree,
            menu: None,
            drag: None,
            status: None,
            exec: None,
            accept_focus: None,
            confirm: None,
            edit_after_build: None,
            select_after_build: None,
            delete_after_read: Vec::new(),
            add_target: None,
            os_drops: Vec::new(),
            fresh: true,
            samples_dir: PathBuf::new(),
        }
    }

    /// Реестр рядом с `VectRE.app` (в тестах — без диска).
    #[must_use]
    pub fn for_app() -> Self {
        Self::with_registry(if cfg!(test) { None } else { FreeRegistry::default_path() })
    }

    /// Список образов проектов изменился — перечитать при показе.
    pub fn forget_peeks(&mut self) {
        self.peeks.clear();
        self.peeks_gen += 1;
    }

    #[must_use]
    pub fn peek(&self, path: &Path) -> Option<&SamplesPeek> {
        self.peeks.get(path)
    }

    pub fn set_peek(&mut self, path: PathBuf, peek: SamplesPeek) {
        self.peeks.insert(path, peek);
        self.peeks_gen += 1;
    }

    /// Запросы кадра: App шлёт `Job::PeekProjectImages` и помечает Loading.
    pub fn take_peek_wanted(&mut self) -> Vec<PathBuf> {
        let wanted = std::mem::take(&mut self.peek_wanted);
        for path in &wanted {
            self.peeks.insert(path.clone(), SamplesPeek::Loading);
        }
        if !wanted.is_empty() {
            self.peeks_gen += 1;
        }
        wanted
    }

    fn want_peek(&mut self, path: &Path) {
        if !self.peeks.contains_key(path) && !self.peek_wanted.iter().any(|p| p == path) {
            self.peek_wanted.push(path.to_path_buf());
        }
    }

    /// Число отложенных правок.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.plan.len()
    }

    /// Идёт исполнение плана.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.exec.is_some()
    }

    /// Хаб закрыт: забыть отложенное и мгновенное, но не кэши.
    pub fn on_closed(&mut self) {
        self.plan.clear();
        self.menu = None;
        self.drag = None;
        self.confirm = None;
        self.status = None;
        self.accept_focus = None;
        self.edit_after_build = None;
        self.select_after_build = None;
        self.delete_after_read.clear();
        self.tree.stop_editing();
        self.fresh = true;
    }

    /// Файлы, брошенные из проводника, пока хаб открыт.
    pub fn drop_files(&mut self, paths: Vec<PathBuf>) {
        self.os_drops.extend(paths);
    }

    /// Семпл открыт без проекта — он свободный.
    pub fn note_scratch(&mut self, image: &ImageTab) {
        let meta = SampleMeta {
            path: image.path.clone(),
            kind: Some(image.kind),
            sha256: image.has_stored_hash().then_some(image.sha256),
        };
        if self.registry.add(FreeEntry { meta, added: model::unix_now() }) {
            self.save_registry();
        }
    }

    /// RV-H 11: семплы удалённого проекта (прочитанные писателем прямо
    /// перед удалением) — в свободные.
    pub fn release_samples(&mut self, images: &[ImageTab]) {
        let now = model::unix_now();
        let mut changed = false;
        for image in images {
            let meta = SampleMeta {
                path: image.path.clone(),
                kind: Some(image.kind),
                sha256: image.has_stored_hash().then_some(image.sha256),
            };
            changed |= self.registry.add(FreeEntry { meta, added: now });
        }
        if changed {
            self.save_registry();
        }
    }

    fn save_registry(&mut self) {
        if let Err(e) = self.registry.save() {
            tracing::warn!(%e, "free-sample registry not saved");
            self.status = Some(Status { text: e.to_string(), error: true });
        }
    }

    /// RV-H H3: свободные семплы, добавленные или убранные другим
    /// экземпляром VectRE, — при показе хаба и по «Обновить».
    fn refresh_registry(&mut self) {
        if let Err(e) = self.registry.refresh() {
            tracing::warn!(%e, "free-sample registry not re-read");
            self.status = Some(Status { text: e.to_string(), error: true });
        }
    }

    /// «Принять»: план пуст — сразу открыть выбранное; разрушительный —
    /// сначала подтверждение (со списком семплов удаляемых проектов).
    /// `Some(focus)` — исполнять можно сейчас.
    pub fn request_accept(
        &mut self,
        current: Option<&Path>,
        focus: Option<Focus>,
    ) -> Option<Option<Focus>> {
        if !self.plan.is_empty() && self.plan.is_destructive() {
            let deletes = self.with_base(current, |plan, base| plan.deletions(base));
            self.confirm = Some(Confirm::Apply { focus, deletes });
            return None;
        }
        Some(focus)
    }

    /// «Отмена»: `true` — закрывать; `false` — план не пуст, спросили.
    pub fn request_cancel(&mut self) -> bool {
        if self.plan.is_empty() {
            return true;
        }
        self.confirm = Some(Confirm::Discard);
        false
    }

    /// Выбранное сейчас (для «Принять» из футера / Enter).
    #[must_use]
    pub fn focus(&self) -> Option<Focus> {
        match self.pane {
            Pane::Tree => {
                let id = self.tree.cursor().filter(|id| self.tree.is_selected(*id))?;
                self.arena.get(id).map(|n| focus_of(&n.data().what))
            }
            Pane::Free => {
                let i = self.free_state.cursor().filter(|i| self.free_state.is_selected(*i))?;
                self.free_rows.get(i).map(|r| Focus::Free(r.meta.path.clone()))
            }
        }
    }

    /// Начать исполнение плана. `false` — план пуст.
    pub fn start(&mut self, current: Option<&Path>, focus: Option<Focus>) -> bool {
        if self.plan.is_empty() {
            return false;
        }
        let steps = self.with_base(current, |plan, base| plan.compile(base));
        self.plan.clear();
        self.exec = Some(Exec::new(steps));
        self.accept_focus = Some(focus);
        self.status = None;
        true
    }

    /// Следующий шаг исполнения (App отправляет действие / применяет эффекты).
    pub fn exec_next(&mut self) -> Option<ExecNext> {
        let exec = self.exec.as_mut()?;
        Some(match exec.next() {
            Next::Send { tag, action } => ExecNext::Send { tag, action },
            Next::Effects(effects) => ExecNext::Effects(effects),
            Next::Wait => ExecNext::Wait,
            Next::Done => {
                let errors = self.exec.take().map(Exec::into_errors).unwrap_or_default();
                let focus = self.accept_focus.take().flatten();
                self.forget_peeks();
                if !errors.is_empty() {
                    self.status = Some(Status { text: errors.join("\n"), error: true });
                }
                ExecNext::Done { focus, errors }
            }
        })
    }

    /// Итог задания с меткой `tag` (см. [`exec`]). `Some` — это шаг в
    /// полёте: его действие, успех и эффекты.
    pub fn exec_reply(&mut self, tag: u64, outcome: Result<(), &str>) -> Option<Claim> {
        self.exec.as_mut()?.reply(tag, outcome)
    }

    /// Поиск по всем проектам ещё читает их списки: `(прочитано, всего)`.
    #[must_use]
    pub fn filter_progress(&self) -> Option<(usize, usize)> {
        if self.filter.trim().is_empty() {
            return None;
        }
        let total = self.projects.len();
        let done = self
            .projects
            .iter()
            .filter(|p| {
                matches!(self.peeks.get(*p), Some(SamplesPeek::Ready(_) | SamplesPeek::Failed(_)))
            })
            .count();
        (done < total).then_some((done, total))
    }

    /// Тесты: пути реестра свободных семплов.
    #[cfg(test)]
    #[must_use]
    pub fn free_paths(&self) -> Vec<PathBuf> {
        self.registry.entries().iter().map(|e| e.meta.path.clone()).collect()
    }

    /// Тесты: метка шага в полёте.
    #[cfg(test)]
    #[must_use]
    pub fn inflight_tag(&self) -> Option<u64> {
        self.exec.as_ref()?.inflight_tag()
    }

    /// Эффекты на реестр свободных; остальные возвращаются App.
    pub fn apply_effects(&mut self, effects: Vec<Effect>) -> Vec<Effect> {
        let mut rest = Vec::new();
        let mut changed = false;
        for e in effects {
            match e {
                Effect::FreeAdd(entry) => changed |= self.registry.add(entry),
                Effect::FreeRemove(path) => changed |= self.registry.remove(&path),
                other => rest.push(other),
            }
        }
        if changed {
            self.save_registry();
        }
        rest
    }

    /// Тесты: начать исполнение готовых шагов.
    #[cfg(test)]
    pub fn exec_for_test(&mut self, steps: Vec<Action>) {
        let steps = steps
            .into_iter()
            .map(|action| model::Step {
                action: Some(action),
                on_ok: Vec::new(),
                label: "step".into(),
            })
            .collect();
        self.exec = Some(Exec::new(steps));
        self.accept_focus = Some(None);
    }

    /// Тесты: отложить «добавить в свободные».
    #[cfg(test)]
    pub fn stage_free_for_test(&mut self, path: PathBuf) {
        self.stage(None, Locale::En, vec![Op::AddFree(SampleMeta::of_path(path))]);
    }

    fn with_base<R>(
        &mut self,
        current: Option<&Path>,
        f: impl FnOnce(&mut Plan, &Base<'_>) -> R,
    ) -> R {
        let wanted = &self.peek_wanted;
        let loading = |p: &Path| wanted.iter().any(|w| w == p);
        let base = Base {
            projects: &self.projects,
            current,
            peeks: &self.peeks,
            free: self.registry.entries(),
            loading: &loading,
        };
        f(&mut self.plan, &base)
    }

    /// Принять пачку правок; первая причина отказа — в строку состояния.
    fn stage(&mut self, current: Option<&Path>, locale: Locale, ops: Vec<Op>) {
        if ops.is_empty() {
            return;
        }
        let out = self.with_base(current, |plan, base| plan.push_many(base, ops));
        self.report(locale, out.iter().filter_map(|r| r.err()).next());
    }

    fn report(&mut self, locale: Locale, err: Option<Reject>) {
        self.status = err.map(|e| Status { text: locale.t(reject_key(e)).to_owned(), error: true });
    }
}

/// Шаг исполнения для App.
#[derive(Debug)]
pub enum ExecNext {
    Send { tag: u64, action: Action },
    Effects(Vec<Effect>),
    Wait,
    Done { focus: Option<Focus>, errors: Vec<String> },
}

/// Внешний мир хаба на кадр.
pub(crate) struct HubEnv<'a> {
    pub settings: &'a Settings,
    pub view: &'a ViewState,
    pub unlocked: &'a HashSet<u64>,
}

fn focus_of(what: &TreeWhat) -> Focus {
    match what {
        TreeWhat::Project { path, .. } | TreeWhat::Note { project: path } => {
            Focus::Project(path.clone())
        }
        TreeWhat::Sample { project, image_id: Some(id), pending: None, .. } => {
            Focus::Sample { project: project.clone(), image_id: *id }
        }
        TreeWhat::Sample { project, .. } => Focus::Project(project.clone()),
    }
}

fn reject_key(e: Reject) -> Key {
    match e {
        Reject::ProjectExists => Key::HubErrExists,
        Reject::NotLoaded => Key::HubErrNotLoaded,
        Reject::AlreadyInProject => Key::HubErrDuplicate,
        Reject::AlreadyFree => Key::HubErrAlreadyFree,
        Reject::IsCurrent => Key::HubErrIsCurrent,
        Reject::BadName => Key::HubErrName,
        Reject::NoProject | Reject::NoSample | Reject::NotFree | Reject::SameProject => {
            Key::HubErrUnavailable
        }
    }
}

/// Нарисовать хаб. Возвращает просьбу к App.
pub(crate) fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
) -> HubRequest {
    let ctx = ui.ctx().clone();
    let current = env.view.project_path().map(Path::to_path_buf);
    let current = current.as_deref();
    let mut req = HubRequest::None;
    let busy = state.is_busy();

    dnd::sync(&ctx, state);
    prepare(&ctx, env, state, current, locale, &mut req);

    // Фильтр и отложенные изменения.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(
            RichText::new(ICON_SEARCH.codepoint)
                .font(FontId::new(15.0, ICON_SEARCH.font_family()))
                .color(tokens.muted.to_color32()),
        );
        let w = (ui.available_width() - 180.0).max(160.0);
        let edit = ui.add(
            TextEdit::singleline(&mut state.filter)
                .desired_width(w)
                .hint_text(locale.t(Key::HubFilterHint)),
        );
        if edit.changed() {
            let f = state.filter.clone();
            state.tree.set_filter(&f);
            state.free_state.set_filter(&f);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            pending_button(ui, tokens, locale, state, current);
        });
    });
    ui.add_space(6.0);

    let full = ui.available_width();
    let gap = 12.0;
    let left_w = ((full - gap) * 0.58).floor();
    let right_w = full - gap - left_w;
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
                        &theme,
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
                        &theme,
                        &mut state.free_state,
                    )
                });
                free_rect = rect;
                free_ev = Some(ev);
            },
        );
    });

    let tree_ev = tree_ev.unwrap_or_default();
    let free_ev = free_ev.unwrap_or_default();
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
    current: Option<&Path>,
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
    if let Some(c) = current {
        push(c.to_path_buf());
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
        if let Some(c) = current {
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
        let ops = paths
            .into_iter()
            .map(|p| Op::Attach { src: Src::File, meta: SampleMeta::of_path(p), to: to.clone() })
            .collect();
        state.stage(current, locale, ops);
    }
    if let Some(paths) = crate::dialogs::take(DLG_ADD_FREE) {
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
fn stage_deletes_after_read(state: &mut ProjectModalState, current: Option<&Path>, locale: Locale) {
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
    current: Option<&Path>,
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
                state.prober.want(ctx, &s.meta.path, false);
            }
        }
    }
    for f in &state.view.free {
        state.prober.want(ctx, &f.meta.path, f.meta.sha256.is_none());
    }

    let work = |id: u64| work_state(env.view, env.unlocked, id);
    let expanded_set = &state.expanded;
    let expanded = |p: &Path| expanded_set.contains(&path_key(p));
    let cx = BuildCtx { locale, palette, prober: &state.prober, work: &work, expanded: &expanded };
    let arena = rows::build_tree(&state.view, &cx);
    let free_rows = rows::build_free(&state.view, &cx);

    // Перенос выделения через пересборку — по ключам строк.
    let old: HashMap<NodeId, u64> =
        rows::keys_of(&state.arena).into_iter().map(|(k, id)| (id, k)).collect();
    let new_ids = rows::keys_of(&arena);
    state.arena = arena;
    let _ = state.tree.remap_selection(|id| old.get(&id).and_then(|k| new_ids.get(k)).copied());
    state.free_rows = free_rows;
    state.rows_version += 1;

    // Строка может появиться не в этой пересборке (проект, добавленный в
    // недавние, придёт в список кадром позже) — ждём её, а не теряем.
    if let Some(key) = state.select_after_build {
        if let Some(&id) = new_ids.get(&key) {
            state.tree.select(id);
            state.tree.scroll_to(id);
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
        state.tree.scroll_to(id);
        state.tree.start_editing(id, rows::COL_NAME, model::project_label(&path));
        state.free_state.clear_selection();
        state.pane = Pane::Tree;
    }
    if state.tree.selection_len() == 0
        && state.free_state.selection_len() == 0
        && let Some(c) = current
        && let Some(&id) = new_ids.get(&rows::project_key(c))
    {
        state.tree.select(id);
        state.tree.scroll_to(id);
    }
}

/// Состояние семпла `id` текущего проекта в рабочей области.
fn work_state(view: &ViewState, unlocked: &HashSet<u64>, id: u64) -> Option<WorkState> {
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
                    (id, work_state(view, unlocked, id)).hash(&mut h);
                }
            }
        }
    }
    h.finish()
}

fn tree_columns(locale: Locale) -> Vec<ColumnDef> {
    vec![
        ColumnDef::new(locale.t(Key::HubColName)).stretch(1.0).min(120.0).hideable(false),
        ColumnDef::new(locale.t(Key::HubColFormat)).chars(6),
        ColumnDef::new(locale.t(Key::HubColHash)).chars(9).mono(true),
        ColumnDef::new(locale.t(Key::HubColSize)).chars(9).align(Align::Right),
        ColumnDef::new(locale.t(Key::HubColState)).stretch(0.8).min(80.0),
    ]
}

fn free_columns(locale: Locale) -> Vec<ColumnDef> {
    vec![
        ColumnDef::new(locale.t(Key::HubColName)).stretch(1.0).min(110.0).hideable(false),
        ColumnDef::new(locale.t(Key::HubColFormat)).chars(6),
        ColumnDef::new(locale.t(Key::HubColHash)).chars(9).mono(true),
        ColumnDef::new(locale.t(Key::HubColSize)).chars(9).align(Align::Right),
        ColumnDef::new(locale.t(Key::HubColDir)).stretch(0.9).min(80.0),
    ]
}

/// Рамка списка ровно в `LIST_H`; возвращает прямоугольник виджета.
fn list_frame<R>(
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
fn projects_header(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
            if icon_btn(
                ui,
                ICON_CLOSE,
                muted,
                locale.t(Key::HubCloseWorkspace),
                on && current.is_some(),
            )
            .clicked()
            {
                *req = HubRequest::CloseWorkspaceProject;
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
            let add_tip = locale.t(Key::HubAddToProjectTip);
            let target = sel.target_project.clone().or_else(|| current.map(Path::to_path_buf));
            if icon_btn(ui, ICON_NOTE_ADD, accent, add_tip, on && target.is_some()).clicked()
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

fn free_header(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
            let target =
                tree_targets(state).target_project.or_else(|| current.map(Path::to_path_buf));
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

/// Что выделено в дереве — для доступности кнопок.
struct TreeSel {
    any: bool,
    single_project: Option<NodeId>,
    /// Проект, куда добавлять (выделенный проект или родитель семпла).
    target_project: Option<PathBuf>,
    /// Выделенные проекты вне каталога проектов (их можно убрать из списка).
    forget: Vec<(PathBuf, bool)>,
}

impl TreeSel {
    fn forgettable(&self, dir: &Path) -> bool {
        !self.forget.is_empty()
            && self
                .forget
                .iter()
                .all(|(p, current)| !current && !p.parent().is_some_and(|d| same_path(d, dir)))
    }
}

fn tree_targets(state: &ProjectModalState) -> TreeSel {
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

fn pending_button(
    ui: &mut Ui,
    tokens: &Tokens,
    locale: Locale,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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

fn on_tree_events(
    ev: &egui_vtree::TreeEvents,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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

fn on_free_events(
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

fn empty_hint(ui: &Ui, tokens: &Tokens, rect: Rect, empty: bool, text: &str) {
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

/// Выделенные семплы дерева как перетаскиваемые элементы.
fn tree_items(state: &ProjectModalState) -> Vec<Item> {
    state
        .tree
        .selected()
        .filter_map(|id| state.arena.get(id))
        .filter_map(|n| dnd::item_of(&n.data().what))
        .collect()
}

fn free_items(state: &ProjectModalState) -> Vec<Item> {
    state
        .free_state
        .selected()
        .filter_map(|i| state.free_rows.get(i))
        .map(|r| Item::Free { meta: r.meta.clone() })
        .collect()
}

/// Разложить перенос элементов в правки плана.
fn move_items(
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
fn remove_selected(
    state: &mut ProjectModalState,
    current: Option<&Path>,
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

fn forget_projects(
    state: &mut ProjectModalState,
    current: Option<&Path>,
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

fn start_rename(state: &mut ProjectModalState, id: NodeId) {
    if let Some(node) = state.arena.get(id)
        && let TreeWhat::Project { path, .. } = &node.data().what
    {
        let name = model::project_label(path);
        state.tree.select(id);
        state.tree.start_editing(id, rows::COL_NAME, name);
    }
}

fn rename(
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
    let on_disk = to.exists() && !same_path(&to, from);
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

fn new_project(
    state: &mut ProjectModalState,
    env: &HubEnv<'_>,
    current: Option<&Path>,
    locale: Locale,
) {
    let dir = env.settings.resolved_projects_dir();
    let path = model::unique_project_path(&dir, &state.view, &|p: &Path| p.exists());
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

fn refresh(state: &mut ProjectModalState) {
    state.prober.reset();
    state.forget_peeks();
    state.status = None;
    state.refresh_registry();
}

fn open_dialog(ctx: &egui::Context, settings: &Settings) {
    let start = settings.resolved_projects_dir();
    let mut dialog =
        rfd::FileDialog::new().set_title("VectRE").add_filter("VectRE project", &["vectre"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    crate::dialogs::spawn(ctx, DLG_OPEN, crate::dialogs::Kind::File, dialog);
}

fn add_files_dialog(ctx: &egui::Context, state: &mut ProjectModalState, to: PathBuf) {
    state.add_target = Some(to);
    spawn_files(ctx, DLG_ADD_TO_PROJECT, &state.samples_dir);
}

/// Системный диалог выбора нескольких файлов (на своём потоке).
fn spawn_files(ctx: &egui::Context, key: &str, start: &Path) {
    let mut dialog = rfd::FileDialog::new()
        .set_title("VectRE")
        .add_filter(
            "PE / minidump",
            &["exe", "dll", "sys", "ocx", "cpl", "drv", "efi", "dmp", "mdmp"],
        )
        .add_filter("*", &["*"]);
    if start.exists() {
        dialog = dialog.set_directory(start);
    }
    crate::dialogs::spawn(ctx, key, crate::dialogs::Kind::Files, dialog);
}

/// Команда контекстного меню.
enum MenuCmd {
    Open(Focus),
    AddFiles(PathBuf),
    Rename(NodeId),
    Remove(Pane),
    Forget,
    MoveTo(Target),
    Copy(String),
}

#[allow(clippy::too_many_lines)]
fn context_menu(
    ui: &Ui,
    tokens: &Tokens,
    locale: Locale,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
    let shown = egui::Popup::new(
        egui::Id::new("vect_hub_menu"),
        ui.ctx().clone(),
        egui::PopupAnchor::Position(pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::containers::menu::menu_style)
    .open_memory(set)
    .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
    .show(|ui| {
        ui.set_min_width(220.0);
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
                        egui::Button::new(RichText::new(t(Key::HubDeleteProject)).color(danger))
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
            (Some((_, TreeWhat::Sample { project, meta, .. })), _) => {
                if item(ui, t(Key::HubMenuOpen), "Enter", true)
                    && let Some((_, what)) = &cursor_what
                {
                    cmd = Some(MenuCmd::Open(focus_of(what)));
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
    });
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
    }
}

/// Клавиши хаба (не когда печатают в поле, не при открытом меню).
fn keyboard(
    ctx: &egui::Context,
    env: &HubEnv<'_>,
    state: &mut ProjectModalState,
    current: Option<&Path>,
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
                let to =
                    tree_targets(state).target_project.or_else(|| current.map(Path::to_path_buf));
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

fn status_line(ui: &mut Ui, tokens: &Tokens, locale: Locale, state: &ProjectModalState) {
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

/// Подтверждения хаба (применить разрушительный план, отбросить план)
/// — модалка поверх хаба. Отмена, Esc и крестик возвращают в хаб с планом
/// на месте; клик по подложке не делает ничего (UIFIX-1: решение — только
/// явное, см. `confirm.rs`).
pub(crate) fn show_confirm(
    ctx: &egui::Context,
    state: &mut ProjectModalState,
    locale: Locale,
) -> Option<ConfirmOutcome> {
    let confirm = state.confirm.clone()?;
    let t = |k: Key| locale.t(k);
    let (title, lines, cta): (&str, Vec<String>, &str) = match &confirm {
        Confirm::Apply { deletes, .. } => {
            let mut lines = Vec::new();
            for d in deletes {
                lines.push(
                    t(Key::HubConfirmDelete).replace("{name}", &model::project_label(&d.project)),
                );
                lines.push(deleted_samples_line(locale, d.samples.as_deref()));
            }
            // Перенос в другой проект аннотации не теряет (RV-D 14).
            let annotated =
                state.plan.ops().iter().filter(|(_, op)| matches!(op, Op::Detach { .. })).count();
            if annotated > 0 {
                lines.push(t(Key::HubConfirmAnnotations).replace("{n}", &annotated.to_string()));
            }
            (t(Key::HubConfirmApplyTitle), lines, t(Key::HubConfirmApply))
        }
        Confirm::Discard => (
            t(Key::HubConfirmDiscardTitle),
            vec![t(Key::HubConfirmDiscardBody).replace("{n}", &state.plan.len().to_string())],
            t(Key::HubConfirmDiscard),
        ),
    };
    let mut open = true;
    let out = egui_modal::Modal::new("vect_hub_confirm")
        .theme(crate::theme::modal_theme())
        .title(title)
        .icon(egui_modal::ModalIcon::Warning)
        .width(460.0)
        .close_on_backdrop(false)
        .close_button(true)
        .open(&mut open)
        .show(ctx, |ui, m| {
            for line in &lines {
                ui.label(RichText::new(line).size(13.0).color(crate::theme::ink_dim()));
            }
            ui.add_space(8.0);
            m.footer(
                ui,
                |ui, s| {
                    let _ = s
                        .button(ui, t(Key::ConfirmCancel), egui_modal::ButtonKind::Default)
                        .cancel();
                },
                |ui, s| {
                    let _ = s.button(ui, cta, egui_modal::ButtonKind::Danger).primary();
                },
            );
        });
    if out.clicked_primary {
        state.confirm = None;
        return Some(match confirm {
            Confirm::Apply { focus, .. } => ConfirmOutcome::Apply(focus),
            Confirm::Discard => ConfirmOutcome::Discard,
        });
    }
    if !open {
        state.confirm = None;
    }
    None
}

/// Строка подтверждения: что станет с семплами удаляемого проекта.
fn deleted_samples_line(locale: Locale, samples: Option<&[SampleMeta]>) -> String {
    /// Больше имён строка не перечисляет — дальше «…».
    const NAMES: usize = 6;
    match samples {
        None => locale.t(Key::HubConfirmDeleteUnreadable).to_owned(),
        Some([]) => locale.t(Key::HubConfirmDeleteEmpty).to_owned(),
        Some(samples) => {
            let mut names: Vec<String> = samples.iter().take(NAMES).map(SampleMeta::name).collect();
            if samples.len() > NAMES {
                names.push("…".to_owned());
            }
            locale
                .t(Key::HubConfirmDeleteFrees)
                .replace("{count}", &locale.samples_count(samples.len()))
                .replace("{names}", &names.join(", "))
        }
    }
}

fn icon_btn(
    ui: &mut Ui,
    icon: MaterialIcon,
    color: egui::Color32,
    tip: &str,
    enabled: bool,
) -> egui::Response {
    let size = Vec2::splat(24.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let hover = enabled && resp.hovered();
    let painter = ui.painter_at(rect);
    if hover {
        painter.rect_filled(rect.shrink(1.0), 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
    }
    let tint = if enabled { color } else { color.gamma_multiply(0.35) };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon.codepoint,
        FontId::new(16.0, icon.font_family()),
        tint,
    );
    if enabled { resp.on_hover_text(tip) } else { resp.on_disabled_hover_text(tip) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ctx: &egui::Context, state: &mut ProjectModalState, env: &HubEnv<'_>) -> HubRequest {
        let mut req = HubRequest::None;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            req = show(ui, &vect_theme::NXT_DARK, Locale::Ru, env, state);
        })
        .drop_without_applying_deltas();
        req
    }

    #[test]
    fn paints_without_a_window_and_shows_staged_free_samples() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let settings = Settings::default();
        let view = ViewState::new();
        let unlocked = HashSet::new();
        let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked };
        let mut state = ProjectModalState::default();
        assert_eq!(frame(&ctx, &mut state, &env), HubRequest::None);
        assert!(state.free_rows.is_empty());

        state.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
        let _ = frame(&ctx, &mut state, &env);
        assert_eq!(state.pending(), 1);
        assert_eq!(state.free_rows.len(), 1, "the staged sample is listed at once");
        assert_eq!(state.free_rows[0].pending, Some(0));

        // Cancel with a plan asks first; the confirmation discards it.
        assert!(!state.request_cancel());
        assert!(matches!(state.confirm, Some(Confirm::Discard)));
        state.on_closed();
        assert_eq!(state.pending(), 0);
    }

    #[test]
    fn a_filter_reads_every_project_a_few_at_a_time_and_finds_collapsed_matches() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut settings = Settings::default();
        settings.application.projects_dir =
            std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
        let path = |i: usize| PathBuf::from(format!("C:/p/P{i}.vectre"));
        settings.application.recent_projects =
            (0..10).map(|i| path(i).display().to_string()).collect();
        let view = ViewState::new();
        let unlocked = HashSet::new();
        let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked };
        let mut state = ProjectModalState::default();
        let _ = frame(&ctx, &mut state, &env);
        assert!(state.peek_wanted.is_empty(), "collapsed projects are not read without a filter");

        state.filter = "needle".into();
        state.tree.set_filter("needle");
        let _ = frame(&ctx, &mut state, &env);
        assert_eq!(state.peek_wanted.len(), FILTER_PEEKS, "a few at a time");
        let first = state.take_peek_wanted();
        let _ = frame(&ctx, &mut state, &env);
        assert!(state.peek_wanted.is_empty(), "no more while the first batch is in flight");

        let tab = |id, name: &str| {
            ImageTab::from_path_with_hash(
                id,
                &PathBuf::from(format!("C:/bin/{name}")),
                vect_project::ImageKind::Pe,
                [1; 32],
            )
        };
        state.set_peek(first[0].clone(), SamplesPeek::Ready(vec![tab(1, "needle.dll")]));
        state.set_peek(first[1].clone(), SamplesPeek::Ready(vec![tab(1, "other.dll")]));
        let _ = frame(&ctx, &mut state, &env);
        assert_eq!(state.peek_wanted.len(), 2, "answered reads make room for the next");
        assert_eq!(state.filter_progress(), Some((2, 10)));
        // The match sits in a collapsed project; the filtered tree shows it
        // with its project.
        let cols = tree_columns(Locale::Ru);
        assert_eq!(state.tree.filtered_len(&state.arena, &cols), 2);
    }

    #[test]
    fn accept_of_a_destructive_plan_needs_confirmation() {
        let mut state = ProjectModalState::default();
        state.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
        assert_eq!(state.request_accept(None, None), Some(None), "adding a free sample is safe");
        state.plan.clear();
        let a = PathBuf::from("C:/p/A.vectre");
        state.projects = vec![a.clone()];
        state.stage(None, Locale::En, vec![Op::DeleteProject(a.clone())]);
        assert_eq!(state.pending(), 0, "RV-H 11: the samples of A are not read yet");
        let tab = |id, name: &str| {
            ImageTab::from_path_with_hash(
                id,
                &PathBuf::from(format!("C:/bin/{name}")),
                vect_project::ImageKind::Pe,
                [id as u8; 32],
            )
        };
        state.set_peek(a.clone(), SamplesPeek::Ready(vec![tab(1, "one.dll"), tab(2, "two.dll")]));
        state.stage(None, Locale::En, vec![Op::DeleteProject(a.clone())]);
        assert_eq!(state.pending(), 1);
        assert_eq!(state.request_accept(None, None), None);
        let Some(Confirm::Apply { focus: None, deletes }) = &state.confirm else {
            panic!("{:?}", state.confirm);
        };
        assert_eq!(deletes.len(), 1);
        let line = deleted_samples_line(Locale::En, deletes[0].samples.as_deref());
        assert_eq!(line, "Its samples become free (2 samples): one.dll, two.dll.");
        assert_eq!(
            deleted_samples_line(Locale::En, None),
            Locale::En.t(Key::HubConfirmDeleteUnreadable)
        );
    }

    /// RV-H 11: Del на проекте с непрочитанным списком семплов сначала
    /// читает список, а удаление ставит в план, когда тот пришёл; семплы
    /// удалённого проекта (как их прочитал писатель) становятся свободными.
    #[test]
    fn deleting_an_unread_project_reads_its_samples_first() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut settings = Settings::default();
        settings.application.projects_dir =
            std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
        let a = PathBuf::from("C:/p/Unread.vectre");
        settings.application.recent_projects = vec![a.display().to_string()];
        let view = ViewState::new();
        let unlocked = HashSet::new();
        let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked };
        let mut state = ProjectModalState::default();
        let _ = frame(&ctx, &mut state, &env);
        let id = rows::keys_of(&state.arena)[&rows::project_key(&a)];
        state.tree.select(id);
        remove_selected(&mut state, None, Locale::En, Pane::Tree);
        assert_eq!(state.pending(), 0, "not staged before the list is read");
        assert_eq!(state.peek_wanted, std::slice::from_ref(&a), "the list is requested");
        assert!(state.status.as_ref().is_some_and(|s| s.text.contains("Unread")));
        let _ = state.take_peek_wanted();
        let _ = frame(&ctx, &mut state, &env);
        assert_eq!(state.pending(), 0, "still reading");

        let tab = ImageTab::from_path_with_hash(
            3,
            Path::new("C:/bin/kept.dll"),
            vect_project::ImageKind::Pe,
            [3; 32],
        );
        state.set_peek(a.clone(), SamplesPeek::Ready(vec![tab.clone()]));
        let _ = frame(&ctx, &mut state, &env);
        assert!(
            matches!(state.plan.ops(), [(_, Op::DeleteProject(p))] if same_path(p, &a)),
            "{:?}",
            state.plan.ops()
        );
        assert!(state.delete_after_read.is_empty());
        assert!(state.view.is_free(Path::new("C:/bin/kept.dll")), "shown as freed at once");

        // Executed: the writer's list (read right before the delete) lands
        // in the free registry, a sample it saw that the plan did not too.
        let late = ImageTab::from_path_with_hash(
            4,
            Path::new("C:/bin/late.dll"),
            vect_project::ImageKind::Pe,
            [4; 32],
        );
        state.release_samples(&[tab, late]);
        let free: Vec<&Path> =
            state.registry.entries().iter().map(|e| e.meta.path.as_path()).collect();
        assert_eq!(free, [Path::new("C:/bin/kept.dll"), Path::new("C:/bin/late.dll")]);
    }

    /// RV-H 28: функции образа готовы — бейдж семпла текущего проекта
    /// сменился на «Проанализирован» без других изменений хаба.
    #[test]
    fn the_analyzed_badge_follows_the_functions_of_the_image() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut settings = Settings::default();
        settings.application.projects_dir =
            std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
        let cur = PathBuf::from("C:/p/Cur.vectre");
        let tab = ImageTab::from_path_with_hash(
            1,
            Path::new("C:/bin/one.dll"),
            vect_project::ImageKind::Pe,
            [1; 32],
        );
        let mut view = ViewState::new();
        view.set_project(cur.clone(), vec![tab.clone()]);
        let unlocked = HashSet::new();
        let mut state = ProjectModalState::default();
        let state_of = |state: &ProjectModalState| {
            let id = rows::keys_of(&state.arena)[&rows::sample_key(&cur, Some(1), None)];
            let mut s = String::new();
            egui_vtree::TreeNode::cell(state.arena.get(id).expect("row").data(), 4, &mut s);
            s
        };
        {
            let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked };
            let _ = frame(&ctx, &mut state, &env);
            // The first frame forgets old lists and asks for the current one.
            assert_eq!(state.take_peek_wanted(), std::slice::from_ref(&cur));
            state.set_peek(cur.clone(), SamplesPeek::Ready(vec![tab]));
            // The file is known to exist: no probe reply rebuilds the rows.
            let here = probe::FileStat {
                exists: Some(true),
                size: Some(1),
                kind: Some(vect_project::ImageKind::Pe),
                sha256: None,
            };
            state.prober.insert_for_test(Path::new("C:/bin/one.dll"), here);
            let _ = frame(&ctx, &mut state, &env);
        }
        assert_eq!(state_of(&state), Locale::Ru.t(Key::HubStOpen));
        view.set_functions(1, Vec::new(), None);
        {
            let env = HubEnv { settings: &settings, view: &view, unlocked: &unlocked };
            let _ = frame(&ctx, &mut state, &env);
        }
        assert_eq!(state_of(&state), Locale::Ru.t(Key::HubSampleAnalyzed));
    }

    #[test]
    fn scratch_samples_join_the_free_registry_once() {
        let mut state = ProjectModalState::default();
        let tab = ImageTab::from_path_with_hash(
            crate::SCRATCH_IMAGE_ID,
            Path::new("C:/samples/solo.exe"),
            vect_project::ImageKind::Pe,
            [7; 32],
        );
        state.note_scratch(&tab);
        state.note_scratch(&tab);
        assert_eq!(state.registry.entries().len(), 1);
        assert_eq!(state.registry.entries()[0].meta.sha256, Some([7; 32]));
    }

    /// Перетаскивание мышью по кадрам (`egui-test-rig`): родной drag & drop
    /// дерева и таблицы, правила хаба, подсветка цели, файлы из проводника.
    mod dnd_ui {
        use super::*;
        use egui::{CursorIcon, Event, Modifiers};
        use egui_test_rig::{FrameOutput, Rig, ev};

        fn alpha() -> PathBuf {
            PathBuf::from("C:/p/Alpha.vectre")
        }
        fn bravo() -> PathBuf {
            PathBuf::from("C:/p/Bravo.vectre")
        }
        fn charlie() -> PathBuf {
            PathBuf::from("C:/p/Charlie.vectre")
        }

        /// Хаб: Alpha { one.dll } и Bravo { two.dll } прочитаны и раскрыты,
        /// Charlie свёрнут и не прочитан; в свободных — loose.exe.
        struct Hub {
            rig: Rig,
            settings: Settings,
            view: ViewState,
            unlocked: HashSet<u64>,
            state: ProjectModalState,
        }

        impl Hub {
            fn new() -> Self {
                let ctx = egui::Context::default();
                egui_material_icons::initialize(&ctx);
                let mut settings = Settings::default();
                settings.application.projects_dir =
                    std::env::temp_dir().join("vectre-hub-no-such-dir").display().to_string();
                settings.application.recent_projects =
                    [alpha(), bravo(), charlie()].iter().map(|p| p.display().to_string()).collect();
                let mut hub = Self {
                    rig: Rig::with_context(ctx, [1100.0, 560.0]).warmed_up(),
                    settings,
                    view: ViewState::new(),
                    unlocked: HashSet::new(),
                    state: ProjectModalState::default(),
                };
                hub.frame(vec![]);
                let tab = |id, name: &str| {
                    ImageTab::from_path_with_hash(
                        id,
                        &PathBuf::from(format!("C:/bin/{name}")),
                        vect_project::ImageKind::Pe,
                        [id as u8; 32],
                    )
                };
                hub.state.set_peek(alpha(), SamplesPeek::Ready(vec![tab(1, "one.dll")]));
                hub.state.set_peek(bravo(), SamplesPeek::Ready(vec![tab(2, "two.dll")]));
                hub.state.expanded.insert(path_key(&alpha()));
                hub.state.expanded.insert(path_key(&bravo()));
                hub.state.expanded_gen += 1;
                hub.state.registry.add(FreeEntry {
                    meta: SampleMeta::of_path(PathBuf::from("C:/free/loose.exe")),
                    added: 1,
                });
                hub.frame(vec![]);
                hub
            }

            fn frame(&mut self, events: Vec<Event>) -> FrameOutput {
                let input = self.rig.input_at(Some(self.rig.time() + 1.0 / 60.0), events);
                self.run(input)
            }

            fn run(&mut self, input: egui::RawInput) -> FrameOutput {
                let env =
                    HubEnv { settings: &self.settings, view: &self.view, unlocked: &self.unlocked };
                let state = &mut self.state;
                self.rig.run(input, |ui| {
                    let _ = show(ui, &vect_theme::NXT_DARK, Locale::En, &env, state);
                })
            }

            /// Середина строки с текстом `text` (первая ячейка).
            fn at(&mut self, text: &str) -> Pos2 {
                let out = self.frame(vec![]);
                let hit = out.find_text(text).unwrap_or_else(|| panic!("no row {text:?}"));
                hit.pos + Vec2::new(8.0, hit.galley.size().y / 2.0)
            }

            /// Нажать в `from` и увести указатель к `to` (за порог egui).
            fn drag_to(&mut self, from: Pos2, to: Pos2) -> FrameOutput {
                self.frame(ev::press(from, Modifiers::NONE));
                self.frame(vec![Event::PointerMoved(from + (to - from) * 0.5)]);
                self.frame(vec![Event::PointerMoved(to)]);
                self.frame(vec![Event::PointerMoved(to)])
            }

            fn release(&mut self, at: Pos2) -> FrameOutput {
                let out = self.frame(ev::release(at, Modifiers::NONE));
                self.frame(vec![]);
                out
            }

            fn ops(&self) -> Vec<Op> {
                self.state.plan.ops().iter().map(|(_, op)| op.clone()).collect()
            }
        }

        /// Отметки цели сброса в кадре: рамки цвета `color` толщины
        /// подсветки `egui-vtable`.
        fn drop_marks(out: &FrameOutput, color: egui::Color32) -> Vec<Rect> {
            out.rects()
                .into_iter()
                .filter(|r| r.stroke.color == color && r.stroke.width == 1.5)
                .map(|r| r.rect)
                .collect()
        }

        fn target_color() -> egui::Color32 {
            crate::theme::table_theme().drop_target
        }

        fn denied_color() -> egui::Color32 {
            crate::theme::table_theme().drop_denied
        }

        #[test]
        fn free_sample_dropped_on_a_project_row_is_attached_to_it() {
            let mut hub = Hub::new();
            let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
            let out = hub.drag_to(from, to);
            let drag = hub.state.drag.as_ref().expect("the widget started a drag");
            assert_eq!(drag.source, dnd::free_id());
            assert!(matches!(drag.items.as_slice(), [Item::Free { .. }]));
            assert_eq!(out.cursor_icon(), CursorIcon::Grabbing);
            let _ = hub.release(to);
            assert!(hub.state.drag.is_none());
            let ops = hub.ops();
            assert!(
                ops.iter().any(|op| matches!(op,
                    Op::Attach { src: Src::Free, meta, to }
                        if same_path(to, &bravo()) && meta.path.ends_with("loose.exe"))),
                "{ops:?}"
            );
            assert!(
                hub.state.free_rows.iter().all(|r| !r.meta.path.ends_with("loose.exe")),
                "the attached sample leaves the free list"
            );
        }

        #[test]
        fn a_project_sample_dropped_on_another_project_or_on_its_sample_moves_there() {
            let mut hub = Hub::new();
            let (from, to) = (hub.at("one.dll"), hub.at("two.dll"));
            let _ = hub.drag_to(from, to);
            assert!(matches!(
                hub.state.drag.as_ref().map(|d| d.items.as_slice()),
                Some([Item::Stored { image_id: 1, .. }])
            ));
            let _ = hub.release(to);
            let ops = hub.ops();
            assert!(
                matches!(ops.as_slice(), [Op::Attach { src: Src::Stored { image_id: 1, project }, to, .. }]
                    if same_path(project, &alpha()) && same_path(to, &bravo())),
                "a sample row stands for its project: {ops:?}"
            );
        }

        #[test]
        fn only_the_hovered_target_row_is_highlighted_not_the_panel() {
            let mut hub = Hub::new();
            let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
            let out = hub.drag_to(from, to);
            let found = drop_marks(&out, target_color());
            assert_eq!(found.len(), 1, "one target frame: {found:?}");
            let m = found[0];
            assert!(m.y_range().contains(to.y), "the frame sits on the hovered row: {m:?}");
            assert!(m.height() <= 24.0, "a row, not the whole panel: {m:?}");
            // Над другой строкой — рамка уходит за указателем.
            let alpha_row = hub.at("Alpha");
            let out = hub.frame(vec![Event::PointerMoved(alpha_row)]);
            let found = drop_marks(&out, target_color());
            assert_eq!(found.len(), 1);
            assert!(found[0].y_range().contains(alpha_row.y) && !found[0].y_range().contains(to.y));
            let _ = hub.release(alpha_row);
        }

        #[test]
        fn invalid_targets_are_rejected_with_no_drop() {
            let mut hub = Hub::new();
            // Свой проект: семпл уже там.
            let (from, own) = (hub.at("one.dll"), hub.at("Alpha"));
            let out = hub.drag_to(from, own);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            assert!(drop_marks(&out, target_color()).is_empty());
            let denied = drop_marks(&out, denied_color());
            assert!(denied.len() == 1 && denied[0].y_range().contains(own.y), "{denied:?}");
            // Непрочитанный (свёрнутый) проект — как и в меню «Перенести в».
            let unread = hub.at("Charlie");
            let out = hub.frame(vec![Event::PointerMoved(unread)]);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            let _ = hub.release(unread);
            assert!(hub.ops().is_empty(), "nothing staged: {:?}", hub.ops());

            // Свободный семпл на свободные — не цель.
            let (from, row) = (hub.at("loose.exe"), hub.at("loose.exe"));
            let other = row + Vec2::new(0.0, 60.0);
            let out = hub.drag_to(from, other);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            let _ = hub.release(other);
            assert!(hub.ops().is_empty(), "{:?}", hub.ops());
            // И в пустое место под ними — не цель: ни рамки цели (ни
            // виджета, ни своей), только отметка «нельзя».
            let (from, row) = (hub.at("loose.exe"), hub.at("loose.exe"));
            let empty = row + Vec2::new(0.0, 120.0);
            let out = hub.drag_to(from, empty);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            assert!(drop_marks(&out, target_color()).is_empty());
            assert_eq!(drop_marks(&out, denied_color()).len(), 1);
            let _ = hub.release(empty);
            assert!(hub.ops().is_empty(), "{:?}", hub.ops());
        }

        #[test]
        fn a_project_sample_dropped_on_the_free_list_is_detached() {
            let mut hub = Hub::new();
            let (from, row) = (hub.at("two.dll"), hub.at("loose.exe"));
            // Пустое место под строками — цель тоже (рамка списка).
            let empty = row + Vec2::new(0.0, 120.0);
            let out = hub.drag_to(from, empty);
            assert_eq!(out.cursor_icon(), CursorIcon::Grabbing);
            let found = drop_marks(&out, target_color());
            assert!(found.len() == 1 && found[0].contains(empty), "{found:?}");
            let _ = hub.release(empty);
            let ops = hub.ops();
            assert!(
                matches!(ops.as_slice(), [Op::Detach { image_id: 2, project, .. }]
                    if same_path(project, &bravo())),
                "{ops:?}"
            );
        }

        /// RV-H 27: подпись у указателя рисует виджет-цель (`drag_label`,
        /// шрифт и цвета его темы), не хаб; вне обоих виджетов — короткая
        /// подсказка хаба тем же видом.
        #[test]
        fn the_drag_label_is_the_widgets_own() {
            let theme = crate::theme::table_theme();
            let mut hub = Hub::new();
            let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
            let out = hub.drag_to(from, to);
            let label = |out: &FrameOutput, text: &str| {
                let hits: Vec<_> = out.text_hits().into_iter().filter(|h| h.text == text).collect();
                assert_eq!(hits.len(), 1, "one label {text:?}: {:?}", out.texts());
                let hit = &hits[0];
                assert_eq!(hit.color, theme.fg, "the widget theme's text colour");
                assert_eq!(hit.galley.job.sections[0].format.font_id, theme.font_ui);
            };
            label(&out, "1 → “Bravo”");
            // Над списком свободных для свободного семпла — «нельзя» от
            // таблицы.
            let free_row = hub.at("loose.exe") + Vec2::new(0.0, 60.0);
            let out = hub.frame(vec![Event::PointerMoved(free_row)]);
            label(&out, "1 — cannot drop here");
            // Вне виджетов — подсказка хаба, `NoDrop`.
            let outside = Pos2::new(5.0, 555.0);
            let out = hub.frame(vec![Event::PointerMoved(outside)]);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            label(&out, "1 — cannot drop here");
            let _ = hub.release(outside);
            assert!(hub.ops().is_empty(), "{:?}", hub.ops());
        }

        /// RV-H 27: строки пересобираются и посреди перетаскивания (пришёл
        /// список семплов проекта): новая строка — уже цель, а сброс кладёт
        /// то, что взяли в начале, а не то, что теперь под старыми `NodeId`.
        #[test]
        fn rows_rebuilt_mid_drag_keep_the_dragged_samples() {
            let mut hub = Hub::new();
            let (from, to) = (hub.at("one.dll"), hub.at("Bravo"));
            let _ = hub.drag_to(from, to);
            let built = hub.state.built;
            let arena = hub.state.arena.instance_id();
            // Charlie read and expanded while the drag goes on; its rows
            // land above Bravo's, the node ids of the new arena differ.
            let three = ImageTab::from_path_with_hash(
                9,
                &PathBuf::from("C:/bin/three.dll"),
                vect_project::ImageKind::Pe,
                [9; 32],
            );
            hub.state.set_peek(charlie(), SamplesPeek::Ready(vec![three]));
            hub.state.expanded.insert(path_key(&charlie()));
            hub.state.expanded_gen += 1;
            let target = hub.at("three.dll");
            assert_ne!(hub.state.built, built, "rebuilt during the drag");
            assert_ne!(hub.state.arena.instance_id(), arena);
            assert!(
                matches!(
                    hub.state.drag.as_ref().map(|d| d.items.as_slice()),
                    Some([Item::Stored { image_id: 1, .. }])
                ),
                "the drag survives the rebuild"
            );
            // Its own row is still its own: no target there.
            let own = hub.at("one.dll");
            let out = hub.frame(vec![Event::PointerMoved(own)]);
            assert_eq!(out.cursor_icon(), CursorIcon::NoDrop);
            let out = hub.frame(vec![Event::PointerMoved(target)]);
            assert!(out.has_text("1 → “Charlie”"), "{:?}", out.texts());
            let _ = hub.release(target);
            let ops = hub.ops();
            assert!(
                matches!(ops.as_slice(), [Op::Attach { src: Src::Stored { image_id: 1, project }, to, .. }]
                    if same_path(project, &alpha()) && same_path(to, &charlie())),
                "{ops:?}"
            );
        }

        #[test]
        fn escape_cancels_a_drag() {
            let mut hub = Hub::new();
            let (from, to) = (hub.at("loose.exe"), hub.at("Bravo"));
            let _ = hub.drag_to(from, to);
            assert!(hub.state.drag.is_some());
            hub.frame(ev::key(egui::Key::Escape, Modifiers::NONE));
            hub.frame(vec![]);
            assert!(hub.state.drag.is_none());
            let _ = hub.release(to);
            assert!(hub.ops().is_empty(), "{:?}", hub.ops());
        }

        #[test]
        fn os_files_go_to_the_selected_project_or_to_the_free_list() {
            let mut hub = Hub::new();
            let bravo_row = hub.at("Bravo");
            hub.frame(ev::click(bravo_row, Modifiers::NONE));
            // Пока файлы несут над окном — строка состояния говорит куда.
            let mut input = hub.rig.input_at(Some(hub.rig.time() + 1.0 / 60.0), vec![]);
            input.hovered_files = vec![
                egui::HoveredFile { path: Some("C:/in/new.dll".into()), ..Default::default() },
                egui::HoveredFile { path: Some("C:/in/other.vectre".into()), ..Default::default() },
            ];
            let out = hub.run(input);
            assert!(out.has_text("1 → “Bravo”"), "{:?}", out.texts());

            hub.state.drop_files(vec!["C:/in/new.dll".into(), "C:/in/other.vectre".into()]);
            hub.frame(vec![]);
            let ops = hub.ops();
            assert!(
                matches!(ops.as_slice(), [Op::Attach { src: Src::File, meta, to }]
                    if same_path(to, &bravo()) && meta.path.ends_with("new.dll")),
                "{ops:?}"
            );

            let free_row = hub.at("loose.exe");
            hub.frame(ev::click(free_row, Modifiers::NONE));
            hub.state.drop_files(vec!["C:/in/solo.exe".into()]);
            hub.frame(vec![]);
            assert!(
                matches!(hub.ops().last(), Some(Op::AddFree(m)) if m.path.ends_with("solo.exe")),
                "{:?}",
                hub.ops()
            );
        }
    }
}
