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

mod actions;
mod confirm_dialog;
mod dnd;
mod exec;
mod frame;
mod menu;
mod model;
mod panes;
mod probe;
mod registry;
mod rows;
mod split;
#[cfg(test)]
mod test_api;

/// Сплиттер хаба для тестов: доля по умолчанию, ‰.
#[cfg(test)]
pub(crate) use split::DEFAULT as SPLIT_DEFAULT;
/// Сплиттер хаба для тестов и снимков: его id.
#[cfg(any(test, feature = "test-harness"))]
pub(crate) use split::id as split_id;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use egui::Pos2;
use egui_vtable::TableState;
use egui_vtree::{NodeId, TreeArena, TreeState};
use vect_perf::chosen_paths::ChosenPaths;

pub(crate) use confirm_dialog::show_confirm;
pub(crate) use exec::{Claim, HUB_TAG, is_hub_tag};
use exec::{Exec, Next};
pub(crate) use frame::show;
pub(crate) use model::{Action, Effect, FreeEntry};
use model::{Base, Op, Plan, Reject, SampleMeta, View};
pub(crate) use model::{Open, project_label, same_path};
use probe::Prober;
use registry::FreeRegistry;
use rows::{FreeRow, TreeRow, TreeWhat};

use crate::i18n::{Key, Locale};
use crate::settings::model::Settings;
use crate::view::{ImageTab, ViewState};

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use model::path_key;

/// Ширина карточки хаба.
pub(crate) const WIDTH: f32 = 1200.0;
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
    /// Закрыть этот проект рабочей области (файлы не меняются; MP-1 —
    /// другие открытые остаются).
    CloseWorkspaceProject(PathBuf),
    /// SCR-2: перенести сохранённый анализ образца в запись `image_id`
    /// проекта `project`.
    ImportStored { project: PathBuf, image_id: u64, sha: [u8; 32] },
}

/// Итог подтверждения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Apply(Option<Focus>),
    Discard,
    /// SCR-2: «Очистить сохранённый анализ» подтверждено.
    ClearStored {
        path: PathBuf,
        sha: [u8; 32],
    },
}

#[derive(Debug, Clone)]
enum Confirm {
    Apply {
        focus: Option<Focus>,
        /// Удаляемые проекты и что станет с их семплами (RV-H 11).
        deletes: Vec<model::Deletion>,
    },
    Discard,
    /// SCR-2: удалить сохранённый анализ свободного образца.
    ClearStored {
        path: PathBuf,
        sha: [u8; 32],
        store: PathBuf,
    },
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
    /// Пути, которые выбрал сам пользователь.
    chosen: ChosenPaths,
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
    /// SET-1: сплиттер между списками ([`split`]).
    split: split::SplitState,
    /// SCR-2: хранилища образцов сменились (создано, очищено, перенесено) —
    /// отметки «сохранённый анализ» пересобираются.
    stores_gen: u64,
    /// SCR-2: каталог хранилищ известен (текст подтверждения ухода
    /// образца из проекта — знания не теряются).
    stores_known: bool,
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
            chosen: ChosenPaths::default(),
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
            split: split::SplitState::default(),
            stores_gen: 0,
            stores_known: false,
        }
    }

    /// Реестр рядом с `VectRE.app` (в тестах — без диска).
    #[must_use]
    pub fn for_app() -> Self {
        if cfg!(test) {
            return Self::default();
        }
        Self { chosen: ChosenPaths::of_user(), ..Self::with_registry(FreeRegistry::default_path()) }
    }

    /// Список образов проектов изменился — перечитать при показе.
    /// Во время плана — нет: конец плана забывает их один раз, а не каждый
    /// ответ писателя перечитывает все раскрытые проекты.
    pub fn forget_peeks(&mut self) {
        if self.exec.is_some() {
            return;
        }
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

    /// SET-1: доля дерева после законченного жеста сплиттера (‰, `0` —
    /// умолчание) — App пишет её в `[layout] hub_split`. Один раз.
    pub fn take_split(&mut self) -> Option<u16> {
        self.split.take_committed()
    }

    /// Снимки (SET-1): забыть долю сеанса — хаб снова возьмёт её из
    /// настроек.
    #[cfg(feature = "test-harness")]
    pub(crate) fn forget_split(&mut self) {
        self.split = split::SplitState::default();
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

    /// SCR-2: хранилища образцов сменились — отметки пересобрать.
    pub fn stores_changed(&mut self) {
        self.stores_gen += 1;
    }

    /// Хаб закрыт: забыть отложенное и мгновенное, но не кэши.
    pub fn on_closed(&mut self) {
        // Хранилища могли смениться правками вкладок, пока хаб закрыт.
        self.stores_gen += 1;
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

    /// Пользователь выбрал этот путь (диалог, перетаскивание, ответ на вопрос).
    pub fn choose(&mut self, path: &Path) {
        self.chosen.remember(path);
    }

    /// Пользователь на этой машине уже выбирал этот путь.
    #[must_use]
    pub fn is_chosen(&self, path: &Path) -> bool {
        self.chosen.contains(path)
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
        current: Open<'_>,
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
    pub fn start(&mut self, current: Open<'_>, focus: Option<Focus>) -> bool {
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

    /// Ответ шага «добавить» по файлу ([`Exec::reply_parts`]).
    pub fn exec_reply_parts(
        &mut self,
        tag: u64,
        parts: &[(PathBuf, Result<(), String>)],
    ) -> Option<Claim> {
        self.exec.as_mut()?.reply_parts(tag, parts)
    }

    /// Файлы шага в полёте, отказанные до отправки ([`Exec::refuse_parts`]).
    pub fn exec_refuse_parts(&mut self, refused: Vec<(PathBuf, String)>) {
        if let Some(exec) = self.exec.as_mut() {
            exec.refuse_parts(refused);
        }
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

    /// Тесты: строка состояния хаба (ошибки шагов).
    #[cfg(test)]
    #[must_use]
    pub fn status_text(&self) -> Option<&str> {
        self.status.as_ref().map(|s| s.text.as_str())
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
        self.stage(Open::default(), Locale::En, vec![Op::AddFree(SampleMeta::of_path(path))]);
    }

    fn with_base<R>(&mut self, current: Open<'_>, f: impl FnOnce(&mut Plan, &Base<'_>) -> R) -> R {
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
    fn stage(&mut self, current: Open<'_>, locale: Locale, ops: Vec<Op>) {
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
    /// SCR-2: каталог хранилищ образцов (отметка «сохранённый анализ»).
    pub samples_dir: Option<&'a Path>,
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

/// Что выделено в дереве — для доступности кнопок.
struct TreeSel {
    any: bool,
    single_project: Option<NodeId>,
    /// Проект, куда добавлять (выделенный проект или родитель семпла).
    target_project: Option<PathBuf>,
    /// Выделенные проекты вне каталога проектов (их можно убрать из списка).
    forget: Vec<(PathBuf, bool)>,
}

#[cfg(test)]
mod tests;
