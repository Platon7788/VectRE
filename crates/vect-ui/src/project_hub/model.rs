//! Модель хаба проекта без egui: что лежит на диске (база), какие правки
//! отложены до «Принять» (план), как они выглядят вместе (проекция) и в
//! какие шаги писателя `.vectre` превращаются (компиляция).
//!
//! Правки хаба — **отложенные**: пока пользователь не нажал «Принять»,
//! ни один файл не меняется, «Отмена» просто забывает план. Каждая правка
//! проверяется на проекции «база + уже принятые в план правки» и
//! отвергается сразу, если она невозможна (проект с тем же именем, семпл
//! уже в проекте, список семплов проекта ещё не прочитан…).
//!
//! Проекция — чистая функция `(база, план) → вид`; её рисуют дерево и
//! таблица, по ней же считаются шаги исполнения, так что «что видно» и
//! «что будет сделано» не расходятся.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vect_project::ImageKind;

use super::SamplesPeek;
use crate::worker::ProjectFileOp;

/// Номер правки в плане — стабилен, пока правка жива (удаление других
/// правок его не сдвигает).
pub type Seq = u64;

/// Что известно о файле семпла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleMeta {
    pub path: PathBuf,
    pub kind: Option<ImageKind>,
    pub sha256: Option<[u8; 32]>,
}

impl SampleMeta {
    #[must_use]
    pub fn of_path(path: PathBuf) -> Self {
        Self { path, kind: None, sha256: None }
    }

    #[must_use]
    pub fn name(&self) -> String {
        file_label(&self.path)
    }
}

/// Запись реестра свободных семплов (не в проекте).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeEntry {
    pub meta: SampleMeta,
    /// Когда семпл попал в список (UNIX-секунды).
    pub added: u64,
}

/// Откуда семпл берётся при добавлении в проект.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Src {
    /// Файл с диска (диалог, перетаскивание из проводника).
    File,
    /// Из списка свободных — оттуда он уходит.
    Free,
    /// Из другого проекта — перенос: там он удаляется.
    Stored { project: PathBuf, image_id: u64 },
}

/// Одна отложенная правка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    CreateProject(PathBuf),
    RenameProject {
        from: PathBuf,
        to: PathBuf,
    },
    /// Удалить файл `.vectre`; его семплы становятся свободными. Список
    /// семплов проекта должен быть прочитан (RV-H 11): иначе нечего
    /// освобождать, и семплы пропали бы вместе с файлом.
    DeleteProject(PathBuf),
    /// Убрать проект из списка (файл не трогается).
    ForgetProject(PathBuf),
    Attach {
        src: Src,
        meta: SampleMeta,
        to: PathBuf,
    },
    /// Убрать сохранённый семпл из проекта — он становится свободным.
    Detach {
        project: PathBuf,
        image_id: u64,
        meta: SampleMeta,
    },
    AddFree(SampleMeta),
    ForgetFree(PathBuf),
}

impl Op {
    /// Правка стирает данные: файл проекта или аннотации семпла в проекте
    /// (имена, комментарии — `remove_image` чистит их каскадом). Перенос в
    /// другой проект (`Attach` из `Src::Stored`) аннотации везёт с собой
    /// (RV-D 14) — не стирает.
    #[must_use]
    pub fn is_destructive(&self) -> bool {
        matches!(self, Self::DeleteProject(_) | Self::Detach { .. })
    }

    /// Правка ссылается на проект `path` (как на цель или источник).
    fn mentions(&self, path: &Path) -> bool {
        match self {
            Self::CreateProject(p) | Self::DeleteProject(p) | Self::ForgetProject(p) => {
                same_path(p, path)
            }
            Self::RenameProject { from, to } => same_path(from, path) || same_path(to, path),
            Self::Attach { src, to, .. } => {
                same_path(to, path)
                    || matches!(src, Src::Stored { project, .. } if same_path(project, path))
            }
            Self::Detach { project, .. } => same_path(project, path),
            Self::AddFree(_) | Self::ForgetFree(_) => false,
        }
    }
}

/// Почему правка не принята в план.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    NoProject,
    ProjectExists,
    /// Список семплов проекта не прочитан (или не читается).
    NotLoaded,
    AlreadyInProject,
    NoSample,
    AlreadyFree,
    NotFree,
    IsCurrent,
    SameProject,
    BadName,
}

/// Семпл в проекции: сохранённый в `.vectre` или ещё только в плане.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleView {
    pub meta: SampleMeta,
    /// Id в `.vectre` — только у сохранённых.
    pub image_id: Option<u64>,
    /// Правка, которая его сюда положила (`None` — лежит на диске).
    pub pending: Option<Seq>,
    /// Перенос: из какого проекта.
    pub moved_from: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamplesView {
    /// Не запрашивался (свёрнутый проект).
    Unknown,
    Loading,
    Failed(String),
    Ready(Vec<SampleView>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectView {
    pub path: PathBuf,
    /// Путь на диске до переименования в плане.
    pub was: Option<PathBuf>,
    /// Создаётся планом.
    pub new: bool,
    /// Открыт в рабочей области.
    pub current: bool,
    pub samples: SamplesView,
}

impl ProjectView {
    #[must_use]
    pub fn name(&self) -> String {
        project_label(&self.path)
    }

    /// Путь, под которым проект сейчас лежит на диске (до переименования).
    #[must_use]
    pub fn disk_path(&self) -> &Path {
        self.was.as_deref().unwrap_or(&self.path)
    }

    fn contains_sample(&self, meta: &SampleMeta) -> bool {
        let SamplesView::Ready(samples) = &self.samples else {
            return false;
        };
        samples.iter().any(|s| {
            same_path(&s.meta.path, &meta.path)
                || matches!((s.meta.sha256, meta.sha256), (Some(a), Some(b)) if a == b && a != [0; 32])
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeView {
    pub meta: SampleMeta,
    pub added: u64,
    pub pending: Option<Seq>,
}

/// Проекция: что покажут дерево и таблица.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    pub projects: Vec<ProjectView>,
    pub free: Vec<FreeView>,
}

impl View {
    #[must_use]
    pub fn project(&self, path: &Path) -> Option<&ProjectView> {
        self.projects.iter().find(|p| same_path(&p.path, path))
    }

    fn project_idx(&self, path: &Path) -> Option<usize> {
        self.projects.iter().position(|p| same_path(&p.path, path))
    }

    fn free_idx(&self, path: &Path) -> Option<usize> {
        self.free.iter().position(|f| same_path(&f.meta.path, path))
    }

    #[must_use]
    pub fn is_free(&self, path: &Path) -> bool {
        self.free_idx(path).is_some()
    }
}

/// Что лежит на диске (насколько хаб это знает).
#[derive(Clone, Copy)]
pub struct Base<'a> {
    /// Известные проекты по порядку (текущий, недавние, каталог проектов).
    pub projects: &'a [PathBuf],
    pub current: Option<&'a Path>,
    pub peeks: &'a HashMap<PathBuf, SamplesPeek>,
    pub free: &'a [FreeEntry],
    /// Ещё не прочитанные проекты считаются «Loading», а не «Unknown».
    pub loading: &'a dyn Fn(&Path) -> bool,
}

fn base_view(base: &Base<'_>) -> View {
    let projects = base
        .projects
        .iter()
        .map(|path| {
            let samples = match base.peeks.get(path) {
                Some(SamplesPeek::Ready(images)) => SamplesView::Ready(
                    images
                        .iter()
                        .map(|img| SampleView {
                            meta: SampleMeta {
                                path: img.path.clone(),
                                kind: Some(img.kind),
                                sha256: (img.sha256 != [0; 32]).then_some(img.sha256),
                            },
                            image_id: Some(img.image_id),
                            pending: None,
                            moved_from: None,
                        })
                        .collect(),
                ),
                Some(SamplesPeek::Failed(err)) => SamplesView::Failed(err.clone()),
                Some(SamplesPeek::Loading) => SamplesView::Loading,
                None if (base.loading)(path) => SamplesView::Loading,
                None => SamplesView::Unknown,
            };
            ProjectView {
                path: path.clone(),
                was: None,
                new: false,
                current: base.current.is_some_and(|c| same_path(c, path)),
                samples,
            }
        })
        .collect();
    let free = base
        .free
        .iter()
        .map(|e| FreeView { meta: e.meta.clone(), added: e.added, pending: None })
        .collect();
    View { projects, free }
}

/// Применить правку к проекции или отвергнуть её. Атомарно: при `Err`
/// проекция не тронута (все проверки — до первой записи), поэтому план
/// применяется без копии проекции на каждую правку.
///
/// `strict` — новая правка: проект, чьи семплы не прочитаны, её не
/// принимает (нечем проверить дубликат). Уже принятые правки
/// переигрываются мягко: список семплов проекта, ушедший на перечитывание
/// (`Loading` после записи писателя), их не снимает.
fn apply(view: &mut View, seq: Seq, op: &Op, now: u64, strict: bool) -> Result<(), Reject> {
    match op {
        Op::CreateProject(path) => {
            if view.project_idx(path).is_some() {
                return Err(Reject::ProjectExists);
            }
            view.projects.push(ProjectView {
                path: path.clone(),
                was: None,
                new: true,
                current: false,
                samples: SamplesView::Ready(Vec::new()),
            });
        }
        Op::RenameProject { from, to } => {
            let i = view.project_idx(from).ok_or(Reject::NoProject)?;
            if same_path(from, to) {
                return Err(Reject::SameProject);
            }
            if view.project_idx(to).is_some() {
                return Err(Reject::ProjectExists);
            }
            let p = &mut view.projects[i];
            if !p.new && p.was.is_none() {
                p.was = Some(p.path.clone());
            }
            p.path = to.clone();
        }
        Op::DeleteProject(path) => {
            let i = view.project_idx(path).ok_or(Reject::NoProject)?;
            // RV-H 11: удалить можно проект, чьи семплы известны (они станут
            // свободными) или чей список не читается вовсе (подтверждение
            // говорит, что освобождать нечего). Непрочитанный — отказ:
            // хаб сначала читает список, потом ставит удаление.
            if strict
                && matches!(view.projects[i].samples, SamplesView::Unknown | SamplesView::Loading)
            {
                return Err(Reject::NotLoaded);
            }
            let gone = view.projects.remove(i);
            if let SamplesView::Ready(samples) = gone.samples {
                for s in samples {
                    if view.free_idx(&s.meta.path).is_none() {
                        view.free.push(FreeView { meta: s.meta, added: now, pending: Some(seq) });
                    }
                }
            }
        }
        Op::ForgetProject(path) => {
            let i = view.project_idx(path).ok_or(Reject::NoProject)?;
            if view.projects[i].current {
                return Err(Reject::IsCurrent);
            }
            if view.projects[i].new {
                return Err(Reject::NoProject);
            }
            view.projects.remove(i);
        }
        Op::Attach { src, meta, to } => {
            let ti = view.project_idx(to).ok_or(Reject::NoProject)?;
            let target_ready = matches!(view.projects[ti].samples, SamplesView::Ready(_));
            if strict && !target_ready {
                return Err(Reject::NotLoaded);
            }
            if view.projects[ti].contains_sample(meta) {
                return Err(Reject::AlreadyInProject);
            }
            // Проверки источника — до первой записи.
            let mut take_free = None;
            let mut take_stored = None;
            let mut moved_from = None;
            match src {
                Src::File => {}
                Src::Free => take_free = Some(view.free_idx(&meta.path).ok_or(Reject::NotFree)?),
                Src::Stored { project, image_id } => {
                    if same_path(project, to) {
                        return Err(Reject::SameProject);
                    }
                    let si = view.project_idx(project).ok_or(Reject::NoProject)?;
                    match &view.projects[si].samples {
                        SamplesView::Ready(samples) => {
                            let k = samples
                                .iter()
                                .position(|s| s.image_id == Some(*image_id))
                                .ok_or(Reject::NoSample)?;
                            take_stored = Some((si, k));
                        }
                        _ if strict => return Err(Reject::NotLoaded),
                        _ => {}
                    }
                    moved_from = Some(project.clone());
                }
            }
            if let Some(fi) = take_free {
                view.free.remove(fi);
            }
            if let Some((si, k)) = take_stored
                && let SamplesView::Ready(samples) = &mut view.projects[si].samples
            {
                samples.remove(k);
            }
            if let SamplesView::Ready(samples) = &mut view.projects[ti].samples {
                samples.push(SampleView {
                    meta: meta.clone(),
                    image_id: None,
                    pending: Some(seq),
                    moved_from,
                });
            }
        }
        Op::Detach { project, image_id, meta } => {
            let pi = view.project_idx(project).ok_or(Reject::NoProject)?;
            match &mut view.projects[pi].samples {
                SamplesView::Ready(samples) => {
                    let k = samples
                        .iter()
                        .position(|s| s.image_id == Some(*image_id))
                        .ok_or(Reject::NoSample)?;
                    samples.remove(k);
                }
                _ if strict => return Err(Reject::NotLoaded),
                _ => {}
            }
            if view.free_idx(&meta.path).is_none() {
                view.free.push(FreeView { meta: meta.clone(), added: now, pending: Some(seq) });
            }
        }
        Op::AddFree(meta) => {
            if view.free_idx(&meta.path).is_some() {
                return Err(Reject::AlreadyFree);
            }
            view.free.push(FreeView { meta: meta.clone(), added: now, pending: Some(seq) });
        }
        Op::ForgetFree(path) => {
            let i = view.free_idx(path).ok_or(Reject::NotFree)?;
            view.free.remove(i);
        }
    }
    Ok(())
}

/// Что удаление проекта сделает с его семплами — для подтверждения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub project: PathBuf,
    /// Семплы, которые станут свободными; `None` — список не читается
    /// (освобождать нечего, о чём и говорит подтверждение).
    pub samples: Option<Vec<SampleMeta>>,
}

/// Побочный эффект шага на стороне UI (реестр свободных, недавние проекты).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    FreeAdd(FreeEntry),
    FreeRemove(PathBuf),
    RememberRecent(PathBuf),
    ForgetRecent(PathBuf),
}

/// Действие писателя проекта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    File(ProjectFileOp),
    Add {
        project: PathBuf,
        path: PathBuf,
    },
    Remove {
        project: PathBuf,
        image_id: u64,
    },
    /// Перенести образ со всеми аннотациями (`Job::MoveImage`).
    Move {
        from: PathBuf,
        image_id: u64,
        to: PathBuf,
    },
}

/// Шаг исполнения плана.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// `None` — только эффекты на стороне UI.
    pub action: Option<Action>,
    pub on_ok: Vec<Effect>,
    /// Что это за шаг — для сообщения об ошибке.
    pub label: String,
}

/// Отложенные правки хаба.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    ops: Vec<(Seq, Op)>,
    next: Seq,
    /// Растёт на каждое изменение — ключ кэша проекции.
    version: u64,
}

impl Plan {
    #[must_use]
    pub fn ops(&self) -> &[(Seq, Op)] {
        &self.ops
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub fn is_destructive(&self) -> bool {
        self.ops.iter().any(|(_, op)| op.is_destructive())
    }

    pub fn clear(&mut self) {
        if !self.ops.is_empty() {
            self.ops.clear();
            self.version += 1;
        }
    }

    /// Проекция `база + план`. Правки, ставшие невозможными (база
    /// изменилась под планом), пропускаются — [`Self::normalize`] их снимет.
    #[must_use]
    pub fn project(&self, base: &Base<'_>) -> View {
        let mut view = base_view(base);
        let now = unix_now();
        for (seq, op) in &self.ops {
            let _ = apply(&mut view, *seq, op, now, false);
        }
        view
    }

    /// Снять правки, которые на текущей базе невозможны. Сколько снято.
    pub fn normalize(&mut self, base: &Base<'_>) -> usize {
        let mut view = base_view(base);
        let now = unix_now();
        let before = self.ops.len();
        self.ops.retain(|(seq, op)| apply(&mut view, *seq, op, now, false).is_ok());
        let dropped = before - self.ops.len();
        if dropped > 0 {
            self.version += 1;
        }
        dropped
    }

    /// Принять правку в план, если она возможна на текущей проекции.
    pub fn push(&mut self, base: &Base<'_>, op: Op) -> Result<Seq, Reject> {
        let mut out = self.push_many(base, vec![op]);
        out.pop().unwrap_or(Err(Reject::NoSample))
    }

    /// Принять пачку правок (одна проекция на всю пачку). Результат — по
    /// правке: номер или причина отказа.
    pub fn push_many(&mut self, base: &Base<'_>, ops: Vec<Op>) -> Vec<Result<Seq, Reject>> {
        let mut view = self.project(base);
        let now = unix_now();
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            let seq = self.next;
            match apply(&mut view, seq, &op, now, true) {
                Ok(()) => {
                    self.next += 1;
                    self.ops.push((seq, op));
                    self.version += 1;
                    out.push(Ok(seq));
                }
                Err(e) => out.push(Err(e)),
            }
        }
        out
    }

    /// Отменить правку `seq`; зависимые от неё правки снимаются тоже.
    /// Возвращает, сколько правок снято всего.
    pub fn undo(&mut self, base: &Base<'_>, seq: Seq) -> usize {
        let before = self.ops.len();
        self.ops.retain(|(s, _)| *s != seq);
        if self.ops.len() == before {
            return 0;
        }
        self.version += 1;
        1 + self.normalize(base)
    }

    /// Отменить последнюю правку.
    pub fn undo_last(&mut self, base: &Base<'_>) -> usize {
        match self.ops.last() {
            Some(&(seq, _)) => self.undo(base, seq),
            None => 0,
        }
    }

    fn op_mut(&mut self, seq: Seq) -> Option<&mut Op> {
        self.ops.iter_mut().find(|(s, _)| *s == seq).map(|(_, op)| op)
    }

    /// Семпл, который план только собирается положить в проект (правка
    /// `seq`), перетащили в проект `to`: правка перенацеливается.
    pub fn retarget(&mut self, base: &Base<'_>, seq: Seq, to: &Path) -> Result<(), Reject> {
        match self.project(base).project(to).map(|p| &p.samples) {
            Some(SamplesView::Ready(_)) => {}
            Some(_) => return Err(Reject::NotLoaded),
            None => return Err(Reject::NoProject),
        }
        let saved = self.ops.clone();
        let Some(Op::Attach { to: target, src, .. }) = self.op_mut(seq) else {
            return Err(Reject::NoSample);
        };
        if same_path(target, to) {
            return Err(Reject::SameProject);
        }
        // Вернуть «перенос из A в B» обратно в A — просто отмена.
        if matches!(src, Src::Stored { project, .. } if same_path(project, to)) {
            self.undo(base, seq);
            return Ok(());
        }
        *target = to.to_path_buf();
        self.checked(base, saved)
    }

    /// Семпл, который план только собирается положить в проект (правка
    /// `seq`), убрали обратно в свободные.
    pub fn unattach(&mut self, base: &Base<'_>, seq: Seq) -> Result<(), Reject> {
        let saved = self.ops.clone();
        let Some(op) = self.op_mut(seq) else {
            return Err(Reject::NoSample);
        };
        let Op::Attach { src, meta, .. } = op.clone() else {
            return Err(Reject::NoSample);
        };
        match src {
            // Был свободным — отмена правки его туда и возвращает.
            Src::Free => {
                self.undo(base, seq);
                return Ok(());
            }
            Src::File => *op = Op::AddFree(meta),
            Src::Stored { project, image_id } => *op = Op::Detach { project, image_id, meta },
        }
        self.checked(base, saved)
    }

    /// Переименование проекта. Новый (ещё не созданный) проект, на
    /// который больше ничего не ссылается, просто создаётся под новым
    /// именем, без пары «создать + переименовать».
    pub fn rename(&mut self, base: &Base<'_>, from: &Path, to: PathBuf) -> Result<(), Reject> {
        let create = self
            .ops
            .iter()
            .position(|(_, op)| matches!(op, Op::CreateProject(p) if same_path(p, from)));
        if let Some(i) = create
            && !self.ops[i + 1..].iter().any(|(_, op)| op.mentions(from))
        {
            let saved = self.ops.clone();
            self.ops[i].1 = Op::CreateProject(to);
            return self.checked(base, saved);
        }
        self.push(base, Op::RenameProject { from: from.to_path_buf(), to }).map(drop)
    }

    /// После ручной правки `ops`: всё ещё применимо целиком — принять,
    /// иначе вернуть как было.
    fn checked(&mut self, base: &Base<'_>, saved: Vec<(Seq, Op)>) -> Result<(), Reject> {
        let mut view = base_view(base);
        let now = unix_now();
        for (seq, op) in &self.ops {
            if let Err(e) = apply(&mut view, *seq, op, now, false) {
                self.ops = saved;
                return Err(e);
            }
        }
        self.version += 1;
        Ok(())
    }

    /// Удаления проектов плана и их семплы на момент удаления (после
    /// предыдущих правок плана: перенесённый раньше семпл сюда не входит).
    #[must_use]
    pub fn deletions(&self, base: &Base<'_>) -> Vec<Deletion> {
        let mut view = base_view(base);
        let now = unix_now();
        let mut out = Vec::new();
        for (seq, op) in &self.ops {
            if let Op::DeleteProject(p) = op
                && let Some(project) = view.project(p)
            {
                let samples = match &project.samples {
                    SamplesView::Ready(samples) => {
                        Some(samples.iter().map(|s| s.meta.clone()).collect())
                    }
                    _ => None,
                };
                out.push(Deletion { project: p.clone(), samples });
            }
            let _ = apply(&mut view, *seq, op, now, false);
        }
        out
    }

    /// Шаги исполнения, по правке в порядке плана.
    #[must_use]
    pub fn compile(&self, base: &Base<'_>) -> Vec<Step> {
        let mut view = base_view(base);
        let now = unix_now();
        let mut steps = Vec::new();
        for (seq, op) in &self.ops {
            // Что нужно знать о состоянии *до* правки — снять до `apply`.
            let unreadable = matches!(op, Op::DeleteProject(p)
                if matches!(view.project(p).map(|p| &p.samples), Some(SamplesView::Failed(_))));
            let freed: Vec<Effect> = match op {
                Op::DeleteProject(p) => match view.project(p).map(|p| &p.samples) {
                    Some(SamplesView::Ready(samples)) => samples
                        .iter()
                        .filter(|s| !view.is_free(&s.meta.path))
                        .map(|s| Effect::FreeAdd(FreeEntry { meta: s.meta.clone(), added: now }))
                        .collect(),
                    _ => Vec::new(),
                },
                Op::Detach { meta, .. } if !view.is_free(&meta.path) => {
                    vec![Effect::FreeAdd(FreeEntry { meta: meta.clone(), added: now })]
                }
                _ => Vec::new(),
            };
            if apply(&mut view, *seq, op, now, false).is_err() {
                continue;
            }
            match op {
                Op::CreateProject(p) => steps.push(Step {
                    action: Some(Action::File(ProjectFileOp::Create(p.clone()))),
                    on_ok: vec![Effect::RememberRecent(p.clone())],
                    label: project_label(p),
                }),
                Op::RenameProject { from, to } => steps.push(Step {
                    action: Some(Action::File(ProjectFileOp::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    })),
                    on_ok: Vec::new(),
                    label: format!("{} → {}", project_label(from), project_label(to)),
                }),
                // Писатель перечитает список семплов перед удалением и
                // вернёт его (свежее, чем проекция): `unreadable_ok` —
                // пользователь подтвердил удаление нечитаемого проекта.
                Op::DeleteProject(p) => steps.push(Step {
                    action: Some(Action::File(ProjectFileOp::Delete {
                        path: p.clone(),
                        unreadable_ok: unreadable,
                    })),
                    on_ok: freed,
                    label: project_label(p),
                }),
                Op::ForgetProject(p) => steps.push(Step {
                    action: None,
                    on_ok: vec![Effect::ForgetRecent(p.clone())],
                    label: project_label(p),
                }),
                // RV-D 14: перенос из проекта — одним действием писателя,
                // с именами, комментариями, seed'ами и индексом функций
                // (не «добавить + убрать»: удаление из старого проекта
                // стирало аннотации каскадом).
                Op::Attach { src: Src::Stored { project, image_id }, meta, to } => {
                    steps.push(Step {
                        action: Some(Action::Move {
                            from: project.clone(),
                            image_id: *image_id,
                            to: to.clone(),
                        }),
                        on_ok: Vec::new(),
                        label: format!(
                            "{}: {} → {}",
                            meta.name(),
                            project_label(project),
                            project_label(to)
                        ),
                    });
                }
                Op::Attach { src, meta, to } => {
                    let on_ok = match src {
                        Src::Free => vec![Effect::FreeRemove(meta.path.clone())],
                        Src::File | Src::Stored { .. } => Vec::new(),
                    };
                    steps.push(Step {
                        action: Some(Action::Add { project: to.clone(), path: meta.path.clone() }),
                        on_ok,
                        label: format!("{} → {}", meta.name(), project_label(to)),
                    });
                }
                Op::Detach { project, image_id, meta } => steps.push(Step {
                    action: Some(Action::Remove { project: project.clone(), image_id: *image_id }),
                    on_ok: freed,
                    label: format!("{} ✕ {}", meta.name(), project_label(project)),
                }),
                Op::AddFree(meta) => steps.push(Step {
                    action: None,
                    on_ok: vec![Effect::FreeAdd(FreeEntry { meta: meta.clone(), added: now })],
                    label: meta.name(),
                }),
                Op::ForgetFree(path) => steps.push(Step {
                    action: None,
                    on_ok: vec![Effect::FreeRemove(path.clone())],
                    label: file_label(path),
                }),
            }
        }
        steps
    }
}

/// Почему имя проекта не годится.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    Empty,
    BadChars,
    Reserved,
    TooLong,
}

/// Имя файла проекта (`name.vectre`) из того, что ввёл пользователь.
///
/// # Errors
/// Пустое имя, запрещённые в имени файла Windows символы, имя устройства
/// (`CON`, `COM1`…), точка/пробел в конце, слишком длинное имя.
pub fn project_file_name(input: &str) -> Result<String, NameError> {
    let mut name = input.trim();
    if let Some(stem) = name.strip_suffix(".vectre") {
        name = stem.trim_end();
    }
    if name.is_empty() || name == "." || name == ".." {
        return Err(NameError::Empty);
    }
    if name.chars().any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c)) {
        return Err(NameError::BadChars);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(NameError::BadChars);
    }
    if vect_project::is_share_or_device(Path::new(name)) {
        return Err(NameError::Reserved);
    }
    if name.chars().count() > 120 {
        return Err(NameError::TooLong);
    }
    Ok(format!("{name}.vectre"))
}

/// Свободное имя нового проекта в `dir`: `project`, `project-2`, …
#[must_use]
pub fn unique_project_path(dir: &Path, view: &View, exists: &dyn Fn(&Path) -> bool) -> PathBuf {
    for n in 1..10_000u32 {
        let name = if n == 1 { "project.vectre".to_owned() } else { format!("project-{n}.vectre") };
        let path = dir.join(name);
        if view.project(&path).is_none() && !exists(&path) {
            return path;
        }
    }
    dir.join(format!("project-{}.vectre", unix_now()))
}

/// Пути равны с точностью до регистра и вида разделителя на Windows.
#[must_use]
pub fn same_path(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
        a == b || norm(a) == norm(b)
    } else {
        a == b
    }
}

/// Ключ пути для множеств/карт: тот же смысл равенства, что [`same_path`].
#[must_use]
pub fn path_key(p: &Path) -> String {
    if cfg!(windows) {
        p.to_string_lossy().replace('/', "\\").to_lowercase()
    } else {
        p.to_string_lossy().into_owned()
    }
}

#[must_use]
pub fn project_label(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[must_use]
pub fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::ImageTab;

    struct Fixture {
        projects: Vec<PathBuf>,
        current: Option<PathBuf>,
        peeks: HashMap<PathBuf, SamplesPeek>,
        free: Vec<FreeEntry>,
    }

    fn not_loading(_: &Path) -> bool {
        false
    }

    impl Fixture {
        fn base(&self) -> Base<'_> {
            Base {
                projects: &self.projects,
                current: self.current.as_deref(),
                peeks: &self.peeks,
                free: &self.free,
                loading: &not_loading,
            }
        }
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(format!("/proj/{s}.vectre"))
    }

    fn f(s: &str) -> PathBuf {
        PathBuf::from(format!("/bin/{s}"))
    }

    fn tab(id: u64, name: &str, sha: u8) -> ImageTab {
        ImageTab::from_path_with_hash(id, &f(name), ImageKind::Pe, [sha; 32])
    }

    fn meta(name: &str) -> SampleMeta {
        SampleMeta { path: f(name), kind: Some(ImageKind::Pe), sha256: None }
    }

    /// A (текущий): a.dll#1, b.dll#2; B: c.dll#1; C — не прочитан;
    /// свободные: x.exe.
    fn fixture() -> Fixture {
        let mut peeks = HashMap::new();
        peeks.insert(p("A"), SamplesPeek::Ready(vec![tab(1, "a.dll", 1), tab(2, "b.dll", 2)]));
        peeks.insert(p("B"), SamplesPeek::Ready(vec![tab(1, "c.dll", 3)]));
        Fixture {
            projects: vec![p("A"), p("B"), p("C")],
            current: Some(p("A")),
            peeks,
            free: vec![FreeEntry { meta: meta("x.exe"), added: 7 }],
        }
    }

    fn names(view: &View, project: &str) -> Vec<String> {
        match &view.project(&p(project)).expect("project").samples {
            SamplesView::Ready(s) => s.iter().map(|s| s.meta.name()).collect(),
            other => panic!("{project}: {other:?}"),
        }
    }

    fn free_names(view: &View) -> Vec<String> {
        view.free.iter().map(|f| f.meta.name()).collect()
    }

    #[test]
    fn the_base_groups_samples_under_their_projects() {
        let fx = fixture();
        let view = Plan::default().project(&fx.base());
        assert_eq!(view.projects.len(), 3);
        assert!(view.project(&p("A")).is_some_and(|p| p.current));
        assert_eq!(names(&view, "A"), ["a.dll", "b.dll"]);
        assert_eq!(names(&view, "B"), ["c.dll"]);
        assert_eq!(view.project(&p("C")).map(|p| &p.samples), Some(&SamplesView::Unknown));
        assert_eq!(free_names(&view), ["x.exe"]);
    }

    #[test]
    fn attaching_a_free_sample_moves_it_out_of_the_free_list() {
        let fx = fixture();
        let mut plan = Plan::default();
        let seq = plan
            .push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
            .expect("attach");
        let view = plan.project(&fx.base());
        assert_eq!(names(&view, "B"), ["c.dll", "x.exe"]);
        assert!(free_names(&view).is_empty());
        let steps = plan.compile(&fx.base());
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].action, Some(Action::Add { project: p("B"), path: f("x.exe") }));
        assert_eq!(steps[0].on_ok, vec![Effect::FreeRemove(f("x.exe"))]);
        // Undo returns it.
        assert_eq!(plan.undo(&fx.base(), seq), 1);
        assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe"]);
    }

    #[test]
    fn a_duplicate_or_an_unloaded_target_is_rejected() {
        let fx = fixture();
        let mut plan = Plan::default();
        let dup = Op::Attach { src: Src::File, meta: meta("a.dll"), to: p("A") };
        assert_eq!(plan.push(&fx.base(), dup), Err(Reject::AlreadyInProject));
        let same_hash = SampleMeta { path: f("copy.dll"), kind: None, sha256: Some([3; 32]) };
        let dup = Op::Attach { src: Src::File, meta: same_hash, to: p("B") };
        assert_eq!(plan.push(&fx.base(), dup), Err(Reject::AlreadyInProject), "same sha256");
        let unloaded = Op::Attach { src: Src::File, meta: meta("n.dll"), to: p("C") };
        assert_eq!(plan.push(&fx.base(), unloaded), Err(Reject::NotLoaded));
        assert!(plan.is_empty());
    }

    #[test]
    fn a_move_is_one_step_that_carries_the_annotations() {
        let fx = fixture();
        let mut plan = Plan::default();
        let op = Op::Attach {
            src: Src::Stored { project: p("A"), image_id: 2 },
            meta: meta("b.dll"),
            to: p("B"),
        };
        plan.push(&fx.base(), op).expect("move");
        let view = plan.project(&fx.base());
        assert_eq!(names(&view, "A"), ["a.dll"]);
        assert_eq!(names(&view, "B"), ["c.dll", "b.dll"]);
        assert!(!plan.is_destructive(), "the annotations move along with the sample");
        let steps = plan.compile(&fx.base());
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].action, Some(Action::Move { from: p("A"), image_id: 2, to: p("B") }));
    }

    #[test]
    fn detach_frees_the_sample_and_a_pending_attach_can_be_retargeted() {
        let fx = fixture();
        let mut plan = Plan::default();
        plan.push(&fx.base(), Op::Detach { project: p("B"), image_id: 1, meta: meta("c.dll") })
            .expect("detach");
        let view = plan.project(&fx.base());
        assert!(names(&view, "B").is_empty());
        assert_eq!(free_names(&view), ["x.exe", "c.dll"]);
        let steps = plan.compile(&fx.base());
        assert!(matches!(&steps[0].on_ok[..], [Effect::FreeAdd(e)] if e.meta.path == f("c.dll")));

        // A pending attach dragged on to another project is retargeted, not stacked.
        let seq = plan
            .push(&fx.base(), Op::Attach { src: Src::File, meta: meta("n.dll"), to: p("A") })
            .expect("attach");
        plan.retarget(&fx.base(), seq, &p("B")).expect("retarget");
        let view = plan.project(&fx.base());
        assert_eq!(names(&view, "B"), ["n.dll"]);
        assert_eq!(plan.len(), 2);
        // …and dropped on the free list it becomes an AddFree.
        plan.unattach(&fx.base(), seq).expect("unattach");
        assert!(
            plan.ops().iter().any(|(_, op)| matches!(op, Op::AddFree(m) if m.path == f("n.dll")))
        );
        assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe", "c.dll", "n.dll"]);
    }

    #[test]
    fn moving_back_to_the_source_project_cancels_the_move() {
        let fx = fixture();
        let mut plan = Plan::default();
        let seq = plan
            .push(
                &fx.base(),
                Op::Attach {
                    src: Src::Stored { project: p("A"), image_id: 1 },
                    meta: meta("a.dll"),
                    to: p("B"),
                },
            )
            .expect("move");
        plan.retarget(&fx.base(), seq, &p("A")).expect("back");
        assert!(plan.is_empty());
        assert_eq!(names(&plan.project(&fx.base()), "A"), ["a.dll", "b.dll"]);
    }

    #[test]
    fn create_rename_and_undo_cascade() {
        let fx = fixture();
        let mut plan = Plan::default();
        let create = plan.push(&fx.base(), Op::CreateProject(p("N"))).expect("create");
        assert_eq!(plan.push(&fx.base(), Op::CreateProject(p("A"))), Err(Reject::ProjectExists));
        // Rename of a fresh project rewrites its create.
        plan.rename(&fx.base(), &p("N"), p("M")).expect("rename new");
        assert_eq!(plan.ops(), &[(create, Op::CreateProject(p("M")))]);
        // Attach into it, then undo the create: the attach goes too.
        plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("M") })
            .expect("attach");
        assert_eq!(plan.undo(&fx.base(), create), 2, "dependent attach dropped");
        assert!(plan.is_empty());
        assert_eq!(free_names(&plan.project(&fx.base())), ["x.exe"]);
    }

    #[test]
    fn renaming_a_stored_project_keeps_its_disk_path_and_rejects_clashes() {
        let fx = fixture();
        let mut plan = Plan::default();
        assert_eq!(plan.rename(&fx.base(), &p("A"), p("B")), Err(Reject::ProjectExists));
        plan.rename(&fx.base(), &p("A"), p("A2")).expect("rename");
        let view = plan.project(&fx.base());
        let a2 = view.project(&p("A2")).expect("renamed");
        assert_eq!(a2.was.as_deref(), Some(p("A").as_path()));
        assert!(a2.current, "the open project stays current under its new name");
        assert_eq!(a2.disk_path(), p("A"));
        assert_eq!(names(&view, "A2"), ["a.dll", "b.dll"]);
    }

    #[test]
    fn deleting_a_project_frees_its_samples() {
        let fx = fixture();
        let mut plan = Plan::default();
        plan.push(&fx.base(), Op::DeleteProject(p("A"))).expect("delete");
        let view = plan.project(&fx.base());
        assert!(view.project(&p("A")).is_none());
        assert_eq!(free_names(&view), ["x.exe", "a.dll", "b.dll"]);
        let steps = plan.compile(&fx.base());
        assert_eq!(
            steps[0].action,
            Some(Action::File(ProjectFileOp::Delete { path: p("A"), unreadable_ok: false }))
        );
        assert_eq!(steps[0].on_ok.len(), 2);
        assert!(plan.is_destructive());
        let del = plan.deletions(&fx.base());
        assert_eq!(del.len(), 1);
        let names: Vec<String> = del[0].samples.iter().flatten().map(SampleMeta::name).collect();
        assert_eq!(names, ["a.dll", "b.dll"], "the confirmation lists them");
    }

    /// RV-H 11: проект с непрочитанным списком семплов не удаляется —
    /// его семплы не стали бы свободными; нечитаемый — удаляется, и
    /// писателю сказано, что так и задумано.
    #[test]
    fn a_project_with_unread_samples_cannot_be_deleted() {
        let mut fx = fixture();
        let mut plan = Plan::default();
        assert_eq!(plan.push(&fx.base(), Op::DeleteProject(p("C"))), Err(Reject::NotLoaded));
        fx.peeks.insert(p("C"), SamplesPeek::Loading);
        assert_eq!(plan.push(&fx.base(), Op::DeleteProject(p("C"))), Err(Reject::NotLoaded));
        assert!(plan.is_empty());

        fx.peeks.insert(p("C"), SamplesPeek::Failed("bad file".into()));
        plan.push(&fx.base(), Op::DeleteProject(p("C"))).expect("unreadable: nothing to free");
        assert_eq!(plan.deletions(&fx.base())[0].samples, None);
        let steps = plan.compile(&fx.base());
        assert_eq!(
            steps[0].action,
            Some(Action::File(ProjectFileOp::Delete { path: p("C"), unreadable_ok: true }))
        );

        // A move out of A before its deletion: the moved sample is not
        // listed as freed.
        let mut plan = Plan::default();
        plan.push(
            &fx.base(),
            Op::Attach {
                src: Src::Stored { project: p("A"), image_id: 1 },
                meta: meta("a.dll"),
                to: p("B"),
            },
        )
        .expect("move");
        plan.push(&fx.base(), Op::DeleteProject(p("A"))).expect("delete");
        let del = plan.deletions(&fx.base());
        let names: Vec<String> = del[0].samples.iter().flatten().map(SampleMeta::name).collect();
        assert_eq!(names, ["b.dll"]);
    }

    #[test]
    fn the_current_project_cannot_be_forgotten() {
        let fx = fixture();
        let mut plan = Plan::default();
        assert_eq!(plan.push(&fx.base(), Op::ForgetProject(p("A"))), Err(Reject::IsCurrent));
        plan.push(&fx.base(), Op::ForgetProject(p("C"))).expect("forget");
        assert!(plan.project(&fx.base()).project(&p("C")).is_none());
        assert!(!plan.is_destructive());
    }

    #[test]
    fn a_base_change_drops_the_edits_it_invalidates() {
        let mut fx = fixture();
        let mut plan = Plan::default();
        plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
            .expect("attach");
        plan.push(&fx.base(), Op::AddFree(meta("y.exe"))).expect("add free");
        // Someone else removed x.exe from the free list.
        fx.free.clear();
        assert_eq!(plan.normalize(&fx.base()), 1);
        assert_eq!(plan.len(), 1);
        assert_eq!(free_names(&plan.project(&fx.base())), ["y.exe"]);
    }

    #[test]
    fn a_project_being_reread_keeps_the_edits_into_it() {
        // After a writer reply the hub re-reads projects: their lists go
        // `Loading` for a moment. Edits already in the plan must survive
        // that, while a *new* edit into an unread project is refused.
        let mut fx = fixture();
        let mut plan = Plan::default();
        plan.push(&fx.base(), Op::Attach { src: Src::Free, meta: meta("x.exe"), to: p("B") })
            .expect("attach");
        plan.push(&fx.base(), Op::Detach { project: p("A"), image_id: 1, meta: meta("a.dll") })
            .expect("detach");
        fx.peeks.insert(p("A"), SamplesPeek::Loading);
        fx.peeks.insert(p("B"), SamplesPeek::Loading);
        assert_eq!(plan.normalize(&fx.base()), 0);
        assert_eq!(plan.len(), 2);
        assert_eq!(free_names(&plan.project(&fx.base())), ["a.dll"]);
        let late = Op::Attach { src: Src::File, meta: meta("z.dll"), to: p("B") };
        assert_eq!(plan.push(&fx.base(), late), Err(Reject::NotLoaded));
        assert_eq!(plan.compile(&fx.base()).len(), 2);
    }

    #[test]
    fn push_many_reports_each_edit() {
        let fx = fixture();
        let mut plan = Plan::default();
        let out = plan.push_many(
            &fx.base(),
            vec![
                Op::AddFree(meta("y.exe")),
                Op::AddFree(meta("y.exe")),
                Op::ForgetFree(f("x.exe")),
            ],
        );
        assert!(out[0].is_ok());
        assert_eq!(out[1], Err(Reject::AlreadyFree));
        assert!(out[2].is_ok());
        assert_eq!(free_names(&plan.project(&fx.base())), ["y.exe"]);
    }

    #[test]
    fn project_names_are_validated() {
        assert_eq!(project_file_name("  demo "), Ok("demo.vectre".into()));
        assert_eq!(project_file_name("demo.vectre"), Ok("demo.vectre".into()));
        assert_eq!(project_file_name(""), Err(NameError::Empty));
        assert_eq!(project_file_name(".vectre"), Err(NameError::Empty));
        assert_eq!(project_file_name("a/b"), Err(NameError::BadChars));
        assert_eq!(project_file_name("a:b"), Err(NameError::BadChars));
        assert_eq!(project_file_name("dot."), Err(NameError::BadChars));
        assert_eq!(project_file_name("CON"), Err(NameError::Reserved));
        assert_eq!(project_file_name("com1"), Err(NameError::Reserved));
        assert_eq!(project_file_name(&"x".repeat(200)), Err(NameError::TooLong));
    }

    #[test]
    fn unique_names_skip_taken_ones() {
        let fx = fixture();
        let view = Plan::default().project(&fx.base());
        let dir = Path::new("/proj");
        let taken = |q: &Path| q == dir.join("project.vectre");
        assert_eq!(unique_project_path(dir, &view, &taken), dir.join("project-2.vectre"));
    }
}
