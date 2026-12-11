//! План правок хаба: добавление, отмена, перенацеливание, проверка и компиляция в шаги.

use std::path::{Path, PathBuf};

use super::apply::{apply, base_view};
use super::{
    Action, AddItem, Base, Deletion, Effect, FreeEntry, Op, Plan, Reject, SamplesView, Seq, Src,
    Step, View, file_label, project_label, same_path, unix_now,
};
use crate::worker::ProjectFileOp;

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
                // вернёт его (свежее, чем проекция).
                Op::DeleteProject(p) => steps.push(Step {
                    action: Some(Action::File(ProjectFileOp::Delete {
                        path: p.clone(),
                        // Каталог хранилищ знает App — ставит при отправке.
                        samples_dir: None,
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
                    let item = AddItem {
                        path: meta.path.clone(),
                        label: format!("{} → {}", meta.name(), project_label(to)),
                        on_ok,
                    };
                    // Подряд в один проект — один шаг: хеши параллельно,
                    // одна запись на все файлы.
                    match steps.last_mut().and_then(|s| s.action.as_mut()) {
                        Some(Action::Add { project, items }) if same_path(project, to) => {
                            items.push(item);
                        }
                        _ => steps.push(Step {
                            action: Some(Action::Add { project: to.clone(), items: vec![item] }),
                            on_ok: Vec::new(),
                            label: project_label(to),
                        }),
                    }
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
