//! Проекция: базовый вид из диска и наложение одной правки плана.

use super::{
    Base, FreeView, Op, ProjectView, Reject, SampleMeta, SampleView, SamplesPeek, SamplesView, Seq,
    Src, View, same_path,
};

pub(super) fn base_view(base: &Base<'_>) -> View {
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
pub(super) fn apply(
    view: &mut View,
    seq: Seq,
    op: &Op,
    now: u64,
    strict: bool,
) -> Result<(), Reject> {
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
