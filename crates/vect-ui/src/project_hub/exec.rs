//! Исполнение плана хаба: шаги идут писателю `.vectre` **по одному** —
//! следующий уходит, когда пришёл ответ на предыдущий (шаги пишут одни и
//! те же файлы по порядку). Неудачный шаг не останавливает остальные:
//! каждый шаг самодостаточен — перенос семпла между проектами одно
//! действие писателя (`Action::Move`, RV-D 14), а шаг, чья цель не
//! появилась (проект не создан / не переименован), сам вернёт ошибку.
//!
//! **Корреляция без догадок.** Каждый шаг уходит с собственной меткой
//! ([`HUB_TAG`] | номер) вместо эпохи вкладки: `Worker::send_tagged` кладёт
//! её в задание, писатель возвращает её с ответом (`Out::epoch`), а
//! `Worker::try_recv_tagged` отдаёт App пару «метка, ответ». Ответ с меткой
//! шага в полёте — ответ ровно этого шага (успех или `OpenFailed` /
//! `ProjectFileDone { Err }`), ответ с любой другой меткой — не его.
//! Эпохи вкладок — малые числа из счётчика App, бит [`HUB_TAG`] они не
//! достигают.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use std::path::PathBuf;

use super::model::{Action, AddItem, Effect, Step};

/// Бит метки задания хаба (в поле эпохи задания/ответа воркера).
pub const HUB_TAG: u64 = 1 << 62;

/// Метки уникальны на процесс: ответ шага прошлого прогона не спутать с
/// шагом нового.
static NEXT_TAG: AtomicU64 = AtomicU64::new(1);

/// Эпоха ответа — метка шага хаба?
#[must_use]
pub fn is_hub_tag(epoch: u64) -> bool {
    epoch & HUB_TAG != 0
}

/// Что делать App дальше.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Отправить действие писателю с этой меткой и ждать ответа.
    Send {
        tag: u64,
        action: Action,
    },
    /// Применить эффекты (шаг без действия писателя).
    Effects(Vec<Effect>),
    /// Шаг в полёте.
    Wait,
    Done,
}

/// Ответ на шаг: его действие и эффекты (пусты, если шаг не удался).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub action: Action,
    pub ok: bool,
    pub effects: Vec<Effect>,
}

/// Исполнитель плана.
#[derive(Debug)]
pub struct Exec {
    steps: VecDeque<Step>,
    inflight: Option<(u64, Step)>,
    /// Файлы шага в полёте, отказанные до отправки (App, выбор пути).
    refused: Vec<(PathBuf, String)>,
    total: usize,
    done: usize,
    errors: Vec<String>,
}

/// Сколько единиц хода в шаге: у «добавить» — по файлу.
fn weight(step: &Step) -> usize {
    match &step.action {
        Some(Action::Add { items, .. }) => items.len().max(1),
        _ => 1,
    }
}

fn items_of(step: &Step) -> &[AddItem] {
    match &step.action {
        Some(Action::Add { items, .. }) => items,
        _ => &[],
    }
}

impl Exec {
    #[must_use]
    pub fn new(steps: Vec<Step>) -> Self {
        Self {
            total: steps.iter().map(weight).sum(),
            steps: steps.into(),
            inflight: None,
            refused: Vec::new(),
            done: 0,
            errors: Vec::new(),
        }
    }

    #[must_use]
    pub fn progress(&self) -> (usize, usize) {
        (self.done, self.total)
    }

    #[cfg(test)]
    #[must_use]
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    #[must_use]
    pub fn into_errors(self) -> Vec<String> {
        self.errors
    }

    /// Метка шага в полёте.
    #[must_use]
    pub fn inflight_tag(&self) -> Option<u64> {
        self.inflight.as_ref().map(|(tag, _)| *tag)
    }

    /// Следующий шаг.
    pub fn next(&mut self) -> Next {
        if self.inflight.is_some() {
            return Next::Wait;
        }
        let Some(step) = self.steps.pop_front() else {
            return Next::Done;
        };
        match step.action.clone() {
            None => {
                self.done += weight(&step);
                Next::Effects(step.on_ok)
            }
            Some(action) => {
                let tag = HUB_TAG | NEXT_TAG.fetch_add(1, Ordering::Relaxed);
                self.inflight = Some((tag, step));
                Next::Send { tag, action }
            }
        }
    }

    /// Итог задания с меткой `tag`. `None` — не метка шага в полёте
    /// (устаревший или чужой ответ): App разбирает его без хаба.
    pub fn reply(&mut self, tag: u64, outcome: Result<(), &str>) -> Option<Claim> {
        if self.inflight_tag() != Some(tag) {
            return None;
        }
        let (_, step) = self.inflight.take()?;
        let action = step.action.clone()?;
        self.done += weight(&step);
        self.refused.clear();
        Some(match outcome {
            Ok(()) => {
                let mut effects = step.on_ok.clone();
                effects.extend(items_of(&step).iter().flat_map(|i| i.on_ok.iter().cloned()));
                Claim { action, ok: true, effects }
            }
            Err(err) => {
                match items_of(&step) {
                    [] => self.errors.push(format!("{}: {err}", step.label)),
                    items => {
                        self.errors.extend(items.iter().map(|i| format!("{}: {err}", i.label)))
                    }
                }
                Claim { action, ok: false, effects: Vec::new() }
            }
        })
    }

    /// Файлы шага в полёте, которые App отказал до отправки, — их ответы
    /// придут с ответом шага ([`Self::reply_parts`]).
    pub fn refuse_parts(&mut self, refused: Vec<(PathBuf, String)>) {
        self.refused = refused;
    }

    /// Ответ шага «добавить» по файлу: эффекты — у добавленных, ошибки — у
    /// остальных (и у тех, на кого ответа нет). `None` — не метка шага в полёте.
    pub fn reply_parts(
        &mut self,
        tag: u64,
        parts: &[(PathBuf, Result<(), String>)],
    ) -> Option<Claim> {
        if self.inflight_tag() != Some(tag) {
            return None;
        }
        let (_, step) = self.inflight.take()?;
        let action = step.action.clone()?;
        self.done += weight(&step);
        let refused = std::mem::take(&mut self.refused);
        let answer = |path: &PathBuf| -> Result<(), String> {
            let same = |p: &PathBuf| super::model::same_path(p, path);
            if let Some((_, why)) = refused.iter().find(|(p, _)| same(p)) {
                return Err(why.clone());
            }
            match parts.iter().find(|(p, _)| same(p)) {
                Some((_, r)) => r.clone(),
                None => Err("no answer from the project writer".into()),
            }
        };
        let mut effects = step.on_ok.clone();
        let mut ok = false;
        for item in items_of(&step) {
            match answer(&item.path) {
                Ok(()) => {
                    ok = true;
                    effects.extend(item.on_ok.iter().cloned());
                }
                Err(err) => self.errors.push(format!("{}: {err}", item.label)),
            }
        }
        Some(Claim { action, ok, effects })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_hub::model::{FreeEntry, SampleMeta};
    use crate::worker::ProjectFileOp;
    use std::path::PathBuf;

    fn add(project: &str, path: &str, on_ok: Vec<Effect>) -> Step {
        let item = AddItem { path: path.into(), label: path.into(), on_ok };
        Step {
            action: Some(Action::Add { project: project.into(), items: vec![item] }),
            on_ok: Vec::new(),
            label: project.into(),
        }
    }

    fn remove(project: &str, id: u64) -> Step {
        Step {
            action: Some(Action::Remove { project: project.into(), image_id: id }),
            on_ok: Vec::new(),
            label: format!("#{id}"),
        }
    }

    fn send(exec: &mut Exec) -> (u64, Action) {
        match exec.next() {
            Next::Send { tag, action } => (tag, action),
            other => panic!("expected a send, got {other:?}"),
        }
    }

    #[test]
    fn replies_are_matched_by_tag_only() {
        let free = Effect::FreeRemove(PathBuf::from("/b/x.exe"));
        let mut exec = Exec::new(vec![add("/p/B.vectre", "/b/x.exe", vec![free.clone()])]);
        let (tag, action) = send(&mut exec);
        assert!(is_hub_tag(tag));
        assert!(!is_hub_tag(0) && !is_hub_tag(12_345), "tab epochs are small numbers");
        assert_eq!(exec.next(), Next::Wait, "one step in flight");
        // A failure of some other job (a scratch open, epoch 0) or of an
        // older hub step is not this step's failure.
        assert!(exec.reply(0, Err("not a PE")).is_none());
        assert!(exec.reply(tag + 1, Err("not a PE")).is_none());
        assert_eq!(exec.progress(), (0, 1));
        let claim = exec.reply(tag, Ok(())).expect("ours");
        assert_eq!(claim, Claim { action, ok: true, effects: vec![free] });
        assert!(exec.reply(tag, Ok(())).is_none(), "a step is answered once");
        assert_eq!(exec.next(), Next::Done);
        assert_eq!(exec.progress(), (1, 1));
        assert!(exec.errors().is_empty());
    }

    /// RV-H 32: шаги независимы — неудачный шаг не снимает следующий
    /// (ворот `gated` больше нет: ни один шаг плана их не ставил).
    #[test]
    fn a_failed_step_does_not_skip_the_next_one() {
        let mut exec =
            Exec::new(vec![add("/p/B.vectre", "/b/x.exe", Vec::new()), remove("/p/A", 2)]);
        let (tag, _) = send(&mut exec);
        let claim = exec.reply(tag, Err("not a PE")).expect("ours");
        assert!(!claim.ok && claim.effects.is_empty());
        let (tag, action) = send(&mut exec);
        assert_eq!(action, Action::Remove { project: "/p/A".into(), image_id: 2 });
        assert!(exec.reply(tag, Ok(())).is_some_and(|c| c.ok));
        assert_eq!(exec.next(), Next::Done);
        assert_eq!(exec.progress(), (2, 2));
        assert_eq!(exec.errors(), ["/b/x.exe: not a PE"]);
    }

    #[test]
    fn effect_only_steps_file_ops_and_fresh_tags() {
        let entry = FreeEntry { meta: SampleMeta::of_path("/b/y".into()), added: 1 };
        let op = ProjectFileOp::Delete { path: PathBuf::from("/p/A.vectre"), samples_dir: None };
        let file = |label: &str| Step {
            action: Some(Action::File(op.clone())),
            on_ok: Vec::new(),
            label: label.into(),
        };
        let mut exec = Exec::new(vec![
            Step {
                action: None,
                on_ok: vec![Effect::FreeAdd(entry.clone())],
                label: String::new(),
            },
            file("A"),
            file("A again"),
        ]);
        assert_eq!(exec.next(), Next::Effects(vec![Effect::FreeAdd(entry)]));
        let (t1, a1) = send(&mut exec);
        assert_eq!(a1, Action::File(op.clone()));
        assert!(exec.reply(t1, Err("denied")).is_some());
        let (t2, _) = send(&mut exec);
        assert_ne!(t1, t2, "every step has its own tag");
        assert!(exec.reply(t1, Ok(())).is_none(), "a late reply of the first step");
        assert!(exec.reply(t2, Ok(())).is_some());
        assert_eq!(exec.into_errors(), ["A: denied"]);
    }

    /// Подряд добавленные файлы — один шаг: эффекты — у добавленных, ошибки
    /// — у отказанных писателем, у отказанных до отправки и у тех, на кого
    /// ответа нет; ход — по файлу.
    #[test]
    fn an_add_step_is_answered_per_file() {
        let item = |path: &str| AddItem {
            path: path.into(),
            label: path.into(),
            on_ok: vec![Effect::FreeRemove(path.into())],
        };
        let items = vec![item("/b/a.exe"), item("/b/b.exe"), item("/b/c.exe"), item("/b/d.exe")];
        let step = Step {
            action: Some(Action::Add { project: "/p/B.vectre".into(), items }),
            on_ok: Vec::new(),
            label: "B".into(),
        };
        let mut exec = Exec::new(vec![step]);
        assert_eq!(exec.progress(), (0, 4), "progress counts files");
        let (tag, _) = send(&mut exec);
        exec.refuse_parts(vec![(PathBuf::from("/b/c.exe"), "a recorded path".into())]);
        let parts = vec![
            (PathBuf::from("/B/A.EXE"), Ok(())),
            (PathBuf::from("/b/b.exe"), Err("not a PE".to_owned())),
        ];
        assert!(exec.reply_parts(tag + 1, &parts).is_none(), "not this step's tag");
        let claim = exec.reply_parts(tag, &parts).expect("ours");
        assert!(claim.ok);
        assert_eq!(claim.effects, vec![Effect::FreeRemove("/b/a.exe".into())]);
        assert_eq!(exec.next(), Next::Done);
        assert_eq!(exec.progress(), (4, 4));
        assert_eq!(
            exec.errors(),
            [
                "/b/b.exe: not a PE",
                "/b/c.exe: a recorded path",
                "/b/d.exe: no answer from the project writer"
            ]
        );
    }
}
