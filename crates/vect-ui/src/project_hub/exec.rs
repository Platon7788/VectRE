//! Исполнение плана хаба: шаги идут писателю `.vectre` **по одному** —
//! следующий уходит, когда пришёл ответ на предыдущий. Так «перенос»
//! (добавить в новый проект, потом убрать из старого) не теряет семпл,
//! если добавление не удалось: шаг удаления закрыт воротами (`gated`).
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

use super::model::{Action, Effect, Step};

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
    prev_failed: bool,
    total: usize,
    done: usize,
    errors: Vec<String>,
}

impl Exec {
    #[must_use]
    pub fn new(steps: Vec<Step>) -> Self {
        Self {
            total: steps.len(),
            steps: steps.into(),
            inflight: None,
            prev_failed: false,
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
        while let Some(step) = self.steps.pop_front() {
            if step.gated && self.prev_failed {
                // Ворота закрыты: предыдущий шаг не удался.
                self.done += 1;
                continue;
            }
            match step.action.clone() {
                None => {
                    self.done += 1;
                    self.prev_failed = false;
                    return Next::Effects(step.on_ok);
                }
                Some(action) => {
                    let tag = HUB_TAG | NEXT_TAG.fetch_add(1, Ordering::Relaxed);
                    self.inflight = Some((tag, step));
                    return Next::Send { tag, action };
                }
            }
        }
        Next::Done
    }

    /// Итог задания с меткой `tag`. `None` — не метка шага в полёте
    /// (устаревший или чужой ответ): App разбирает его без хаба.
    pub fn reply(&mut self, tag: u64, outcome: Result<(), &str>) -> Option<Claim> {
        if self.inflight_tag() != Some(tag) {
            return None;
        }
        let (_, step) = self.inflight.take()?;
        let action = step.action.clone()?;
        self.done += 1;
        Some(match outcome {
            Ok(()) => {
                self.prev_failed = false;
                Claim { action, ok: true, effects: step.on_ok }
            }
            Err(err) => {
                self.prev_failed = true;
                self.errors.push(format!("{}: {err}", step.label));
                Claim { action, ok: false, effects: Vec::new() }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_hub::model::{FreeEntry, SampleMeta};
    use crate::worker::ProjectFileOp;
    use std::path::PathBuf;

    fn add(project: &str, path: &str, on_ok: Vec<Effect>) -> Step {
        Step {
            action: Some(Action::Add { project: project.into(), path: path.into() }),
            gated: false,
            on_ok,
            label: path.into(),
        }
    }

    fn remove(project: &str, id: u64) -> Step {
        Step {
            action: Some(Action::Remove { project: project.into(), image_id: id }),
            gated: true,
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

    #[test]
    fn a_failed_add_closes_the_gate_of_the_removal() {
        let mut exec =
            Exec::new(vec![add("/p/B.vectre", "/b/x.exe", Vec::new()), remove("/p/A", 2)]);
        let (tag, _) = send(&mut exec);
        let claim = exec.reply(tag, Err("not a PE")).expect("ours");
        assert!(!claim.ok && claim.effects.is_empty());
        assert_eq!(exec.next(), Next::Done, "the removal is skipped");
        assert_eq!(exec.progress(), (2, 2));
        assert_eq!(exec.errors(), ["/b/x.exe: not a PE"]);
    }

    #[test]
    fn effect_only_steps_file_ops_and_fresh_tags() {
        let entry = FreeEntry { meta: SampleMeta::of_path("/b/y".into()), added: 1 };
        let op = ProjectFileOp::Delete(PathBuf::from("/p/A.vectre"));
        let file = |label: &str| Step {
            action: Some(Action::File(op.clone())),
            gated: false,
            on_ok: Vec::new(),
            label: label.into(),
        };
        let mut exec = Exec::new(vec![
            Step {
                action: None,
                gated: false,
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
}
