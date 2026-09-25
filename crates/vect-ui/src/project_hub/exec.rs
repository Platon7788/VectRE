//! Исполнение плана хаба: шаги идут писателю `.vectre` **по одному** —
//! следующий уходит, когда пришёл ответ на предыдущий. Так «перенос»
//! (добавить в новый проект, потом убрать из старого) не теряет семпл,
//! если добавление не удалось: шаг удаления закрыт воротами (`gated`).
//!
//! Ответы писателя — обычные сообщения воркера (`ProjectFileDone`,
//! `AddedImage`, `RemovedImage`, `OpenFailed`); App сперва предлагает их
//! исполнителю ([`Exec::reply`]), и тот забирает только ответ на свой шаг
//! в полёте.

use std::collections::VecDeque;
use std::path::Path;

use super::model::{Action, Effect, Step};
use crate::worker::ProjectFileOp;

/// Ответ писателя, как его видит App.
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    File(&'a ProjectFileOp, Result<(), &'a str>),
    Added(&'a Path),
    Removed(u64),
    /// `Msg::OpenFailed` — так писатель сообщает об ошибке add/remove.
    Failed(&'a str),
}

/// Что делать App дальше.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Отправить действие писателю и ждать ответа.
    Send(Action),
    /// Применить эффекты (шаг без действия писателя).
    Effects(Vec<Effect>),
    /// Шаг в полёте.
    Wait,
    Done,
}

/// Исполнитель плана.
#[derive(Debug)]
pub struct Exec {
    steps: VecDeque<Step>,
    inflight: Option<Step>,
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

    #[must_use]
    pub fn inflight(&self) -> Option<&Action> {
        self.inflight.as_ref().and_then(|s| s.action.as_ref())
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
                    self.inflight = Some(step);
                    return Next::Send(action);
                }
            }
        }
        Next::Done
    }

    /// Ответ писателя. `Some(эффекты)` — ответ на наш шаг (эффекты пусты,
    /// если шаг не удался); `None` — чужой ответ, App разбирает его сам.
    pub fn reply(&mut self, reply: Reply<'_>) -> Option<Vec<Effect>> {
        let action = self.inflight.as_ref()?.action.as_ref()?;
        let outcome: Result<(), String> = match (action, reply) {
            (Action::File(mine), Reply::File(op, result)) if mine == op => {
                result.map_err(str::to_owned)
            }
            (Action::Add { path, .. }, Reply::Added(added))
                if added.file_name() == path.file_name() =>
            {
                Ok(())
            }
            (Action::Remove { image_id, .. }, Reply::Removed(id)) if *image_id == id => Ok(()),
            (Action::Add { .. } | Action::Remove { .. }, Reply::Failed(err)) => Err(err.to_owned()),
            _ => return None,
        };
        let step = self.inflight.take()?;
        self.done += 1;
        match outcome {
            Ok(()) => {
                self.prev_failed = false;
                Some(step.on_ok)
            }
            Err(err) => {
                self.prev_failed = true;
                self.errors.push(format!("{}: {err}", step.label));
                Some(Vec::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_hub::model::{FreeEntry, SampleMeta};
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

    #[test]
    fn steps_go_one_at_a_time_and_foreign_replies_are_left_alone() {
        let free = Effect::FreeRemove(PathBuf::from("/b/x.exe"));
        let mut exec = Exec::new(vec![add("/p/B.vectre", "/b/x.exe", vec![free.clone()])]);
        assert!(matches!(exec.next(), Next::Send(Action::Add { .. })));
        assert_eq!(exec.next(), Next::Wait, "one step in flight");
        assert!(exec.reply(Reply::Removed(3)).is_none(), "not ours");
        let create = ProjectFileOp::Create(PathBuf::from("/p/Z.vectre"));
        assert!(exec.reply(Reply::File(&create, Ok(()))).is_none());
        assert_eq!(exec.reply(Reply::Added(Path::new("C:/b/x.exe"))), Some(vec![free]));
        assert_eq!(exec.next(), Next::Done);
        assert_eq!(exec.progress(), (1, 1));
        assert!(exec.errors().is_empty());
    }

    #[test]
    fn a_failed_add_closes_the_gate_of_the_removal() {
        let mut exec =
            Exec::new(vec![add("/p/B.vectre", "/b/x.exe", Vec::new()), remove("/p/A", 2)]);
        let _ = exec.next();
        assert_eq!(exec.reply(Reply::Failed("not a PE")), Some(Vec::new()));
        assert_eq!(exec.next(), Next::Done, "the removal is skipped");
        assert_eq!(exec.progress(), (2, 2));
        assert_eq!(exec.errors(), ["/b/x.exe: not a PE"]);
    }

    #[test]
    fn effect_only_steps_and_file_ops() {
        let entry = FreeEntry { meta: SampleMeta::of_path("/b/y".into()), added: 1 };
        let op = ProjectFileOp::Delete(PathBuf::from("/p/A.vectre"));
        let mut exec = Exec::new(vec![
            Step {
                action: None,
                gated: false,
                on_ok: vec![Effect::FreeAdd(entry.clone())],
                label: String::new(),
            },
            Step {
                action: Some(Action::File(op.clone())),
                gated: false,
                on_ok: Vec::new(),
                label: "A".into(),
            },
        ]);
        assert_eq!(exec.next(), Next::Effects(vec![Effect::FreeAdd(entry)]));
        assert_eq!(exec.next(), Next::Send(Action::File(op.clone())));
        assert!(exec.reply(Reply::Failed("x")).is_none(), "a file op fails via its own reply");
        assert_eq!(exec.reply(Reply::File(&op, Err("denied"))), Some(Vec::new()));
        assert_eq!(exec.into_errors(), ["A: denied"]);
    }
}
