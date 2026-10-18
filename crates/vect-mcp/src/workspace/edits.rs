//! Записи агента с происхождением у отдельного сервера (MCP-1, дизайн
//! 2026-10-05 §4.4): кто писал — в журнале проекта (`vect_project::origin`),
//! имена и комментарии человека агент не перезаписывает (`human_owned`),
//! `expect` отказывает записи по устаревшему виду (`conflict`), отмена — по
//! происхождению. Каждая состоявшаяся запись — событие кольца изменений.
//!
//! GUI-хост делает то же на своём UI-потоке (`App::agent_write`): там
//! владелец — вид пользователя, здесь — транзакция `.vectre`.

use std::sync::atomic::Ordering;

use vect_project::{Edit, Refusal, UndoReport};

use super::*;
use crate::changes::ChangeKind;

/// Что агент видел (`expect`): значение и каким оно было бы без строки
/// проекта (имя образа — экспорт, PDB, `sub_*`; у комментария — пусто).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expect {
    pub want: String,
    pub absent: String,
}

fn refused(r: Refusal) -> ProjectFailure {
    ProjectFailure::Refused(r.to_string())
}

impl Workspace {
    /// Агентам можно перезаписывать имена и комментарии человека
    /// (`vectre-mcp --agents-may-overwrite-human`; у GUI-хоста — его
    /// настройка).
    pub fn set_agents_may_overwrite_human(&self, yes: bool) {
        self.over_human.store(yes, Ordering::Relaxed);
    }

    fn edit_of<'a>(&self, origin: &'a str, expect: Option<&'a Expect>) -> Edit<'a> {
        Edit {
            origin,
            expect: expect.map(|e| (e.want.as_str(), e.absent.as_str())),
            over_human: self.over_human.load(Ordering::Relaxed),
        }
    }

    /// Overlay-имя от имени `origin` (см. модуль); прежнее имя проекта.
    pub(crate) fn rename_by(
        &self,
        slot: &ImageSlot,
        addr: u64,
        name: &str,
        origin: &str,
        expect: Option<&Expect>,
    ) -> Result<Option<String>, ProjectFailure> {
        let edit = self.edit_of(origin, expect);
        let h = self.headless_or(ProjectFailure::Gui)?;
        let old = h
            .write_for_slot(slot, |p, id, rva| p.rename_function_by(id, rva, name, &edit), addr)?
            .map_err(refused)?;
        self.changes.push(
            ChangeKind::Rename,
            Some(slot.key.clone()),
            Some(addr),
            old.clone(),
            Some(name.to_owned()),
            origin,
        );
        Ok(old)
    }

    /// Комментарий от имени `origin`; прежний комментарий.
    pub(crate) fn comment_by(
        &self,
        slot: &ImageSlot,
        addr: u64,
        text: &str,
        origin: &str,
        expect: Option<&Expect>,
    ) -> Result<Option<String>, ProjectFailure> {
        let edit = self.edit_of(origin, expect);
        let h = self.headless_or(ProjectFailure::Gui)?;
        let old = h
            .write_for_slot(slot, |p, id, rva| p.set_comment_by(id, rva, text, &edit), addr)?
            .map_err(refused)?;
        self.changes.push(
            ChangeKind::Comment,
            Some(slot.key.clone()),
            Some(addr),
            old.clone(),
            Some(text.to_owned()),
            origin,
        );
        Ok(old)
    }

    /// «Сделать функцией» от имени `origin`; `true` — seed новый.
    pub(crate) fn make_function_by(
        &self,
        slot: &ImageSlot,
        addr: u64,
        origin: &str,
    ) -> Result<bool, ProjectFailure> {
        let h = self.headless_or(ProjectFailure::Gui)?;
        let added =
            h.write_for_slot(slot, |p, id, rva| p.add_user_function_by(id, rva, origin), addr)?;
        // Seed'ы проекта — во вход базы: следующий `functions` видит функцию.
        h.overlay_for(slot)?;
        if added {
            self.changes.push(
                ChangeKind::MakeFunction,
                Some(slot.key.clone()),
                Some(addr),
                None,
                None,
                origin,
            );
        }
        Ok(added)
    }

    /// SCR-2: отменить правки `origin` в хранилище образца слота (сервер
    /// без проекта); вход базы слота — заново из хранилища.
    pub(crate) fn undo_store_sync(
        &self,
        slot: &ImageSlot,
        origin: &str,
    ) -> Result<(UndoReport, PathBuf), ProjectFailure> {
        let h = self.headless_or(ProjectFailure::Gui)?;
        let (report, path) = h.undo_store(slot, origin)?;
        h.overlay_for(slot)?;
        if report.reverted > 0 {
            self.changes.push(
                ChangeKind::Undo,
                Some(slot.key.clone()),
                None,
                None,
                Some(format!(
                    "{} edits of {}",
                    report.reverted,
                    vect_project::origin::label(origin)
                )),
                origin,
            );
        }
        Ok((report, path))
    }

    /// Отменить все правки `origin` в открытом проекте (пропуская элементы,
    /// позже изменённые другим); seed'ы проекта — снова во входы баз.
    pub(crate) fn undo_origin_sync(&self, origin: &str) -> Result<UndoReport, ProjectFailure> {
        let h = self.headless_or(ProjectFailure::Gui)?;
        let report = h.with_project(|p| Ok(p.undo_origin(origin)?))?;
        for (_, slot) in h.list() {
            h.overlay_for(&slot)?;
        }
        if report.reverted > 0 {
            self.changes.push(
                ChangeKind::Undo,
                None,
                None,
                None,
                Some(format!(
                    "{} edits of {}",
                    report.reverted,
                    vect_project::origin::label(origin)
                )),
                origin,
            );
        }
        Ok(report)
    }
}
