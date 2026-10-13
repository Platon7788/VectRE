//! Происхождение правок в GUI (MCP-1, дизайн 2026-10-05 §4.4): кто — человек
//! или какой агент — поставил имя, комментарий, seed; правило «имена
//! человека агент не перезаписывает» и `expect` — на UI-потоке, по тому, что
//! видит пользователь; кольцо изменений; отмена по агенту.
//!
//! Владельцы приходят от писателя проекта (`Job::ReadOwners` после открытия
//! и перечитывания проекта) и обновляются каждой правкой здесь. Владельца
//! нет, а значение есть — правка до MCP-1 или старой сборки: человек.

use std::time::{Instant, SystemTime};

use vect_mcp::changes::ChangeKind;
use vect_project::origin::{HUMAN, is_agent, label};
use vect_project::{ItemKind, Refusal};

use super::App;
use super::lane::RecentChange;
use crate::worker::Job;
use crate::worker::OwnerKey;

/// MP-1: ответ `undo_origin` агенту, когда открыто несколько проектов.
const UNDO_SEVERAL_PROJECTS: &str = "several projects are open in the VectRE GUI and      undo_origin works on one project — close the other projects in the GUI, then call it again";

/// Правка, только что легшая в вид.
#[derive(Debug, Clone)]
pub(in crate::app) struct Edit {
    pub(in crate::app) image_id: u64,
    pub(in crate::app) kind: ItemKind,
    /// Ключ проекта (RVA у PE, VA у дампа).
    pub(in crate::app) rva: u64,
    /// Адрес в виде (VA).
    pub(in crate::app) addr: u64,
    /// Было и стало, как показывает вид.
    pub(in crate::app) old: String,
    pub(in crate::app) new: String,
}

impl App {
    /// Имя функции `rva` образа, как его показывает вид: строка Функций,
    /// без строки — overlay, без него — пусто.
    pub(in crate::app) fn shown_function_name(&self, image_id: u64, rva: u64, va: u64) -> String {
        self.view
            .row_at_addr(image_id, va)
            .map(|r| r.name.clone())
            .or_else(|| self.view.overlay_name(image_id, rva).map(str::to_owned))
            .unwrap_or_default()
    }

    /// Правка `origin` легла в вид: владелец элемента, событие кольца
    /// изменений, у агента — мигание строки и счёт непросмотренных.
    pub(in crate::app) fn note_edit(&mut self, e: Edit, origin: &str) {
        // MCP-2: «Конфликты» — кто правил элемент за сеанс.
        self.note_touched((e.image_id, e.kind, e.rva), e.addr, origin, &e.new);
        self.agent.owners.insert((e.image_id, e.kind, e.rva), origin.to_owned());
        self.agent.owners_since_read.insert((e.image_id, e.kind, e.rva), origin.to_owned());
        let kind = match e.kind {
            ItemKind::Name => ChangeKind::Rename,
            ItemKind::Comment => ChangeKind::Comment,
            ItemKind::Seed => ChangeKind::MakeFunction,
        };
        let key = self.agent_key_of(e.image_id);
        let (old, new) = match e.kind {
            ItemKind::Seed => (None, None),
            _ => (Some(e.old.clone()).filter(|s| !s.is_empty()), Some(e.new.clone())),
        };
        self.agent.changes.push(kind, key, Some(e.addr), old, new, origin);
        if is_agent(origin) {
            let what = match e.kind {
                ItemKind::Name => "renamed",
                ItemKind::Comment => "commented",
                ItemKind::Seed => "made a function",
            };
            let change = RecentChange {
                origin: origin.to_owned(),
                at: Instant::now(),
                wall: SystemTime::now(),
                what,
                was: e.old,
            };
            let visible = self.view.current_tab() == Some(e.image_id)
                && self
                    .agent
                    .visible
                    .get(&e.image_id)
                    .is_some_and(|(lo, hi)| (*lo..=*hi).contains(&e.addr));
            self.agent.lane.note_change(e.image_id, e.addr, change, visible);
            (self.agent.wake)();
        }
    }

    /// Канонический путь файла вкладки (ключ образа в кольце изменений).
    pub(in crate::app) fn agent_key_of(&self, image_id: u64) -> Option<std::path::PathBuf> {
        self.agent.tabs.get(&image_id).map(|t| t.key.clone()).or_else(|| {
            self.view.images().iter().find(|i| i.image_id == image_id).map(|i| i.path.clone())
        })
    }

    /// Владелец элемента: строка владельцев или — значение есть — человек.
    fn owner_of(&self, image_id: u64, kind: ItemKind, rva: u64) -> String {
        self.agent.owners.get(&(image_id, kind, rva)).cloned().unwrap_or_else(|| HUMAN.to_owned())
    }

    /// Правило записи агента `origin` по виду пользователя: имя или
    /// комментарий человека не перезаписывается (если настройка не
    /// разрешает), `expect` — то, что агент видел. Тексты — те же, что у
    /// отдельного сервера (`vect_project::Refusal`).
    pub(in crate::app) fn agent_edit_refusal(
        &self,
        item: OwnerKey,
        shown: &str,
        has_value: bool,
        origin: &str,
        expect: Option<&str>,
    ) -> Option<String> {
        let (image_id, kind, rva) = item;
        let owner = has_value.then(|| self.owner_of(image_id, kind, rva));
        if let Some(want) = expect
            && want.trim() != shown
        {
            let by = owner.clone().unwrap_or_else(|| "image".to_owned());
            return Some(
                Refusal::Conflict {
                    kind,
                    expected: want.trim().to_owned(),
                    current: shown.to_owned(),
                    by,
                    at_ms: 0,
                }
                .to_string(),
            );
        }
        let over_human = self.settings.mcp.agents_may_overwrite_human;
        let human = owner.as_deref().is_some_and(|o| !is_agent(o));
        (human && !over_human && is_agent(origin))
            .then(|| Refusal::HumanOwned { kind, current: shown.to_owned(), at_ms: 0 }.to_string())
    }

    /// `Msg::ProjectOwners`: владельцы открытого проекта слота `slot`
    /// (ключи — уже id его вкладок, `App::project_owners_loaded`); владельцы
    /// других проектов остаются (MP-1).
    pub(in crate::app) fn agent_owners_loaded(
        &mut self,
        slot: u32,
        owners: Result<Vec<(OwnerKey, String)>, String>,
    ) {
        match owners {
            Ok(rows) => {
                let mine = |id: u64| crate::view::slot_of(id) == Some(slot);
                self.agent.owners.retain(|&(id, _, _), _| !mine(id));
                self.agent.owners.extend(rows);
                // Правки, легшие в очередь писателя после чтения, — поверх.
                let since: Vec<(OwnerKey, String)> = self
                    .agent
                    .owners_since_read
                    .iter()
                    .filter(|((id, _, _), _)| mine(*id))
                    .map(|(k, v)| (*k, v.clone()))
                    .collect();
                self.agent.owners.extend(since);
                self.agent.mcp2.owners_gen += 1;
            }
            Err(err) => tracing::warn!(%err, "project owners not read"),
        }
    }

    /// Отменить все правки агента `origin` (агент — `undo_origin`, человек
    /// — консоль MCP «Отменить всё агента»): писатель проекта откатывает,
    /// вид перечитывает проект. `env` — ответ агенту, если звал он.
    pub(crate) fn undo_agent(&mut self, origin: String, env: Option<crate::mcp_host::Envelope>) {
        // MP-1: правки агента живут в проекте; при нескольких открытых
        // проектах «какой» — неоднозначно, догадки нет (адрес проекта —
        // MP-3).
        if self.view.projects().len() > 1 {
            match env {
                Some(env) => self
                    .agent
                    .ready
                    .push((env, vect_mcp::AgentReply::Failed(UNDO_SEVERAL_PROJECTS.to_owned()))),
                None => {
                    let loc = self.locale();
                    self.toasts.push_warn(loc.t(crate::i18n::Key::UndoSeveralProjects));
                }
            }
            return;
        }
        let Some(project) = self.view.active_project().map(std::path::Path::to_path_buf) else {
            if let Some(env) = env {
                self.agent
                    .ready
                    .push((env, vect_mcp::AgentReply::Gone(vect_mcp::TabGone::NoProject)));
            }
            return;
        };
        let ticket = self.next_ticket();
        self.agent.undos.insert(ticket, (origin.clone(), env, project.clone()));
        self.send_job(Job::UndoOrigin { project, origin, ticket });
    }

    /// `Msg::OriginUndone`: проект перечитывается (имена, комментарии,
    /// seed'ы, владельцы), агенту — отчёт.
    pub(in crate::app) fn agent_origin_undone(
        &mut self,
        ticket: u64,
        result: Result<vect_project::UndoReport, String>,
    ) {
        let Some((origin, env, project)) = self.agent.undos.remove(&ticket) else { return };
        let reply = match &result {
            Ok(report) => {
                if self.view.project_slot(&project).is_some() {
                    self.request_owners(&project);
                    self.send_job(Job::ReloadProjectOverlay { project });
                }
                if report.reverted > 0 {
                    let text = format!("{} edits of {}", report.reverted, label(&origin));
                    self.agent.changes.push(
                        ChangeKind::Undo,
                        None,
                        None,
                        None,
                        Some(text),
                        &origin,
                    );
                }
                let skipped = report
                    .skipped
                    .iter()
                    .map(|(kind, _, rva, by)| {
                        format!("{} at rva {rva:#x}: later changed by {}", kind.word(), label(by))
                    })
                    .collect();
                vect_mcp::AgentReply::Undone { reverted: report.reverted, skipped }
            }
            Err(err) => vect_mcp::AgentReply::Failed(err.clone()),
        };
        match env {
            Some(env) => self.agent.ready.push((env, reply)),
            None => match result {
                Ok(report) => {
                    let loc = self.locale();
                    let text = loc
                        .t(crate::i18n::Key::McpUndoneAgent)
                        .replace("{agent}", label(&origin))
                        .replace("{n}", &report.reverted.to_string())
                        .replace("{skipped}", &report.skipped.len().to_string());
                    self.toasts.push_info(text);
                }
                Err(err) => self.toasts.push_error(err),
            },
        }
    }
}
