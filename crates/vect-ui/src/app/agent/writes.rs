//! Записи агента: один шлюз, цель записи, подтверждения писателя, ожидания seed'ов.

use std::sync::Arc;
use std::time::Instant;

use vect_mcp::journal::WriteChange;
use vect_mcp::{AgentReply, TabGone, TabRef};
use vect_project::ItemKind;

use super::{AgentWrite, App, PendingWrite, WRITES_PAUSED};
use crate::mcp_host::Envelope;
use crate::settings::model::WritePolicy;
use crate::view::is_scratch;

impl App {
    /// Шлюз записей агента (спек MG §12) — единственная дверь агента в
    /// проект: каждая [`AgentWrite`] проходит здесь политику `policy`, затем
    /// путь пользователя. Ответ — по подтверждению писателя
    /// ([`Self::agent_write_acked`]) или отказ сразу (пауза, у вкладки
    /// записи нет файла знаний); отказ ничего не меняет. SCR-2: вкладка без
    /// проекта пишет в своё хранилище образца, как и правки человека.
    pub(super) fn agent_write(&mut self, env: Envelope, write: AgentWrite, policy: WritePolicy) {
        #[cfg(any(test, feature = "test-harness"))]
        self.agent.gate_log.push(write.tool());
        if policy == WritePolicy::Paused {
            env.reply(AgentReply::Refused(WRITES_PAUSED.to_owned()));
            return;
        }
        let (image_id, image) = match self.write_target(write.tab()) {
            Ok(target) => target,
            Err(why) => {
                // После публикации: контекст агента уже без этой вкладки.
                self.agent.ready.push((env, AgentReply::Gone(why)));
                return;
            }
        };
        // SCR-2: файл знаний вкладки — проект или её хранилище образца
        // (создаётся перед первой правкой, задания писателя идут по порядку).
        let Some(project) = self.annotation_target(image_id) else {
            self.agent.ready.push((env, AgentReply::Gone(TabGone::NotInProject)));
            return;
        };
        // Адрес — как у отдельного сервера (`input_annotation_key`: у PE
        // адрес ниже базы — уже RVA); вид ключует VA — по базе образа.
        let base = image.base();
        let kind = vect_project::ImageKind::of(&image);
        let key = vect_project::input_annotation_key(write.addr(), base, kind);
        let va = vect_project::annotation_va(key, base);
        let origin = write.origin().to_owned();
        // MCP-1: имена и комментарии человека агент не перезаписывает,
        // `expect` — то, что агент видел; судит вид пользователя.
        let refusal = match &write {
            AgentWrite::Rename { expect, .. } => {
                let shown = self.shown_function_name(image_id, key, va);
                let has = self.view.overlay_name(image_id, key).is_some_and(|n| !n.is_empty());
                let item = (image_id, ItemKind::Name, key);
                self.agent_edit_refusal(item, &shown, has, &origin, expect.as_deref())
            }
            AgentWrite::Comment { expect, .. } => {
                let shown = self.view.comment(image_id, va).unwrap_or_default().to_owned();
                let has = !shown.is_empty();
                let item = (image_id, ItemKind::Comment, key);
                self.agent_edit_refusal(item, &shown, has, &origin, expect.as_deref())
            }
            AgentWrite::MakeFunction { .. } => None,
        };
        if let Some(text) = refusal {
            self.agent.ready.push((env, AgentReply::Refused(text)));
            return;
        }
        // MG-6: прежнее значение — как его видел пользователь в момент записи,
        // новое — как вид показывает после неё.
        let mut change = None;
        let ticket = match write {
            AgentWrite::Rename { name, .. } => {
                let before = self.shown_function_name(image_id, key, va);
                let ticket = self.write_rename(image_id, key, name, &origin);
                let after = self.shown_function_name(image_id, key, va);
                change = Some(WriteChange::new(&before, &after));
                ticket.map(|t| (t, None))
            }
            AgentWrite::Comment { text, .. } => {
                let before = self.view.comment(image_id, va).unwrap_or_default().to_owned();
                let ticket = self.apply_comment(image_id, va, &text, true, &origin);
                let after = self.view.comment(image_id, va).unwrap_or_default();
                change = Some(WriteChange::new(&before, after));
                ticket.map(|t| (t, None))
            }
            AgentWrite::MakeFunction { .. } => self
                .write_user_function(project, image_id, va, true, &origin)
                .map(|(t, rev)| (t, rev.map(|rev| (image_id, rev)))),
        };
        match ticket {
            Some((ticket, seed)) => {
                self.agent.writes.insert(ticket, PendingWrite { env, seed, acked: None, change });
            }
            // Образ проекта без базы в виде: до шлюза это не доходит — у
            // вкладки агента есть слот, база пришла с ним.
            None => self.agent.ready.push((
                env,
                AgentReply::Failed("the GUI could not write this: the tab is not ready".to_owned()),
            )),
        }
    }

    /// Вкладка записи агента: открыта той же эпохой, со слотом, с файлом
    /// знаний (проект GUI или, SCR-2, хранилище образца вкладки без
    /// проекта) — её id и образ; иначе — почему нет (контекст, по которому
    /// судил инструмент, мог устареть).
    fn write_target(&self, tab: TabRef) -> Result<(u64, Arc<vect_image::Image>), TabGone> {
        let (id, image) = self.live_tab(tab)?;
        if is_scratch(id) && self.sample_store_path(id).is_some() {
            return Ok((id, image));
        }
        if is_scratch(id) {
            return Err(if self.view.projects().is_empty() {
                TabGone::NoProject
            } else {
                TabGone::NotInProject
            });
        }
        // MP-1: запись — в проект самой вкладки (`annotation_project`).
        if self.view.project_of_tab(id).is_none() {
            return Err(TabGone::NoProject);
        }
        Ok((id, image))
    }

    /// Вкладка команды агента ещё та же: открыта той же эпохой и со слотом —
    /// её id и образ; иначе — закрыта или унесена сменой проекта.
    pub(super) fn live_tab(&self, tab: TabRef) -> Result<(u64, Arc<vect_image::Image>), TabGone> {
        let id = tab.gui_id;
        let live = self.tab_open(id) && self.image_epoch.get(&id) == Some(&tab.epoch);
        let image = self.agent.tabs.get(&id).map(|t| Arc::clone(&t.image));
        image.filter(|_| live).map(|image| (id, image)).ok_or_else(|| {
            if self.agent.gone_with_project.contains(&(id, tab.epoch)) {
                TabGone::ProjectChanged
            } else {
                TabGone::Closed
            }
        })
    }

    /// Писатель подтвердил правку `ticket` (или отказал): если это запись
    /// агента — ответ ему (после публикации контекста этого тика).
    /// `make_function` после конца discovery ждёт ещё своего seed'а во входе
    /// живого слота; пока discovery идёт, seed ляжет после неё — ответ сразу
    /// (спек MG §15).
    pub(in crate::app) fn agent_write_acked(&mut self, ticket: u64, result: Result<bool, String>) {
        let Some(mut w) = self.agent.writes.remove(&ticket) else { return };
        let ok = result.is_ok();
        let reply = match result {
            Ok(changed) => AgentReply::Done { changed, change: w.change.take() },
            Err(err) => AgentReply::Failed(err),
        };
        let wait = w.seed.is_some_and(|(image_id, rev)| {
            ok && self.tab_open(image_id)
                && self.view.functions_final(image_id)
                && self.agent.live_seeds.get(&image_id).is_none_or(|&live| live < rev)
        });
        if wait {
            w.acked = Some((reply, Instant::now()));
            self.agent.writes.insert(ticket, w);
        } else {
            self.agent.ready.push((w.env, reply));
        }
    }

    /// `Msg::SeedsApplied`: множество `rev` во входе слота (или слоту его уже
    /// не записать) — подтверждённые `make_function` образа отвечают.
    pub(in crate::app) fn agent_seeds_applied(
        &mut self,
        image_id: u64,
        rev: u64,
        outcome: &crate::worker::SeedsOutcome,
    ) {
        use crate::worker::SeedsOutcome as O;
        let upto = match outcome {
            O::Applied | O::Unchanged => {
                let live = self.agent.live_seeds.entry(image_id).or_insert(0);
                *live = (*live).max(rev);
                *live
            }
            O::NotLoaded | O::Failed(_) => u64::MAX,
            O::Deferred | O::Superseded => return,
        };
        self.release_seed_waits(|seed_image, seed_rev, _| {
            seed_image == image_id && seed_rev <= upto
        });
    }

    /// Подтверждённые записи, ждущие seed'а, для которых `done(образ, rev,
    /// с каких пор)` — ответ.
    pub(super) fn release_seed_waits(&mut self, done: impl Fn(u64, u64, Instant) -> bool) {
        let tickets: Vec<u64> = self
            .agent
            .writes
            .iter()
            .filter_map(|(&t, w)| {
                let (image_id, rev) = w.seed?;
                let (_, at) = w.acked.as_ref()?;
                done(image_id, rev, *at).then_some(t)
            })
            .collect();
        for t in tickets {
            if let Some(PendingWrite { env, acked: Some((reply, _)), .. }) =
                self.agent.writes.remove(&t)
            {
                self.agent.ready.push((env, reply));
            }
        }
    }
}
