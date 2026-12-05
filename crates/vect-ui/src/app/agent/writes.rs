//! Записи агента: один шлюз, цель записи, подтверждения писателя, ожидания seed'ов.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use vect_mcp::journal::WriteChange;
use vect_mcp::{AgentReply, TabGone, TabRef};
use vect_project::ItemKind;

use super::provenance::Edit;
use super::{AgentWrite, App, PendingWrite, WRITES_PAUSED};
use crate::mcp_host::Envelope;
use crate::settings::model::WritePolicy;
use crate::view::is_scratch;
use crate::worker::Job;

pub(super) struct PendingAnnotation {
    tab: TabRef,
    kind: ItemKind,
    key: u64,
    va: u64,
    text: String,
    origin: String,
    before: String,
    project: PathBuf,
}

impl PendingAnnotation {
    fn job(&self, ticket: u64) -> Job {
        let project = self.project.clone();
        let (image_id, rva, origin) = (self.tab.gui_id, self.key, self.origin.clone());
        match self.kind {
            ItemKind::Name => Job::RenameFunction {
                project,
                image_id,
                rva,
                name: self.text.clone(),
                origin,
                ticket,
            },
            ItemKind::Comment => {
                Job::SetComment { project, image_id, rva, text: self.text.clone(), origin, ticket }
            }
            ItemKind::Seed => unreachable!("seeds have a separate writer job"),
        }
    }
}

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
        let tab = write.tab();
        let (image_id, image) = match self.write_target(tab) {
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
        let annotation_kind = match &write {
            AgentWrite::Rename { .. } => Some(ItemKind::Name),
            AgentWrite::Comment { .. } => Some(ItemKind::Comment),
            AgentWrite::MakeFunction { .. } => None,
        };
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
        if annotation_kind.is_some_and(|kind| self.agent_annotation_is_pending(image_id, kind, key))
        {
            self.agent.ready.push((
                env,
                AgentReply::Refused("an edit to this annotation is still being saved".to_owned()),
            ));
            return;
        }
        match write {
            AgentWrite::Rename { name: text, .. } | AgentWrite::Comment { text, .. } => {
                let kind = annotation_kind.expect("an annotation command");
                let before = if kind == ItemKind::Name {
                    self.shown_function_name(image_id, key, va)
                } else {
                    self.view.comment(image_id, va).unwrap_or_default().to_owned()
                };
                let annotation = PendingAnnotation {
                    tab,
                    kind,
                    key,
                    va,
                    text: text.trim().to_owned(),
                    origin,
                    before,
                    project,
                };
                let ticket = self.next_ticket();
                let job = annotation.job(ticket);
                self.agent.writes.insert(
                    ticket,
                    PendingWrite { env, seed: None, acked: None, annotation: Some(annotation) },
                );
                self.send_job(job);
            }
            AgentWrite::MakeFunction { .. } => {
                if let Some((ticket, rev)) =
                    self.write_user_function(project, image_id, va, true, &origin)
                {
                    self.agent.writes.insert(
                        ticket,
                        PendingWrite {
                            env,
                            seed: rev.map(|r| (image_id, r)),
                            acked: None,
                            annotation: None,
                        },
                    );
                } else {
                    self.agent.ready.push((
                        env,
                        AgentReply::Failed(
                            "the GUI could not write this: the tab is not ready".to_owned(),
                        ),
                    ));
                }
            }
        }
    }

    fn manual_annotation_is_pending(&self, image_id: u64, kind: ItemKind, key: u64) -> bool {
        let writes = match kind {
            ItemKind::Name => &self.unacked_renames,
            ItemKind::Comment => &self.unacked_comments,
            ItemKind::Seed => return false,
        };
        writes.iter().any(|w| w.image_id == image_id && w.rva == key)
    }

    fn agent_annotation_is_pending(&self, image_id: u64, kind: ItemKind, key: u64) -> bool {
        // A preceding manual edit already has the right order in the FIFO
        // writer and its optimistic owner has passed the normal check above.
        self.agent.writes.values().any(|w| {
            w.annotation
                .as_ref()
                .is_some_and(|a| a.tab.gui_id == image_id && a.kind == kind && a.key == key)
        })
    }

    /// Apply only a confirmed edit. A new tab or a newer local edit owns the
    /// view already; acknowledgement of the old transaction must not retake it.
    fn confirm_annotation(&mut self, a: PendingAnnotation) -> WriteChange {
        let image_id = a.tab.gui_id;
        if self.live_tab(a.tab).is_err() {
            // Same project still open: closing a tab does not drop its cached
            // annotations. Reload only the original file, never the active
            // project or a replacement tab. Reload replays newer local edits.
            if self.view.project_slot(&a.project).is_some() {
                self.send_job(Job::ReloadProjectOverlay { project: a.project });
            } else if is_scratch(image_id)
                && self.tab_open(image_id)
                && self
                    .sample_store_path(image_id)
                    .is_some_and(|p| crate::project_hub::same_path(&p, &a.project))
            {
                self.reload_sample_store(image_id);
            }
            return WriteChange::new(&a.before, &a.text);
        }
        if self.manual_annotation_is_pending(image_id, a.kind, a.key) {
            // The on-disk write still succeeded. Preserve its receipt without
            // projecting the old command onto a replacement or newer view.
            return WriteChange::new(&a.before, &a.text);
        }
        let (old, new) = match a.kind {
            ItemKind::Name => {
                let old = self.shown_function_name(image_id, a.key, a.va);
                self.set_rename_in_view(image_id, a.key, &a.text);
                let new = self.shown_function_name(image_id, a.key, a.va);
                (old, new)
            }
            ItemKind::Comment => {
                let old = self.view.comment(image_id, a.va).unwrap_or_default().to_owned();
                self.set_comment_in_view(image_id, a.va, &a.text);
                (old, a.text)
            }
            ItemKind::Seed => unreachable!("seeds settle separately"),
        };
        let change = WriteChange::new(&old, &new);
        self.note_edit(
            Edit { image_id, kind: a.kind, rva: a.key, addr: a.va, old, new },
            &a.origin,
        );
        change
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
            Ok(changed) => {
                let change = w.annotation.take().map(|a| self.confirm_annotation(a));
                AgentReply::Done { changed, change }
            }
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
