//! MCP-2 (дизайн 2026-10-05 §4.4, §5.3): просьбы агентов закрыть вкладку
//! (решает только человек: «Закрыть» / «Нет» в тосте; вкладку, которую
//! человек закрыл сам, просьба считает одобренной; без ответа — истекает за
//! [`CLOSE_TTL`]), пауза автоанализа агентом (через шлюз записей),
//! «Конфликты» — элементы, которые за сеанс правили ≥ 2 происхождения, и
//! то, что публикуется агентам о ходе анализа вкладки и её знаниях.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use vect_mcp::{
    AgentReply, CLOSE_TTL, CloseRequest, CloseState, Knowledge, KnownItem, TabAnalysis, TabRef,
};
use vect_project::ItemKind;
use vect_project::origin::HUMAN;

use super::{App, WRITES_PAUSED};
use crate::mcp_host::Envelope;
use crate::settings::model::WritePolicy;

/// Решённая просьба держится столько после решения, чтобы `close_status`
/// её увидел.
const DECIDED_KEEP: std::time::Duration = CLOSE_TTL;

/// Элемент, который правили за сеанс: кто и где.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Touched {
    pub(crate) addr: u64,
    /// Происхождения по порядку первой правки, без повторов.
    pub(crate) origins: Vec<String>,
    /// Последнее значение.
    pub(crate) last: String,
}

impl Touched {
    /// Конфликт: правили ≥ 2 происхождения.
    pub(crate) fn conflicted(&self) -> bool {
        self.origins.len() >= 2
    }
}

/// Состояние MCP-2 стороны `App`.
#[derive(Default)]
pub(crate) struct Mcp2Side {
    pub(crate) close_requests: Vec<CloseRequest>,
    /// Когда решена просьба (билет → момент): решённые уходят через
    /// [`DECIDED_KEEP`].
    decided: HashMap<u64, Instant>,
    /// Когда попросили (монотонно, для срока).
    asked: HashMap<u64, Instant>,
    next_ticket: u64,
    /// Правки за сеанс: `(образ, вид, ключ)` → кто и где.
    pub(crate) touched: HashMap<(u64, ItemKind, u64), Touched>,
    /// Прогрев сигнатур вкладки: сделано / всего.
    pub(crate) warm: HashMap<u64, (usize, usize)>,
    /// Список функций вкладки восстановлен из индекса проекта.
    pub(crate) index_restored: HashMap<u64, bool>,
    /// Растёт на каждую смену владельцев (знания вкладок пересобираются).
    pub(crate) owners_gen: u64,
    /// Опубликованные знания: вкладка → ключ версии.
    pub(crate) knowledge_key: HashMap<u64, (u64, u64, u64)>,
}

impl App {
    /// `close_request`: просьба ложится в тост человеку; ответ — билет.
    pub(super) fn agent_close_request(&mut self, env: Envelope, tab: TabRef, origin: &str) {
        if let Err(why) = self.live_tab(tab) {
            self.agent.ready.push((env, AgentReply::Gone(why)));
            return;
        }
        let path = self.agent_key_of(tab.gui_id).unwrap_or_default();
        let m = &mut self.agent.mcp2;
        // Одна ждущая просьба на агента и вкладку: повтор — тот же билет.
        if let Some(r) = m.close_requests.iter().find(|r| {
            r.gui_id == tab.gui_id && r.origin == origin && r.state == CloseState::Pending
        }) {
            let ticket = r.ticket;
            self.agent.ready.push((env, AgentReply::Ticket { ticket }));
            return;
        }
        m.next_ticket += 1;
        let ticket = m.next_ticket;
        m.close_requests.push(CloseRequest {
            ticket,
            origin: origin.to_owned(),
            gui_id: tab.gui_id,
            path,
            state: CloseState::Pending,
            asked: SystemTime::now(),
        });
        m.asked.insert(ticket, Instant::now());
        self.agent.attention = true;
        (self.agent.wake)();
        self.agent.ready.push((env, AgentReply::Ticket { ticket }));
    }

    /// `analysis_control`: пауза / продолжение автоанализа вкладки через
    /// шлюз записей агента (на паузе записей — отказ).
    pub(super) fn agent_analysis(
        &mut self,
        env: Envelope,
        tab: TabRef,
        pause: bool,
        policy: WritePolicy,
    ) {
        if policy == WritePolicy::Paused {
            env.reply(AgentReply::Refused(WRITES_PAUSED.to_owned()));
            return;
        }
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => {
                self.agent.ready.push((env, AgentReply::Gone(why)));
                return;
            }
        };
        let was = self.autoanalyze.get(&id).is_some_and(|s| s.paused);
        let changed = was != pause && (pause || self.autoanalyze.contains_key(&id));
        if changed {
            self.set_autoanalyze_paused(id, pause);
        }
        self.agent.ready.push((env, AgentReply::Done { changed, change: None }));
    }

    /// Решение человека в тосте просьбы: «Закрыть» — путь крестика вкладки
    /// (несохранённое — его подтверждение); «Нет» — отказ.
    pub(in crate::app) fn decide_close_request(&mut self, ticket: u64, approve: bool) {
        let Some(r) = self.agent.mcp2.close_requests.iter_mut().find(|r| r.ticket == ticket) else {
            return;
        };
        if r.state != CloseState::Pending {
            return;
        }
        let gui_id = r.gui_id;
        if approve {
            // Вкладка уйдёт — просьба станет `approved` в такте
            // ([`Self::tick_close_requests`]); отмена подтверждения
            // несохранённого оставляет её ждать.
            if self.dirty_tabs.contains(&gui_id) {
                self.confirm.open(crate::confirm::ConfirmKind::CloseTabDirty { image_id: gui_id });
            } else {
                self.close_sample_tab(gui_id);
            }
        } else {
            r.state = CloseState::Declined;
            self.agent.mcp2.decided.insert(ticket, Instant::now());
        }
    }

    /// Такт просьб: вкладку закрыли — `approved`; срок вышел — `expired`;
    /// решённые давно — из списка.
    pub(in crate::app) fn tick_close_requests(&mut self) {
        let now = Instant::now();
        let open: Vec<u64> = self.view.images().iter().map(|i| i.image_id).collect();
        let m = &mut self.agent.mcp2;
        for r in &mut m.close_requests {
            if r.state != CloseState::Pending {
                continue;
            }
            let asked = m.asked.get(&r.ticket).copied().unwrap_or(now);
            r.state = if !open.contains(&r.gui_id) {
                CloseState::Approved
            } else if now.duration_since(asked) >= CLOSE_TTL {
                CloseState::Expired
            } else {
                continue;
            };
            m.decided.insert(r.ticket, now);
        }
        let decided = &m.decided;
        m.close_requests.retain(|r| {
            decided.get(&r.ticket).is_none_or(|at| now.duration_since(*at) < DECIDED_KEEP)
        });
    }

    /// Правка `origin` элемента `item` по адресу `addr` (для «Конфликтов»).
    pub(in crate::app) fn note_touched(
        &mut self,
        item: (u64, ItemKind, u64),
        addr: u64,
        origin: &str,
        value: &str,
    ) {
        let t = self.agent.mcp2.touched.entry(item).or_insert_with(|| Touched {
            addr,
            origins: Vec::new(),
            last: String::new(),
        });
        if !t.origins.iter().any(|o| o == origin) {
            t.origins.push(origin.to_owned());
        }
        value.clone_into(&mut t.last);
        self.agent.mcp2.owners_gen += 1;
    }

    /// «Перейти» в «Конфликтах»: вкладка текущая, листинг на адрес (это
    /// переход человека — как Ctrl+G).
    pub(in crate::app) fn goto_conflict(&mut self, image_id: u64, addr: u64) {
        if !self.tab_open(image_id) {
            return;
        }
        if self.view.current_tab() != Some(image_id) {
            self.activate_sample(image_id);
        }
        if let Some(rva) = self.view.function_row_for_addr(addr).map(|r| r.rva) {
            let _ = self.view.select_function(rva);
        }
        self.view.select_listing(addr);
        self.listing_goto(addr);
    }

    /// Конфликты сеанса: образ, вид, адрес, кто правил, последнее значение.
    pub(in crate::app) fn conflicts(&self) -> Vec<(u64, ItemKind, Touched)> {
        let mut out: Vec<(u64, ItemKind, Touched)> = self
            .agent
            .mcp2
            .touched
            .iter()
            .filter(|(_, t)| t.conflicted())
            .map(|((img, kind, _), t)| (*img, *kind, t.clone()))
            .collect();
        out.sort_by_key(|(img, _, t)| (*img, t.addr));
        out
    }

    /// Ход анализа вкладки для агента.
    pub(in crate::app) fn tab_analysis(&self, image_id: u64) -> TabAnalysis {
        let state = self.autoanalyze.get(&image_id);
        TabAnalysis {
            running: self.aa_active(image_id),
            paused: state.is_some_and(|s| s.paused),
            done: state.map_or(0, |s| s.done),
            total: state.map_or(0, |s| s.total),
            warm: self.agent.mcp2.warm.get(&image_id).copied(),
            index_restored: self.agent.mcp2.index_restored.get(&image_id).copied(),
        }
    }

    /// Знания вкладки проекта с происхождением (имена overlay и
    /// комментарии, по VA).
    pub(in crate::app) fn tab_knowledge(&self, image_id: u64) -> Knowledge {
        let base = self.view.images().iter().find(|i| i.image_id == image_id).map_or(0, |i| i.base);
        let dump = self.agent.tabs.get(&image_id).is_some_and(|t| t.image.is_dump());
        let owner = |kind: ItemKind, key: u64| {
            self.agent
                .owners
                .get(&(image_id, kind, key))
                .cloned()
                .unwrap_or_else(|| HUMAN.to_owned())
        };
        let names: BTreeMap<u64, String> = self.view.overlay_of_image(image_id);
        let names = names
            .into_iter()
            .filter(|(_, n)| !n.is_empty())
            .map(|(key, text)| KnownItem {
                addr: if dump { key } else { vect_project::annotation_va(key, base) },
                origin: owner(ItemKind::Name, key),
                text,
                at_ms: None,
            })
            .collect();
        let comments = self
            .view
            .comments_map(image_id)
            .map(|m| {
                m.iter()
                    .map(|(&va, text)| {
                        let key = if dump { va } else { va.wrapping_sub(base) };
                        KnownItem {
                            addr: va,
                            origin: owner(ItemKind::Comment, key),
                            text: text.clone(),
                            at_ms: None,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Knowledge { names, comments }
    }

    /// Опубликовать знания вкладок проекта, чей ключ версии сменился.
    pub(in crate::app) fn publish_knowledge(
        &mut self,
        bridge: &crate::mcp_host::Bridge,
        tabs: &[(u64, u64)],
    ) {
        let comments = self.view.comments_version();
        let owners = self.agent.mcp2.owners_gen;
        for &(gui_id, names_version) in tabs {
            let key = (names_version, comments, owners);
            if self.agent.mcp2.knowledge_key.get(&gui_id) != Some(&key) {
                let k = Arc::new(self.tab_knowledge(gui_id));
                bridge.ctx.set_knowledge(gui_id, k);
                self.agent.mcp2.knowledge_key.insert(gui_id, key);
            }
        }
        let keep: Vec<u64> = tabs.iter().map(|(id, _)| *id).collect();
        self.agent.mcp2.knowledge_key.retain(|id, _| keep.contains(id));
        bridge.ctx.retain_knowledge(|id| keep.contains(&id));
    }
}
