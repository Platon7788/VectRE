//! Полоса агента на экране (MCP-1, `lane`): тосты предложений с кнопками
//! «Перейти / Следовать / Скрыть» и просьб закрыть вкладку (очередь
//! `egui-toast`, [`super::lane_toasts`]), панель агентов (статус-строка →
//! «Агенты»: следовать, отменить всё агента), отметки листинга.

use std::time::Instant;

use egui::{Align2, CornerRadius, Frame, Margin, RichText, Stroke};
use egui_toast::ToastKind;
use vect_project::origin::{agent, label};
use vect_theme::Tokens;

use super::App;
use super::lane::{change_hint, color_of};
use super::lane_toasts::{LaneKey, Wanted};
use crate::i18n::Key;
use crate::listing_source::LaneMarks;

/// Действие пользователя в тосте или панели (данные кнопки тоста).
#[derive(Debug, Clone)]
pub(crate) enum LaneAction {
    Go(String, u64),
    Follow(String, u64),
    Dismiss(String, u64),
    SetFollow(String, bool),
    /// «Отменить всё агента» — агент и проект (MP-3: выбранный в меню
    /// кнопки при нескольких открытых).
    Undo(String, Option<std::path::PathBuf>),
    /// MCP-2: решение человека по просьбе закрыть вкладку.
    Close(u64, bool),
    /// MCP-2: перейти к элементу «Конфликтов».
    Goto(u64, u64),
}

impl App {
    /// Что полоса рисует в листинге вкладки на этот кадр.
    pub(in crate::app) fn lane_marks(&self, image_id: u64) -> LaneMarks {
        let lane = &self.agent.lane;
        let hints = lane
            .recent
            .get(&image_id)
            .map(|m| m.iter().map(|(a, c)| (*a, change_hint(c))).collect())
            .unwrap_or_default();
        LaneMarks {
            flashing: lane.flashing(image_id, Instant::now()),
            suggested: lane.suggested(image_id),
            hints,
            hints_version: lane.hints_version,
        }
    }

    /// Подпись «Агенты» статус-строки: за кем следует пользователь; `None`
    /// — хост не слушает и агентов не было.
    pub(in crate::app) fn agents_chip(&self) -> Option<String> {
        let loc = self.locale();
        match self.agent.lane.following.first() {
            Some(o) => Some(loc.t(Key::AgentsChipFollowing).replace("{agent}", label(o))),
            None => Some(loc.t(Key::AgentsChip).to_owned()),
        }
    }

    /// Тосты предложений и панель агентов (после тостов каркаса).
    pub(in crate::app) fn show_agent_lane(&mut self, ctx: &egui::Context, tokens: &Tokens) {
        if self.agent.lane.flashing_any(Instant::now()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        let mut actions = Vec::new();
        let wanted = self.lane_toasts_wanted();
        let locale = self.locale();
        let toasts = &mut self.agent.lane_toasts;
        toasts.sync(&wanted);
        let ev = toasts.show(ctx, locale);
        for (key, serial) in ev.gone {
            if let LaneKey::Suggest(origin) = key {
                self.agent.lane.toast_gone(&origin, serial);
            }
        }
        actions.extend(ev.action);
        if self.agent.lane.panel_open {
            self.agents_panel(ctx, tokens, &mut actions);
        }
        for a in actions {
            match a {
                LaneAction::Go(o, id) => self.accept_suggestion(&o, id),
                LaneAction::Follow(o, id) => self.follow_agent(&o, id),
                LaneAction::Dismiss(o, id) => self.agent.lane.drop_suggestion(&o, id),
                LaneAction::SetFollow(o, yes) => self.agent.lane.set_follow(&o, yes),
                LaneAction::Undo(o, project) => self.undo_agent(o, project, None),
                LaneAction::Close(ticket, yes) => self.decide_close_request(ticket, yes),
                LaneAction::Goto(image_id, addr) => self.goto_conflict(image_id, addr),
            }
        }
    }

    /// Тосты полосы на этот кадр: предложения агентов и (MCP-2) просьбы
    /// закрыть вкладку — до решения человека, без срока.
    fn lane_toasts_wanted(&self) -> Vec<Wanted> {
        let loc = self.locale();
        let mut out: Vec<Wanted> = self
            .agent
            .lane
            .toasts
            .iter()
            .map(|t| {
                let s = &t.suggestion;
                let (o, id) = (s.origin.clone(), s.image_id);
                Wanted {
                    key: LaneKey::Suggest(o.clone()),
                    serial: t.serial,
                    kind: ToastKind::Info,
                    text: loc
                        .t(Key::AgentSuggests)
                        .replace("{agent}", label(&s.origin))
                        .replace("{label}", &s.label),
                    actions: vec![
                        (loc.t(Key::AgentGo).to_owned(), LaneAction::Go(o.clone(), id)),
                        (loc.t(Key::AgentFollow).to_owned(), LaneAction::Follow(o.clone(), id)),
                        (loc.t(Key::AgentDismiss).to_owned(), LaneAction::Dismiss(o, id)),
                    ],
                    sticky: false,
                }
            })
            .collect();
        let pending = self
            .agent
            .mcp2
            .close_requests
            .iter()
            .filter(|r| r.state == vect_mcp::CloseState::Pending);
        out.extend(pending.map(|r| {
            let image = r
                .path
                .file_name()
                .map_or_else(|| r.path.display().to_string(), |n| n.to_string_lossy().into_owned());
            Wanted {
                key: LaneKey::Close(r.ticket),
                serial: 0,
                kind: ToastKind::Warning,
                text: loc
                    .t(Key::AgentAsksClose)
                    .replace("{agent}", label(&r.origin))
                    .replace("{image}", &image),
                actions: vec![
                    (loc.t(Key::AgentCloseYes).to_owned(), LaneAction::Close(r.ticket, true)),
                    (loc.t(Key::AgentCloseNo).to_owned(), LaneAction::Close(r.ticket, false)),
                ],
                sticky: true,
            }
        }));
        out
    }

    /// MCP-2: строки «Конфликтов» — элементы, которые за сеанс правили ≥ 2
    /// происхождения ([`super::conflicts`]).
    fn conflict_rows(&self) -> Vec<super::conflicts::ConflictRow> {
        self.conflicts()
            .into_iter()
            .map(|(image_id, kind, t)| super::conflicts::ConflictRow {
                image_id,
                image: self
                    .view
                    .images()
                    .iter()
                    .find(|i| i.image_id == image_id)
                    .map_or_else(String::new, |i| i.name.clone()),
                addr: t.addr,
                what: match kind {
                    vect_project::ItemKind::Name => Key::ConflictName,
                    vect_project::ItemKind::Comment => Key::ConflictComment,
                    vect_project::ItemKind::Seed => Key::ConflictSeed,
                },
                who: t.origins.iter().map(|o| label(o)).collect::<Vec<_>>().join(", "),
                last: t.last,
            })
            .collect()
    }

    fn agents_panel(&mut self, ctx: &egui::Context, tokens: &Tokens, out: &mut Vec<LaneAction>) {
        let loc = self.locale();
        let rows = self.conflict_rows();
        let journal = std::sync::Arc::clone(&self.agent.journal);
        let lane = &mut self.agent.lane;
        lane.conflicts.set(rows);
        let agents = lane.agents_seen.of(journal.revision(), || journal.snapshot().1).to_vec();
        let projects = self.view.project_paths();
        egui::Area::new(egui::Id::unique("vect_agents_panel"))
            .anchor(Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -34.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(tokens.surface.to_color32())
                    .stroke(Stroke::new(1.0, tokens.hair.to_color32()))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        // Таблица «Конфликтов» — шесть колонок: панель шире.
                        let wide = !lane.conflicts.is_empty();
                        ui.set_max_width(if wide { 640.0 } else { 380.0 });
                        if wide {
                            ui.set_min_width(640.0);
                        }
                        ui.label(RichText::new(loc.t(Key::AgentsPanelTitle)).strong());
                        ui.label(
                            RichText::new(loc.t(Key::AgentsPanelHint))
                                .size(11.0)
                                .color(tokens.muted.to_color32()),
                        );
                        ui.add_space(4.0);
                        if agents.is_empty() {
                            ui.label(
                                RichText::new(loc.t(Key::AgentsPanelNone))
                                    .color(tokens.ink_dim.to_color32()),
                            );
                        }
                        if !lane.conflicts.is_empty() {
                            ui.label(RichText::new(loc.t(Key::ConflictsTitle)).strong());
                            ui.label(
                                RichText::new(loc.t(Key::ConflictsHint))
                                    .size(11.0)
                                    .color(tokens.muted.to_color32()),
                            );
                            if let Some((image_id, addr)) =
                                super::conflicts::table(ui, &mut lane.conflicts, loc)
                            {
                                out.push(LaneAction::Goto(image_id, addr));
                            }
                            ui.add_space(6.0);
                        }
                        for a in &agents {
                            let origin = agent(&a.label);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("\u{25CF}").color(color_of(&origin)));
                                let mut follow = lane.follows(&origin);
                                if ui.checkbox(&mut follow, a.label.as_str()).changed() {
                                    out.push(LaneAction::SetFollow(origin.clone(), follow));
                                }
                                let calls = loc
                                    .t(Key::AgentsPanelCalls)
                                    .replace("{n}", &a.calls.to_string())
                                    .replace("{ago}", &crate::console_mcp::sessions::ago(a.last));
                                ui.label(
                                    RichText::new(calls).size(11.0).color(crate::theme::muted()),
                                );
                                if let Some(project) =
                                    crate::console_mcp::sessions::undo_all_button(
                                        ui, &projects, loc,
                                    )
                                {
                                    out.push(LaneAction::Undo(origin.clone(), project));
                                }
                            });
                        }
                    });
            });
    }
}
