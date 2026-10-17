//! Полоса агента на экране (MCP-1, `lane`): тосты предложений с кнопками
//! «Перейти / Следовать / Скрыть», панель агентов (статус-строка →
//! «Агенты»: следовать, отменить всё агента), отметки листинга.

use std::time::Instant;

use egui::{Align2, CornerRadius, Frame, Margin, RichText, Stroke};
use vect_project::origin::{agent, label};
use vect_theme::Tokens;

use super::App;
use super::lane::{change_hint, color_of};
use crate::i18n::Key;
use crate::listing_source::LaneMarks;

/// Действие пользователя в тосте или панели.
enum LaneAction {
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
        let now = Instant::now();
        if self.agent.lane.expire(now) {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        let mut actions = Vec::new();
        self.agent_toasts(ctx, tokens, &mut actions);
        self.close_request_toasts(ctx, tokens, &mut actions);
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

    fn agent_toasts(&self, ctx: &egui::Context, tokens: &Tokens, out: &mut Vec<LaneAction>) {
        let toasts = &self.agent.lane.toasts;
        if toasts.is_empty() {
            return;
        }
        let loc = self.locale();
        egui::Area::new(egui::Id::unique("vect_agent_toasts"))
            .anchor(Align2::RIGHT_TOP, egui::vec2(-16.0, 64.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                for t in toasts {
                    let s = &t.suggestion;
                    let color = color_of(&s.origin);
                    Frame::new()
                        .fill(tokens.surface.to_color32())
                        .stroke(Stroke::new(1.0, color))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            let text = loc
                                .t(Key::AgentSuggests)
                                .replace("{agent}", label(&s.origin))
                                .replace("{label}", &s.label);
                            ui.label(RichText::new(text).size(12.5).color(tokens.ink.to_color32()));
                            ui.horizontal(|ui| {
                                if ui.button(loc.t(Key::AgentGo)).clicked() {
                                    out.push(LaneAction::Go(s.origin.clone(), s.image_id));
                                }
                                if ui.button(loc.t(Key::AgentFollow)).clicked() {
                                    out.push(LaneAction::Follow(s.origin.clone(), s.image_id));
                                }
                                if ui.small_button(loc.t(Key::AgentDismiss)).clicked() {
                                    out.push(LaneAction::Dismiss(s.origin.clone(), s.image_id));
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });
    }

    /// MCP-2: просьбы агентов закрыть вкладку — тосты до решения человека
    /// (не модальные: кнопки «Закрыть» / «Нет»).
    fn close_request_toasts(
        &self,
        ctx: &egui::Context,
        tokens: &Tokens,
        out: &mut Vec<LaneAction>,
    ) {
        let pending: Vec<&vect_mcp::CloseRequest> = self
            .agent
            .mcp2
            .close_requests
            .iter()
            .filter(|r| r.state == vect_mcp::CloseState::Pending)
            .collect();
        if pending.is_empty() {
            return;
        }
        let loc = self.locale();
        egui::Area::new(egui::Id::unique("vect_agent_close_requests"))
            .anchor(Align2::RIGHT_TOP, egui::vec2(-16.0, 200.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                for r in pending {
                    let image = r.path.file_name().map_or_else(
                        || r.path.display().to_string(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                    Frame::new()
                        .fill(tokens.surface.to_color32())
                        .stroke(Stroke::new(1.0, color_of(&r.origin)))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            let text = loc
                                .t(Key::AgentAsksClose)
                                .replace("{agent}", label(&r.origin))
                                .replace("{image}", &image);
                            ui.label(RichText::new(text).size(12.5).color(tokens.ink.to_color32()));
                            ui.horizontal(|ui| {
                                if ui.button(loc.t(Key::AgentCloseYes)).clicked() {
                                    out.push(LaneAction::Close(r.ticket, true));
                                }
                                if ui.button(loc.t(Key::AgentCloseNo)).clicked() {
                                    out.push(LaneAction::Close(r.ticket, false));
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });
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
