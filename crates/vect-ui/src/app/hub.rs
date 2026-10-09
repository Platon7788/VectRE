//! Хаб проектов: показ, шаги, ответы писателя, последствия для вкладок.

use std::path::Path;

use egui::Ui;
use egui_modal::{ButtonKind, Modal};

use super::{App, agent};
use crate::i18n::Key;
use crate::nav::NavItem;
use crate::project_hub::{self, ConfirmOutcome, ExecNext, HubEnv, HubRequest};
use crate::view::ImageTab;
use crate::worker::{Job, Msg, ProjectFileOp};

impl App {
    /// «Проект» — `egui_modal::Modal` с хабом [`project_hub`]: Отмена /
    /// Принять в футере крейта, Esc и крестик в заголовке — Отмена (с
    /// подтверждением, если есть отложенные правки), Enter — Принять; клик
    /// по подложке хаб не закрывает. Пока план исполняется, карточка
    /// «занята» (крейт гасит кнопки, крестик, Esc и Enter).
    ///
    /// UIFIX-1, что именно отменяет Отмена / крестик / Esc: план хаба
    /// ([`project_hub::ProjectModalState::pending`]) — всё, что ещё не
    /// исполнено (создание, переименование, удаление проектов, добавление,
    /// перенос, удаление семплов): он забывается, файлы не трогаются.
    /// Не отменяется то, что хаб делает сразу и что откатывать нечем:
    /// «Закрыть проект рабочей области» (файлы не меняются), проект,
    /// добавленный в список через «Открыть…» (только список недавних),
    /// хэши свободных семплов, которые прочитала проба, и шаги уже
    /// принятого плана — их записал писатель `.vectre`, крестик во время
    /// исполнения выключен, а после ошибки хаб открыт с её текстом.
    ///
    /// Открыт ли хаб, решает `project_open`, а не флаг модалки: «Принять»
    /// с планом не закрывает карточку до конца исполнения, «Отмена» с
    /// планом — до подтверждения.
    pub(super) fn show_project(&mut self, ui: &mut Ui, tokens: &vect_theme::Tokens) {
        if !self.project_open {
            return;
        }
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut open = true;
        let mut req = HubRequest::None;
        // Enter, пока курсор в поле (фильтр, имя проекта), принадлежит
        // полю, а не «Принять»: та — только кликом.
        let typing = ctx.egui_wants_keyboard_input();
        let busy = self.project_modal.is_busy();
        let pending = self.project_modal.pending();
        let mut accepted = false;
        let out = Modal::new("vect_project_hub_v1")
            .theme(crate::theme::modal_theme())
            .title(locale.t(Key::ProjectTitle))
            .width(project_hub::WIDTH)
            .max_width(project_hub::WIDTH)
            .close_on_backdrop(false)
            .close_button(true)
            .busy(busy)
            .open(&mut open)
            .show(&ctx, |ui, m| {
                let env = HubEnv {
                    settings: &self.settings,
                    view: &self.view,
                    unlocked: &self.analysis_unlocked,
                };
                req = project_hub::show(ui, tokens, locale, &env, &mut self.project_modal);
                m.footer(
                    ui,
                    |ui, s| {
                        let _ =
                            s.button(ui, locale.t(Key::HubCancel), ButtonKind::Default).cancel();
                    },
                    |ui, s| {
                        let label = if pending == 0 {
                            locale.t(Key::HubAccept).to_owned()
                        } else {
                            locale.t(Key::HubAcceptN).replace("{n}", &pending.to_string())
                        };
                        let accept = s.button(ui, label, ButtonKind::Primary);
                        if typing {
                            accepted = accept.plain().clicked();
                        } else {
                            let _ = accept.primary();
                        }
                    },
                );
            });
        // UI-X-1: списки образов, которых хаб ещё не знает, читает писатель
        // проекта — не UI-поток на каждом кадре.
        for project in self.project_modal.take_peek_wanted() {
            self.send_job(Job::PeekProjectImages { project });
        }
        if out.clicked_primary || accepted {
            req = HubRequest::Accept(self.project_modal.focus());
        } else if !open && !busy && self.project_modal.request_cancel() {
            self.close_hub();
            return;
        }
        match req {
            HubRequest::None => {}
            HubRequest::Accept(focus) => self.hub_accept(focus),
            HubRequest::RememberProject(path) => {
                self.settings.remember_project(&path);
                self.save_settings();
            }
            HubRequest::CloseWorkspaceProject => self.close_workspace_project(),
        }
        if let Some(outcome) = project_hub::show_confirm(&ctx, &mut self.project_modal, locale) {
            match outcome {
                ConfirmOutcome::Apply(focus) => self.hub_start(focus),
                ConfirmOutcome::Discard => self.close_hub(),
            }
        }
        self.drive_hub();
    }

    fn close_hub(&mut self) {
        self.project_open = false;
        self.project_modal.on_closed();
    }

    /// Закрыть проект рабочей области (файлы не меняются).
    fn close_workspace_project(&mut self) {
        self.forget_project_state();
        self.view.close_project();
        self.project_watcher = None;
        self.invalidate_search();
    }

    /// «Принять»: разрушительный план — сначала подтверждение.
    fn hub_accept(&mut self, focus: Option<project_hub::Focus>) {
        if self.project_modal.is_busy() {
            return;
        }
        let current = self.view.project_path().map(Path::to_path_buf);
        if let Some(focus) = self.project_modal.request_accept(current.as_deref(), focus) {
            self.hub_start(focus);
        }
    }

    /// Исполнить план; пустой — сразу открыть выбранное и закрыть хаб.
    fn hub_start(&mut self, focus: Option<project_hub::Focus>) {
        let current = self.view.project_path().map(Path::to_path_buf);
        if !self.project_modal.start(current.as_deref(), focus.clone()) {
            self.close_hub();
            self.open_hub_focus(focus);
        }
    }

    /// Шаги плана хаба: по одному действию писателю `.vectre`, каждое со
    /// своей меткой; ответ с этой меткой разбирает [`Self::on_hub_reply`].
    pub(super) fn drive_hub(&mut self) {
        loop {
            match self.project_modal.exec_next() {
                None | Some(ExecNext::Wait) => return,
                Some(ExecNext::Effects(effects)) => self.apply_hub_effects(effects),
                Some(ExecNext::Send { tag, action }) => {
                    self.send_hub_action(tag, action);
                    return;
                }
                Some(ExecNext::Done { focus, errors }) => {
                    self.invalidate_search();
                    // С ошибками хаб остаётся открытым: они в его строке
                    // состояния, дерево перечитано с диска.
                    if errors.is_empty() {
                        self.close_hub();
                        self.open_hub_focus(focus);
                    }
                    return;
                }
            }
        }
    }

    /// Действие шага — писателю с меткой шага вместо эпохи вкладки:
    /// писатель вернёт её с ответом (см. `project_hub::exec`).
    fn send_hub_action(&mut self, tag: u64, action: project_hub::Action) {
        let job = match action {
            project_hub::Action::File(op) => {
                if let ProjectFileOp::Delete { path, .. } = &op
                    && self.view.project_path().is_some_and(|c| project_hub::same_path(c, path))
                {
                    // Файл уходит — сохранять индекс некуда; образы проекта
                    // забываются до удаления, чтобы писатель его не держал.
                    self.dirty_tabs.clear();
                    self.close_workspace_project();
                }
                Job::ProjectFile { op }
            }
            project_hub::Action::Add { project, path } => Job::AddImage { project, path },
            project_hub::Action::Remove { project, image_id } => {
                Job::RemoveImage { project, image_id }
            }
            project_hub::Action::Move { from, image_id, to } => {
                Job::MoveImage { from, image_id, to }
            }
        };
        self.worker.send_tagged(tag, job);
    }

    /// Ответ воркера с его меткой: метка шага хаба — [`Self::on_hub_reply`],
    /// остальное — обычный разбор.
    pub(super) fn handle_tagged(&mut self, epoch: u64, msg: Msg) {
        if project_hub::is_hub_tag(epoch) {
            self.on_hub_reply(epoch, msg);
        } else if agent::is_agent_tag(epoch) {
            self.on_agent_reply(epoch, msg);
        } else {
            self.handle_msg(msg);
        }
    }

    /// Итог задания шага хаба — по метке, без догадок: успех / ошибка
    /// именно этого шага. Ошибка — в строку состояния хаба, не тостом.
    fn on_hub_reply(&mut self, tag: u64, msg: Msg) {
        let outcome: Result<(), &str> = match &msg {
            Msg::ProjectFileDone { result, .. } => {
                result.as_ref().map(|_| ()).map_err(String::as_str)
            }
            Msg::AddedImage { .. } | Msg::RemovedImage { .. } | Msg::MovedImage { .. } => Ok(()),
            Msg::OpenFailed { err } => Err(err.as_str()),
            // Ход задания (Progress), тост паники — как у любого задания.
            _ => {
                self.handle_msg(msg);
                return;
            }
        };
        let claim = self.project_modal.exec_reply(tag, outcome);
        match msg {
            Msg::ProjectFileDone { op, result, released } => {
                if result.is_ok() {
                    self.on_project_file_done(op, result, released);
                }
            }
            Msg::AddedImage { .. } | Msg::OpenFailed { .. } => {
                self.analysis.finish();
                self.project_modal.forget_peeks();
            }
            Msg::MovedImage { from, image_id, .. } => {
                self.analysis.finish();
                self.after_move(&from, image_id);
            }
            Msg::RemovedImage { image_id } => {
                self.analysis.finish();
                // Id образа — нумерация *его* проекта: вкладку закрываем,
                // только если это проект рабочей области.
                let here = claim.as_ref().is_some_and(|c| match &c.action {
                    project_hub::Action::Remove { project, .. } => self
                        .view
                        .project_path()
                        .is_some_and(|cur| project_hub::same_path(cur, project)),
                    _ => false,
                });
                if here {
                    self.drop_removed_image(image_id);
                } else {
                    self.project_modal.forget_peeks();
                }
            }
            _ => {}
        }
        match claim {
            Some(claim) => self.apply_hub_effects(claim.effects),
            None => tracing::debug!(tag, "stale hub step reply ignored"),
        }
    }

    /// Образ `image_id` ушёл из проекта `from` в другой (RV-D 14): вкладку
    /// закрываем, только если `from` — проект рабочей области (id — его
    /// нумерация); просмотры хаба устарели в любом случае.
    pub(super) fn after_move(&mut self, from: &Path, image_id: u64) {
        if self.view.project_path().is_some_and(|cur| project_hub::same_path(cur, from)) {
            self.drop_removed_image(image_id);
        }
        self.project_modal.forget_peeks();
    }

    fn apply_hub_effects(&mut self, effects: Vec<project_hub::Effect>) {
        for effect in self.project_modal.apply_effects(effects) {
            match effect {
                project_hub::Effect::RememberRecent(path) => self.settings.remember_project(&path),
                project_hub::Effect::ForgetRecent(path) => self
                    .settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &path)),
                project_hub::Effect::FreeAdd(_) | project_hub::Effect::FreeRemove(_) => {}
            }
            self.save_settings();
        }
    }

    /// Открыть выбранное в хабе после «Принять».
    fn open_hub_focus(&mut self, focus: Option<project_hub::Focus>) {
        let Some(focus) = focus else {
            return;
        };
        let current = self.view.project_path().map(Path::to_path_buf);
        let is_current =
            |p: &Path| current.as_deref().is_some_and(|c| project_hub::same_path(c, p));
        match focus {
            project_hub::Focus::Project(path) => {
                if !is_current(&path) {
                    self.nav.selected = NavItem::Workspace;
                    self.queue_open(path);
                }
            }
            project_hub::Focus::Sample { project, image_id } => {
                self.nav.selected = NavItem::Workspace;
                if is_current(&project) {
                    self.open_project_sample(image_id);
                } else {
                    self.pending_hub_sample = Some(image_id);
                    self.queue_open(project);
                }
            }
            project_hub::Focus::Free(path) => {
                self.nav.selected = NavItem::Workspace;
                self.queue_open(path);
            }
        }
    }

    /// UI-V-1 / UI-X-2: образ ушёл из проекта рабочей области — вкладка,
    /// все кэши и проектные аннотации (overlay, комментарии) вместе с ним.
    pub(super) fn drop_removed_image(&mut self, image_id: u64) {
        self.preserve_listing_editors(image_id);
        self.view.remove_image_tab(image_id);
        self.view.drop_image_annotations(image_id);
        self.forget_image(image_id);
        self.project_modal.forget_peeks();
        self.invalidate_search();
    }

    /// Итог файловой операции над `.vectre` (создание, переименование,
    /// удаление) — выполнена писателем проекта, не UI-потоком.
    pub(super) fn on_project_file_done(
        &mut self,
        op: ProjectFileOp,
        result: Result<(), String>,
        released: Vec<ImageTab>,
    ) {
        if let Err(err) = result {
            self.toasts.push_error(err);
            return;
        }
        match op {
            ProjectFileOp::Create(path) => {
                self.settings.remember_project(&path);
                self.project_modal.forget_peeks();
                self.save_settings();
            }
            ProjectFileOp::Rename { from, to } => {
                self.settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &from));
                self.settings.remember_project(&to);
                self.project_modal.forget_peeks();
                if self.view.project_path().is_some_and(|c| project_hub::same_path(c, &from)) {
                    self.view.set_project_path_only(to.clone());
                    // Live-watcher переезжает на новый файл.
                    self.project_watcher = None;
                    self.spawn_project_watcher(to);
                }
                self.save_settings();
            }
            ProjectFileOp::Delete { path, .. } => {
                // RV-H 11: семплы файла, прочитанные писателем перед
                // удалением, — в свободные (вдобавок к тем, что знал план).
                self.project_modal.release_samples(&released);
                self.settings
                    .application
                    .recent_projects
                    .retain(|p| !project_hub::same_path(Path::new(p), &path));
                self.project_modal.forget_peeks();
                self.save_settings();
            }
        }
    }
}
