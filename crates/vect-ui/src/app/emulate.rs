//! A single explicit guest call, on the immutable PE the user has open.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};

use egui_modal::Modal;
use rdex::facts::probe_from_flag;
use vect_image::Image;
use vect_image::emulate::budget::{LimitResource, RequestedLimits, ValidatedLimits};
use vect_image::emulate::{
    Convention, DEFAULT_STEPS, DumpRun, MAX_ARGUMENTS, MAX_STEPS, Outcome, Refusal, Request,
    format_argument, parse_argument, run_dump_with_limits, run_image_with_limits,
};
use vect_mcp::EmulationProposal;

use super::App;
use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;

mod explain;
mod mcp;
#[cfg(test)]
mod tests;
mod view;

use explain::{OBJECT_BYTES, Retry};
use view::{RunView, ViewAction};

const MODAL: &str = "vect_emulate_function";
const MAX_INPUT_BYTES: usize = 132 * 1024;
/// Окон результатов сразу, не больше: старейшее уходит.
const MAX_VIEWS: usize = 6;

#[derive(Clone)]
struct Target {
    id: u64,
    entry: u64,
    image: Arc<Image>,
    label: String,
    /// Дамп: остановиться на импорте без модели, а не исполнять код, на
    /// который указывал его слот при снятии (`DumpRun::stop_at_unmodelled`).
    /// Едет с целью в прогон и повтор.
    stop_at_unmodelled: bool,
}

struct Dialog {
    target: Target,
    abi: Convention,
    steps: u64,
    arguments: String,
    invalid: Option<String>,
    result: Option<Completion>,
    proposal: Option<(u64, Arc<EmulationProposal>)>,
    budget: RequestedLimits,
}

enum Completion {
    Answer(Result<Outcome, Refusal>),
    CredentialRevoked,
    WorkerFailed,
}

struct Job {
    target: Target,
    cancel: Arc<AtomicBool>,
    rx: Receiver<Completion>,
    proposal: Option<Arc<EmulationProposal>>,
    /// Исполняемый запрос и бюджет — окну результата для повтора.
    request: Request,
    limits: ValidatedLimits,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Emulation {
    dialog: Option<Dialog>,
    inflight: Option<Job>,
    pending: Option<mcp::Pending>,
    /// Окна результатов, старейшее первым.
    views: Vec<RunView>,
    next_view: u64,
}

impl App {
    fn emulation_target(&self, image_id: u64, entry: u64) -> Option<Target> {
        use vect_perf::recorded_path::shown_path;
        let image = self.emulation_image(image_id, entry)?.clone();
        let tab = self.view.images().iter().find(|tab| tab.image_id == image_id)?;
        let path = shown_path(&tab.path);
        let label = match self.view.project_of_tab(image_id) {
            Some(project) => format!("{path} · {}", shown_path(project)),
            None => path,
        };
        Some(Target { id: image_id, entry, image, label, stop_at_unmodelled: false })
    }

    fn emulation_image(&self, image_id: u64, entry: u64) -> Option<&Arc<Image>> {
        let tab = self.view.images().iter().find(|tab| tab.image_id == image_id)?;
        // PE — функция одна; минидамп и папка дампа — в процессе дампа. У
        // сырого региона процесса нет.
        if tab.kind == vect_project::ImageKind::Region {
            return None;
        }
        let image = self.slot_images.get(&image_id)?;
        let runs = image.pe().is_some() || image.is_dump() && !image.is_region();
        if !runs || !image.is_executable(entry) {
            return None;
        }
        Some(image)
    }

    pub(super) fn can_open_emulation(&self, image_id: u64, entry: u64) -> bool {
        self.emulation.inflight.is_none() && self.emulation_image(image_id, entry).is_some()
    }

    pub(crate) fn open_emulation(&mut self, image_id: u64, entry: u64) -> bool {
        if self.emulation.inflight.is_some() {
            return false;
        }
        let Some(target) = self.emulation_target(image_id, entry) else { return false };
        self.emulation.close_dialog();
        let abi = abi_default(&target);
        self.emulation.dialog = Some(Dialog {
            target,
            abi,
            steps: DEFAULT_STEPS,
            arguments: String::new(),
            invalid: None,
            result: None,
            proposal: None,
            budget: RequestedLimits::default(),
        });
        true
    }

    pub(super) fn show_emulation(&mut self, ctx: &egui::Context) {
        self.poll_emulation();
        let loc = self.locale();
        self.emulation.show(ctx, loc);
        self.show_emulation_views(ctx, loc);
    }

    /// Окна результатов и то, что они попросили.
    fn show_emulation_views(&mut self, ctx: &egui::Context, loc: Locale) {
        let mut asked = Vec::new();
        let currents: Vec<bool> = self
            .emulation
            .views
            .iter()
            .map(|view| {
                let t = &view.target;
                self.emulation_image(t.id, t.entry)
                    .is_some_and(|image| Arc::ptr_eq(image, &t.image))
            })
            .collect();
        for (view, current) in self.emulation.views.iter_mut().zip(currents) {
            if let Some(action) = view.show(ctx, loc, current) {
                asked.push((view.id, action, current));
            }
        }
        self.emulation.views.retain(|view| view.open);
        for (id, action, current) in asked {
            match action {
                ViewAction::Jump(va) if current => {
                    let Some(tab) =
                        self.emulation.views.iter().find(|v| v.id == id).map(|v| v.target.id)
                    else {
                        continue;
                    };
                    if self.view.current_tab() != Some(tab) {
                        let _ = self.view.select_tab(tab);
                    }
                    self.jump_to_va(va);
                }
                ViewAction::Jump(_) => {}
                ViewAction::Retry(retry) => {
                    if self.emulation.inflight.is_some() {
                        continue;
                    }
                    let Some(view) = self.emulation.views.iter().find(|v| v.id == id) else {
                        continue;
                    };
                    let t = &view.target;
                    let current = self
                        .emulation_image(t.id, t.entry)
                        .is_some_and(|image| Arc::ptr_eq(image, &t.image));
                    if current {
                        let dialog = retry_dialog(view, retry);
                        self.emulation.close_dialog();
                        self.emulation.dialog = Some(dialog);
                    }
                }
                ViewAction::Copied => self.toasts.push_info(loc.t(Key::EmuReportCopied).to_owned()),
            }
        }
    }

    pub(super) fn poll_emulation(&mut self) {
        if self.emulation.pending.as_ref().is_some_and(|pending| {
            let t = &pending.target;
            self.image_epoch.get(&t.id).copied() != Some(pending.epoch)
                || !self
                    .emulation_image(t.id, t.entry)
                    .is_some_and(|img| Arc::ptr_eq(img, &t.image))
                || !pending.proposal.is_pending()
        }) {
            self.emulation.expire_pending();
        }
        if let Some(dialog) = &self.emulation.dialog {
            let target = &dialog.target;
            let current = self
                .emulation_image(target.id, target.entry)
                .is_some_and(|image| Arc::ptr_eq(image, &target.image));
            let epoch_changed = dialog
                .proposal
                .as_ref()
                .is_some_and(|(epoch, _)| self.image_epoch.get(&target.id) != Some(epoch));
            if !current || epoch_changed {
                if let Some((_, proposal)) = &dialog.proposal {
                    proposal.expire();
                }
                self.emulation.close_dialog();
            }
        }
        self.emulation.poll();
    }

    /// Снимки: прогнать функцию (`None` — точку входа образа) сразу, без
    /// формы, с умолчаниями и открыть
    /// окно результата на вкладке `page` (0 — Сводка, 2 — Память с первой
    /// строкой). `false` — функции нет или прогон отказан.
    #[cfg(feature = "test-harness")]
    pub(crate) fn harness_emulation_result(
        &mut self,
        image_id: u64,
        entry: Option<u64>,
        page: u8,
    ) -> bool {
        let Some(entry) =
            entry.or_else(|| self.slot_images.get(&image_id).and_then(|i| i.entry_point()))
        else {
            return false;
        };
        let Some(target) = self.emulation_target(image_id, entry) else { return false };
        let request = Request { entry, abi: None, args: Vec::new(), steps: DEFAULT_STEPS };
        let Ok(limits) =
            RequestedLimits { instructions: Some(DEFAULT_STEPS), ..Default::default() }.validate()
        else {
            return false;
        };
        let answer = if target.image.is_dump() {
            run_dump_with_limits(&target.image, DumpRun::default(), request.clone(), limits, None)
        } else {
            run_image_with_limits(&target.image, request.clone(), limits, None)
        };
        let Ok(outcome) = answer else { return false };
        self.emulation.views.clear();
        self.emulation.next_view += 1;
        let mut view =
            RunView::new(self.emulation.next_view, target, request, limits, outcome, false);
        view.harness_page(page);
        self.emulation.views.push(view);
        true
    }

    #[cfg(feature = "test-harness")]
    pub(crate) fn harness_approve_emulation(&mut self) -> bool {
        if self.emulation.pending.is_none() {
            return false;
        }
        self.emulation.review_pending();
        let loc = self.locale();
        self.emulation.start(&egui::Context::default(), loc);
        self.emulation.inflight.is_some()
    }

    #[cfg(feature = "test-harness")]
    pub(crate) fn harness_emulation_credential_revoked(&self) -> Option<bool> {
        self.emulation
            .dialog
            .as_ref()?
            .result
            .as_ref()
            .map(|result| matches!(result, Completion::CredentialRevoked))
    }
}

impl Emulation {
    pub(super) fn expire_agent_reviews(&mut self) {
        self.expire_pending();
        if self.dialog.as_ref().and_then(|d| d.proposal.as_ref()).is_some_and(|(_, p)| p.expire()) {
            self.dialog = None;
        }
    }

    pub(super) fn close_dialog(&mut self) {
        if let Some((_, proposal)) = self.dialog.as_ref().and_then(|d| d.proposal.as_ref()) {
            proposal.decline();
        }
        self.dialog = None;
        self.request_cancel();
    }

    pub(super) fn forget_image(&mut self, id: u64) {
        self.views.retain(|view| view.target.id != id);
        if self.pending.as_ref().is_some_and(|pending| pending.target.id == id) {
            self.expire_pending();
        }
        if self.dialog.as_ref().is_some_and(|dialog| dialog.target.id == id) {
            if let Some((_, proposal)) = self.dialog.as_ref().and_then(|d| d.proposal.as_ref()) {
                proposal.expire();
            }
            self.close_dialog();
        }
    }

    fn request_cancel(&self) {
        if let Some(job) = &self.inflight {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn poll(&mut self) {
        let Some(job) = &self.inflight else { return };
        let completion = match job.rx.try_recv() {
            Ok(completion) => completion,
            Err(TryRecvError::Disconnected) => Completion::WorkerFailed,
            Err(TryRecvError::Empty) => return,
        };
        if let Some(proposal) = &job.proposal {
            match &completion {
                Completion::Answer(result) => {
                    proposal.complete(result.clone());
                }
                Completion::CredentialRevoked => {
                    proposal.reject_revoked_credential();
                }
                Completion::WorkerFailed => {
                    proposal.complete(Err(Refusal::Emulator));
                }
            }
        }
        let Some(job) = self.inflight.take() else { return };
        let ours = self.dialog.as_ref().is_some_and(|dialog| {
            dialog.target.id == job.target.id
                && dialog.target.entry == job.target.entry
                && Arc::ptr_eq(&dialog.target.image, &job.target.image)
        });
        if !ours {
            return;
        }
        match completion {
            // Прогон состоялся: результат — в своём окне, форма закрыта
            // (одобрение агента исполнено, отклонять нечего).
            Completion::Answer(Ok(outcome)) => {
                self.dialog = None;
                self.next_view += 1;
                let by_agent = job.proposal.is_some();
                let view = RunView::new(
                    self.next_view,
                    job.target.clone(),
                    job.request.clone(),
                    job.limits,
                    outcome,
                    by_agent,
                );
                if self.views.len() >= MAX_VIEWS {
                    self.views.remove(0);
                }
                self.views.push(view);
            }
            other => {
                if let Some(dialog) = &mut self.dialog {
                    dialog.result = Some(other);
                }
            }
        }
    }

    fn start(&mut self, ctx: &egui::Context, loc: Locale) {
        if self.inflight.is_some() {
            return;
        }
        let Some(dialog) = self.dialog.as_mut().filter(|dialog| dialog.result.is_none()) else {
            return;
        };
        let proposal = dialog.proposal.as_ref().map(|(_, p)| Arc::clone(p));
        let (request, limits) = if let Some(proposal) = &proposal {
            if !proposal.mark_running() {
                dialog.invalid = Some(loc.t(Key::EmulateProposalExpired).into());
                return;
            }
            (proposal.request().clone(), proposal.limits())
        } else {
            match dialog.request(loc).and_then(|r| dialog.admit().map(|limits| (r, limits))) {
                Ok(operation) => operation,
                Err(message) => {
                    dialog.invalid = Some(message);
                    return;
                }
            }
        };
        let target = dialog.target.clone();
        let image = Arc::clone(&target.image);
        let dump = DumpRun { stop_at_unmodelled: target.stop_at_unmodelled, ..DumpRun::default() };
        let cancel = Arc::new(AtomicBool::new(false));
        let probe = probe_from_flag(Arc::clone(&cancel));
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        let worker_proposal = proposal.as_ref().map(Arc::clone);
        let executed = request.clone();
        match std::thread::Builder::new().name("vectre-emulate".into()).spawn(move || {
            // A named credential may be revoked after its MCP request but
            // before the human clicks Run. Check its exact authenticated
            // generation off the UI thread, immediately before the runner.
            let completion = if worker_proposal.as_ref().is_some_and(|p| !p.credential_is_current())
            {
                Completion::CredentialRevoked
            } else {
                let answer = if image.is_dump() {
                    // Кучи дампа образ обходит раз и держит (`DumpRun::heaps`).
                    run_dump_with_limits(&image, dump, request, limits, Some(probe))
                } else {
                    run_image_with_limits(&image, request, limits, Some(probe))
                };
                Completion::Answer(answer)
            };
            let _ = tx.send(completion);
            repaint.request_repaint();
        }) {
            Ok(_) => {
                self.inflight =
                    Some(Job { target, cancel, rx, proposal, request: executed, limits });
            }
            Err(_) => {
                if let Some(proposal) = proposal {
                    proposal.complete(Err(Refusal::Emulator));
                }
                dialog.result = Some(Completion::WorkerFailed);
            }
        }
    }

    fn show(&mut self, ctx: &egui::Context, loc: Locale) {
        let Some(dialog) = &mut self.dialog else { return };
        let running = self.inflight.is_some();
        let cancelling =
            self.inflight.as_ref().is_some_and(|job| job.cancel.load(Ordering::Relaxed));
        let mut open = true;
        let mut run = false;
        let mut cancel = false;
        let mut close = false;
        let _ = Modal::new(MODAL)
            .theme(crate::theme::modal_theme())
            .title(loc.t(Key::EmulateTitle))
            .width(510.0)
            .close_button(!running)
            .open(&mut open)
            .show(ctx, |ui, _| {
                ui.monospace(
                    loc.t(Key::EmulateSource)
                        .replace("{address}", &format!("{:#x}", dialog.target.entry)),
                );
                ui.label(dialog.target.scope_label(loc));
                ui.label(loc.t(Key::EmulateHelp));
                ui.separator();
                if let Some(result) = &dialog.result {
                    show_result(ui, loc, result);
                } else if running {
                    ui.label(loc.t(if cancelling {
                        Key::EmulateCancelling
                    } else {
                        Key::EmulateRunning
                    }));
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
                } else if let Some((_, proposal)) = &dialog.proposal {
                    mcp::show_proposal(ui, loc, proposal, dialog.abi);
                    if let Some(why) = &dialog.invalid {
                        ui.colored_label(crate::theme::warn(), why);
                    }
                } else {
                    dialog.form(ui, loc);
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if running {
                        cancel = ui
                            .add_enabled(!cancelling, egui::Button::new(loc.t(Key::EmulateCancel)))
                            .clicked();
                    } else {
                        if dialog.result.is_none() {
                            let allowed =
                                dialog.proposal.as_ref().is_none_or(|(_, p)| p.is_pending());
                            run = ui
                                .add_enabled(allowed, egui::Button::new(loc.t(Key::EmulateRun)))
                                .clicked();
                        }
                        close = ui.button(loc.t(Key::EmulateClose)).clicked();
                    }
                });
            });
        if running && (cancel || !open) {
            self.request_cancel();
        } else if close || !open {
            self.close_dialog();
        } else if run {
            self.start(ctx, loc);
        }
    }
}

impl Dialog {
    fn admit(&self) -> Result<ValidatedLimits, String> {
        RequestedLimits { instructions: Some(self.steps), ..self.budget }
            .validate()
            .map_err(|why| why.to_string())
    }
    fn argument_widget_id(&self) -> egui::Id {
        egui::Id::unique(("vect-emulate-arguments", self.target.id, self.target.entry))
    }

    fn request(&self, loc: Locale) -> Result<Request, String> {
        if self.arguments.len() > MAX_INPUT_BYTES {
            return Err(loc.t(Key::EmulateInputSize).into());
        }
        let lines = self.arguments.lines().map(str::trim_start).filter(|line| !line.is_empty());
        let mut args = Vec::new();
        for (i, line) in lines.enumerate() {
            if i == MAX_ARGUMENTS {
                return Err(loc.t(Key::EmulateArgCount).into());
            }
            args.push(parse_argument(line).map_err(|_| {
                loc.t(Key::EmulateBadArgument).replace("{n}", &(i + 1).to_string())
            })?);
        }
        let request =
            Request { entry: self.target.entry, abi: Some(self.abi), args, steps: self.steps };
        request.validate().map_err(|why| why.to_string())?;
        Ok(request)
    }

    fn form(&mut self, ui: &mut egui::Ui, loc: Locale) {
        ui.horizontal(|ui| {
            ui.label(loc.t(Key::EmulateAbi));
            let choices = if self.target.image.bits() == 64 {
                &[(Convention::Win64, "Win64")][..]
            } else {
                &[
                    (Convention::Cdecl, "cdecl"),
                    (Convention::Stdcall, "stdcall"),
                    (Convention::Fastcall, "fastcall"),
                    (Convention::Thiscall, "thiscall"),
                ][..]
            };
            for &(abi, label) in choices {
                if ui.radio_value(&mut self.abi, abi, label).changed() {
                    self.invalid = None;
                }
            }
        });
        if self.target.image.is_dump() {
            let captured = !self.target.stop_at_unmodelled;
            let mut run = captured;
            ui.checkbox(&mut run, loc.t(Key::EmulateCapturedCode))
                .tip(loc.t(Key::EmulateCapturedCodeTip));
            if run != captured {
                self.target.stop_at_unmodelled = !run;
                self.invalid = None;
            }
        }
        ui.horizontal(|ui| {
            ui.label(loc.t(Key::EmulateSteps));
            if ui.add(egui::DragValue::new(&mut self.steps).range(1..=MAX_STEPS)).changed() {
                self.invalid = None;
            }
        });
        let mut budget_changed = false;
        ui.collapsing(loc.t(Key::EmulateBudgetOptions), |ui| {
            for (resource, label, slot) in [
                (LimitResource::WallMs, Key::EmulateBudgetWall, &mut self.budget.wall_ms),
                (LimitResource::ApiCalls, Key::EmulateBudgetCalls, &mut self.budget.api_calls),
                (
                    LimitResource::HostPayloadBytes,
                    Key::EmulateBudgetBacking,
                    &mut self.budget.host_payload_bytes,
                ),
            ] {
                ui.horizontal(|ui| {
                    let mut value = slot.unwrap_or_else(|| resource.default_value());
                    ui.label(loc.t(label));
                    if ui
                        .add(egui::DragValue::new(&mut value).range(1..=resource.ceiling()))
                        .changed()
                    {
                        *slot = Some(value);
                        budget_changed = true;
                    }
                });
            }
        });
        if budget_changed {
            self.invalid = None;
        }
        ui.label(loc.t(Key::EmulateArgs));
        let input_id = self.argument_widget_id();
        if ui
            .add(
                egui::TextEdit::multiline(&mut self.arguments)
                    .id(input_id)
                    .code_editor()
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    // Keep one overflow character so pasting an oversized input
                    // cannot silently change it into a different argument.
                    .char_limit(MAX_INPUT_BYTES + 1)
                    .hint_text(loc.t(Key::EmulateArgsHelp)),
            )
            .changed()
        {
            self.invalid = None;
        }
        if let Some(why) = &self.invalid {
            ui.colored_label(crate::theme::warn(), why);
        }
    }
}

fn abi_default(target: &Target) -> Convention {
    if target.image.bits() == 64 { Convention::Win64 } else { Convention::Cdecl }
}

impl Target {
    fn scope_label(&self, loc: Locale) -> String {
        loc.t(Key::EmulateTargetScope)
            .replace("{tab}", &self.id.to_string())
            .replace("{image}", &self.label)
    }
}

/// Отказ и сбой остаются в форме: их чинят там же. Состоявшийся прогон
/// уходит в окно результата ([`view`]).
fn show_result(ui: &mut egui::Ui, loc: Locale, result: &Completion) {
    match result {
        Completion::Answer(Ok(_)) => {}
        Completion::Answer(Err(Refusal::Cancelled)) => {
            ui.strong(loc.t(Key::EmulateCancelled));
        }
        Completion::Answer(Err(why)) => {
            ui.strong(loc.t(Key::EmulateRefused));
            ui.label(why.to_string());
        }
        Completion::CredentialRevoked => {
            ui.strong(loc.t(Key::EmulateRefused));
            ui.label(loc.t(Key::EmulateCredentialRevoked));
        }
        Completion::WorkerFailed => {
            ui.strong(loc.t(Key::EmulateWorkerFailed));
        }
    }
}

/// Форма, заполненная прогоном окна `view` и изменением `retry`. Своя,
/// без предложения агента: запускает человек.
fn retry_dialog(view: &RunView, retry: Retry) -> Dialog {
    let r = &view.request;
    let mut abi = r.abi.unwrap_or_else(|| abi_default(&view.target));
    let mut args: Vec<String> = r.args.iter().map(format_argument).collect();
    let mut steps = r.steps;
    let limits = view.limits;
    let mut budget = RequestedLimits {
        instructions: None,
        wall_ms: Some(limits.wall_ms()),
        api_calls: Some(limits.api_calls()),
        host_payload_bytes: Some(limits.host_payload_bytes()),
    };
    let object = format!("out:{OBJECT_BYTES:#x}");
    match retry {
        Retry::Edit => {}
        Retry::Thiscall => {
            abi = Convention::Thiscall;
            args.insert(0, object);
        }
        Retry::Pointer(n) => {
            let i = usize::from(n.max(1)) - 1;
            while args.len() < i {
                args.push("0".to_owned());
            }
            if args.len() == i {
                args.push(object);
            } else {
                args[i] = object;
            }
        }
        Retry::Steps(to) => steps = to.min(MAX_STEPS),
        Retry::Wall(ms) => budget.wall_ms = Some(ms),
    }
    Dialog {
        target: view.target.clone(),
        abi,
        steps,
        arguments: args.join("\n"),
        invalid: None,
        result: None,
        proposal: None,
        budget,
    }
}
