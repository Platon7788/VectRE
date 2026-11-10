//! `App` под `egui_host::HostApp`: кадр, фон свёрнутого окна, закрытие,
//! пересылки второго запуска, профайлер, рост сплэша до главного окна и
//! внимание агента.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use egui_host::{CloseDecision, CreationContext, Frame, HostApp, Presence, WindowCtl};

use super::util::main_window_size;
use super::{ANALYSIS_PULSE, HIDDEN_TICK, HostMsg, MAIN_MIN_HEIGHT, MAIN_MIN_WIDTH};
use crate::app::{App, ExitDecision};
use crate::i18n::{Key, Locale};
use crate::logs;
use crate::profiling::Profiling;
use crate::single_instance::Listener;

pub(super) struct VectreApp {
    app: App,
    /// Профайлер процесса и его окно (F11).
    profiling: Profiling,
    /// MG-7: замок единственного экземпляра и его канал; закрывается первым
    /// делом при выходе — следующий запуск становится GUI, а не отдаёт пути
    /// уходящему.
    instance: Option<Listener>,
    /// Пробуждение цикла: тики логики свёрнутого окна (`wake_after`).
    waker: egui_host::Waker,
    /// Язык, которым подписан трей: меню трея следует за Настройками.
    tray_locale: Option<Locale>,
}

impl VectreApp {
    pub(super) fn new(
        cc: &CreationContext<'_, HostMsg>,
        paths: Vec<std::path::PathBuf>,
        mut profiling: Profiling,
        instance: Option<Listener>,
    ) -> Self {
        let ctx = cc.egui_ctx;
        // Noto first (multilingual UI), then theme, then Material icons as a
        // lowest-priority proportional fallback for nav / console glyphs.
        vect_theme::install_fonts(ctx);
        crate::theme::install(ctx, &crate::theme::startup_tokens());
        egui_icons::install(ctx);
        // EGUI-37: всё остальное письмо (symbols, emoji, CJK, …) — с системы
        // по требованию, официальным провайдером egui 0.37: перечисление
        // шрифтов ОС — в фоне, файлы отображаются в память, провайдер
        // переживает `set_fonts`. На старте — только встроенные.
        egui_host::fonts::install(ctx);
        // Ответ пула будит цикл; разбор — в кадре или в `background`.
        let mut app = App::new({
            let waker = cc.waker.clone();
            move || waker.wake()
        });
        // MEM-1b: сторож памяти и Job Object — только у окна GUI.
        app.install_memory_governor();
        // MCP-1: файл обнаружения GUI и ключи агентов — в каталоге
        // приложения пользователя (только у окна, не у харнесса).
        app.announce_gui();
        app.open_paths(paths);
        // Подпись источника записи в окне профайлера: версия, процесс, GPU.
        profiling.set_host(cc.gpu.backend, &cc.gpu.adapter);
        if let Some(ring) = logs::global_ring() {
            let waker = cc.waker.clone();
            ring.set_waker(move || waker.wake_after(Duration::from_millis(100)));
        }
        Self { app, profiling, instance, waker: cc.waker.clone(), tray_locale: None }
    }

    /// MG-5 `gui_focus`: агент просит внимания пользователя. Окно не
    /// выводится вперёд (фокус у пользователя не отнимается): не в фокусе
    /// или свёрнуто — кнопка мигает в панели задач, пока окно не
    /// активируют; в фокусе — нечего звать. Окно в трее кнопки не имеет —
    /// тогда не мигает ничего.
    fn attend_agent(&mut self, win: &mut WindowCtl) {
        if self.app.take_attention_request() && !win.focused() {
            win.request_attention();
        }
    }

    /// Подписи меню трея — на языке программы, и после смены языка.
    fn label_tray(&mut self, win: &mut WindowCtl) {
        let locale = self.app.locale();
        if self.tray_locale != Some(locale) {
            self.tray_locale = Some(locale);
            win.set_tray_labels(locale.t(Key::TrayShow), locale.t(Key::TrayQuit));
        }
    }
}

impl HostApp for VectreApp {
    type Msg = HostMsg;

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut Frame) {
        // Кадр программы — полоса кадров профайлера (бюджет, хитчи).
        Profiling::frame_mark();
        self.label_tray(frame);
        let locale = self.app.locale();
        {
            let _ui = prof_core::profile_scope!("ui", category = "ui");
            self.app.ui(ui, frame);
        }
        // PROF-1: F11 (пункт «Вид → Профайлер» главного меню, UI-M1) и
        // кнопка в заголовке — вход в показатели программы.
        if self.app.take_profiler_toggle() {
            self.profiling.toggle();
        }
        self.profiling.show(ui.ctx(), locale);
        if self.app.take_entered_main() {
            let monitor = ui.ctx().input(|i| i.viewport().monitor_size);
            frame.resize_to(main_window_size(monitor), true);
            frame.set_min_size(Some(egui::vec2(MAIN_MIN_WIDTH, MAIN_MIN_HEIGHT)));
        }
        self.attend_agent(frame);
    }

    fn on_message(&mut self, msg: HostMsg, win: &mut WindowCtl) {
        match msg {
            HostMsg::Forward(fwd) => {
                // `None` — слушатель уже ответил «занят»: не открывать молча.
                let Some(paths) = fwd.accept() else {
                    return;
                };
                tracing::info!(
                    count = paths.len(),
                    "single instance: a second launch forwarded paths"
                );
                // Те же пробы, отказы и тосты, что у аргументов старта; окно
                // — вперёд (право на передний план дал второй запуск).
                self.app.open_paths(paths);
                win.restore();
                win.show();
                win.focus();
            }
        }
    }

    /// Окно скрыто (свёрнуто, в трее): кольцо журнала больше не будит цикл
    /// на каждую запись — консоли не видно; открытая консоль включит
    /// будильник снова первым же кадром после показа (UI-C-24). Тик логики
    /// скрытого окна (`background`, UI-C-6) остаётся: анализ идёт и в трее.
    fn on_presence(&mut self, presence: Presence, _win: &mut WindowCtl) {
        if presence == Presence::Hidden
            && let Some(ring) = logs::global_ring()
        {
            ring.wake_on_push(false);
        }
    }

    /// UI-C-6: окно свёрнуто или в трее — кадров нет, а логика тикает:
    /// ответы пула разбираются, автоанализ подаёт задания; следующий тик —
    /// не раньше [`HIDDEN_TICK`], и только пока App занят.
    fn background(&mut self, _ctx: &egui::Context, win: &mut WindowCtl) {
        self.app.tick_background();
        self.attend_agent(win);
        if self.app.wants_animation() {
            self.waker.wake_after(HIDDEN_TICK);
        }
    }

    fn animation(&self) -> Option<Duration> {
        self.app.wants_animation().then_some(ANALYSIS_PULSE)
    }

    /// ✕, Alt+F4, панель задач, «Выход» трея. Сплэш закрывается сразу,
    /// главный экран спрашивает (`ConfirmKind::ExitApp`); подтверждение
    /// приходит кадром: `App::ui` ставит `Frame::exit`.
    fn on_close_requested(&mut self, _win: &mut WindowCtl) -> CloseDecision {
        match self.app.request_exit() {
            ExitDecision::Immediate => CloseDecision::Close,
            ExitDecision::PendingConfirmation => CloseDecision::Pending,
        }
    }

    fn on_exit(&mut self) {
        // MG-7: сначала канал и замок — запуск во время сохранения станет
        // новым GUI, ждущий ответа услышит «закрываюсь».
        if let Some(listener) = self.instance.take() {
            listener.shutdown();
        }
        // UI-C-11: every exit path (confirmed, tray Quit, poisoned UI)
        // ends here — dirty indexes and settings are written and the
        // project writer drains its queue before the process goes.
        // Best effort: after a UI panic the app state may be torn.
        // «Пул не остановился» App уже записал в журнал сам.
        if catch_unwind(AssertUnwindSafe(|| self.app.shutdown())).is_err() {
            tracing::error!("shutdown panicked — some state may not be saved");
        }
    }
}
