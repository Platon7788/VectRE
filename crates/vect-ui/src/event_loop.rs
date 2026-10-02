//! winit + egui-winit + egui-wgpu. Один HWND: сплэш-размер, потом рост.
//! Образец — E-NxT `crates/shell/src/event_loop.rs`. Не eframe.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use egui::ViewportId;
use egui_wgpu::{Renderer, RendererOptions, ScreenDescriptor};
use winit::application::ApplicationHandler;
use winit::event::{ElementState, KeyEvent, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::{UserAttentionType, Window, WindowAttributes, WindowId};

use crate::app::{App, ExitDecision};
use crate::chrome::{self, ChromeAction};
use crate::diag::Diagnostics;
use crate::gpu::GpuState;
use crate::logs::{self, LogRing, RING_CAPACITY, RingBufferLayer};
use crate::profiling::{Options as ProfOptions, Profiling};
use crate::single_instance::{Forwarded, Listener};
use crate::tray::{self, Tray, TrayAction};

/// Same `.ico` the Windows resource compiler embeds in the exe.
const VECTRE_ICO: &[u8] = include_bytes!("../../../app/VectRE.ico");

const MAIN_DEFAULT_WIDTH: f64 = 1200.0;
const MAIN_DEFAULT_HEIGHT: f64 = 800.0;
const MAIN_MIN_WIDTH: f64 = 850.0;
const MAIN_MIN_HEIGHT: f64 = 700.0;
const SCREEN_MARGIN: f64 = 60.0;
const SPLASH_WIDTH: f64 = 480.0;
const SPLASH_HEIGHT: f64 = 360.0;
const UNFOCUSED_MIN_INTERVAL: Duration = Duration::from_millis(100);
const MIN_FRAME_INTERVAL: Duration = Duration::from_micros(16_667);

pub fn run(paths: Vec<std::path::PathBuf>, instance: Option<Listener>) -> Result<()> {
    crate::panic_hook::install();
    init_tracing();
    // LOG-1: версия и коммит в машинной строке; отчёты — в консоль и
    // `logs/perf.log`.
    vect_perf::set_build_from_env!();
    crate::perf_log::install();
    // До окна и воркера: `VECTRE_PROF=1` пишет и их запуск.
    let profiling = Profiling::install(ProfOptions::from_env());
    let result = run_inner(paths, instance, profiling);
    if let Err(e) = &result {
        report_fatal(e);
    }
    result
}

fn run_inner(
    paths: Vec<std::path::PathBuf>,
    mut instance: Option<Listener>,
    profiling: Profiling,
) -> Result<()> {
    let event_loop =
        EventLoop::<UserEvent>::with_user_event().build().context("EventLoop build")?;
    event_loop.set_control_flow(ControlFlow::Wait);
    let proxy = event_loop.create_proxy();
    // MG-7: пересылки второго запуска — событием в цикл; закрытый цикл
    // роняет событие, и второй слышит «закрываюсь».
    if let Some(listener) = instance.as_mut() {
        let proxy = proxy.clone();
        listener.serve(move |fwd| proxy.send_event(UserEvent::Forward(fwd)).is_ok());
    }
    let mut host = AppHost {
        paths,
        proxy,
        profiling: Some(profiling),
        inner: None,
        boot_error: None,
        instance,
    };
    event_loop.run_app(&mut host).context("run_app")?;
    match host.boot_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Release Windows has no console (`windows_subsystem = "windows"`).
/// Surface a blocking MessageBox so a failed boot is not silent.
/// Debug keeps the host console; skip the box and let `eprintln!` / tracing
/// do the talking.
fn report_fatal(err: &anyhow::Error) {
    tracing::error!("{err:#}");
    #[cfg(all(windows, not(debug_assertions)))]
    crate::chrome::win32::fatal_message_box(&format!("{err:#}"));
}

#[derive(Debug)]
enum UserEvent {
    Repaint(Duration),
    /// MG-7: пути второго запуска `vect-ui.exe`.
    Forward(Forwarded),
}

fn init_tracing() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer, fmt};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(
            "info,\
             wgpu=warn,wgpu_core=warn,wgpu_hal=warn,wgpu_types=warn,\
             naga=warn,egui_wgpu=warn,egui=warn,egui_winit=warn,\
             winit=warn,epaint=error,log=off",
        )
    });
    let fmt_layer = fmt::layer().with_filter(filter);

    let ring_filter = EnvFilter::new(logs::RING_ENV_FILTER);
    let ring = LogRing::new(RING_CAPACITY);
    logs::install_global_ring(ring.clone());
    let ring_layer = RingBufferLayer::new(ring).with_filter(ring_filter);

    if let Err(e) = tracing_subscriber::registry().with(fmt_layer).with(ring_layer).try_init() {
        // ENG-14: a second subscriber (tests, embedding) is not fatal, but say so.
        eprintln!("vect-ui: tracing subscriber not installed: {e}");
    }
}

struct AppHost {
    /// Samples / project to open at start — each queued like a drop.
    paths: Vec<std::path::PathBuf>,
    proxy: EventLoopProxy<UserEvent>,
    /// Уходит в [`ActiveHost`] при первом `resumed`.
    profiling: Option<Profiling>,
    inner: Option<ActiveHost>,
    /// `resumed` cannot return `Err` through `run_app`; stash it so
    /// [`run_inner`] can fail the process after the loop exits.
    boot_error: Option<anyhow::Error>,
    /// MG-7: замок единственного экземпляра и его канал; закрывается первым
    /// делом при выходе — следующий запуск становится GUI, а не отдаёт пути
    /// уходящему.
    instance: Option<Listener>,
}

struct ActiveHost {
    window: Arc<Window>,
    gpu: GpuState,
    egui_ctx: egui::Context,
    egui_state: egui_winit::State,
    renderer: Renderer,
    app: App,
    diag: Diagnostics,
    /// Профайлер процесса и его окно (F11).
    profiling: Profiling,
    tray: Tray,
    focused: bool,
    redraw_at: Option<Instant>,
    last_paint: Instant,
    /// After a panic inside `App::ui`, skip further paints so we do not
    /// MessageBox-loop. The hook already wrote `panic-*.log`.
    ui_poisoned: bool,
    /// UI-C-6: окно закрыто другими / свёрнуто — кадры не рисуются, пока
    /// winit не скажет `Occluded(false)`; логика App (ответы воркера,
    /// автоанализ) тикает без отрисовки не чаще [`HIDDEN_TICK`].
    occluded: bool,
}

/// UI-C-6: пауза между «невидимыми» тиками логики и повторами после
/// отказа поверхности (Timeout / Lost / Outdated) — не busy-loop.
const HIDDEN_TICK: Duration = Duration::from_millis(250);
const SURFACE_RETRY: Duration = Duration::from_millis(100);

impl ApplicationHandler<UserEvent> for AppHost {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        let Some(profiling) = self.profiling.take() else {
            return;
        };
        match ActiveHost::new(event_loop, self.paths.clone(), &self.proxy, profiling) {
            Ok(host) => self.inner = Some(host),
            Err(e) => {
                self.boot_error = Some(e);
                event_loop.exit();
            }
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::Repaint(delay) => {
                if let Some(host) = self.inner.as_mut() {
                    host.on_repaint_request(delay);
                }
            }
            UserEvent::Forward(fwd) => self.on_forward(event_loop, fwd),
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        // MG-7: сначала канал и замок — запуск во время сохранения станет
        // новым GUI, ждущий ответа услышит «закрываюсь».
        if let Some(listener) = self.instance.take() {
            listener.shutdown();
        }
        if let Some(host) = self.inner.as_mut() {
            // UI-C-11: every exit path (confirmed, tray Quit, poisoned UI)
            // ends here — dirty indexes and settings are written and the
            // project writer drains its queue before the process goes.
            // Best effort: after a UI panic the app state may be torn.
            // «Пул не остановился» App уже записал в журнал сам.
            if catch_unwind(AssertUnwindSafe(|| host.app.shutdown())).is_err() {
                tracing::error!("shutdown panicked — some state may not be saved");
            }
            if let Err(e) = host.gpu.device.poll(wgpu::PollType::wait_indefinitely()) {
                tracing::warn!("gpu poll at exit: {e}");
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        let Some(host) = self.inner.as_mut() else {
            return;
        };
        host.handle_window_event(event_loop, event);
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(host) = self.inner.as_mut() {
            host.about_to_wait(event_loop);
        }
    }
}

impl AppHost {
    /// MG-7: пути второго запуска. Выходящий цикл (или несостоявшийся
    /// старт) их роняет — второй слышит «закрываюсь» и становится GUI сам;
    /// до первого `resumed` — к путям старта.
    fn on_forward(&mut self, event_loop: &ActiveEventLoop, fwd: Forwarded) {
        if event_loop.exiting() || self.boot_error.is_some() {
            return;
        }
        // `None` — слушатель уже ответил «занят»: не открывать молча.
        let Some(paths) = fwd.accept() else {
            return;
        };
        tracing::info!(count = paths.len(), "single instance: a second launch forwarded paths");
        match self.inner.as_mut() {
            Some(host) => host.open_forwarded(paths),
            None => self.paths.extend(paths),
        }
    }
}

impl ActiveHost {
    fn new(
        event_loop: &ActiveEventLoop,
        paths: Vec<std::path::PathBuf>,
        proxy: &EventLoopProxy<UserEvent>,
        profiling: Profiling,
    ) -> Result<Self> {
        let attrs = WindowAttributes::default()
            .with_title("VectRE")
            .with_window_icon(tray::load_window_icon(VECTRE_ICO))
            .with_inner_size(winit::dpi::LogicalSize::new(SPLASH_WIDTH, SPLASH_HEIGHT))
            .with_decorations(false)
            .with_transparent(false)
            .with_visible(false)
            .with_resizable(true);
        let window = Arc::new(event_loop.create_window(attrs).context("create_window")?);
        #[cfg(windows)]
        chrome::win32::apply(&window);
        center_window(&window, SPLASH_WIDTH, SPLASH_HEIGHT);
        let gpu = GpuState::new(Arc::clone(&window))?;
        window.set_visible(true);

        let egui_ctx = egui::Context::default();
        // Noto first (multilingual UI), then theme, then Material icons as a
        // lowest-priority proportional fallback for nav / console glyphs.
        vect_theme::install_fonts(&egui_ctx);
        vect_theme::apply(&egui_ctx, &vect_theme::NXT_DARK);
        egui_material_icons::initialize(&egui_ctx);
        {
            let proxy = proxy.clone();
            egui_ctx.set_request_repaint_callback(move |info| {
                let _ = proxy.send_event(UserEvent::Repaint(info.delay));
            });
        }
        // Системные fallback-шрифты (symbols, emoji, CJK, …; десятки МБ) — в
        // фоне, после иконок и после колбэка перерисовки: готовые шрифты
        // будят цикл (THM-2). На старте — только встроенные, ноль чтений с
        // диска. Не запустился поток — fallback'ов просто не будет.
        if let Err(e) = vect_theme::spawn_fallback_fonts(&egui_ctx) {
            tracing::warn!("system font fallback thread: {e}");
        }

        let egui_state = egui_winit::State::new(
            egui_ctx.clone(),
            ViewportId::ROOT,
            &*window,
            Some(window.scale_factor() as f32),
            None,
            Some(gpu.device.limits().max_texture_dimension_2d as usize),
        );
        let renderer = Renderer::new(&gpu.device, gpu.format, RendererOptions::default());
        // Worker Msg must wake a parked Wait; try_recv inside ui() is not enough.
        let mut app = App::new({
            let proxy = proxy.clone();
            move || {
                let _ = proxy.send_event(UserEvent::Repaint(Duration::ZERO));
            }
        });
        app.open_paths(paths);

        let mut diag = Diagnostics::new();
        {
            let info = gpu.adapter.get_info();
            diag.set_backend(backend_slug(info.backend), &info.name);
        }

        if let Some(ring) = logs::global_ring() {
            let proxy = proxy.clone();
            ring.set_waker(move || {
                let _ = proxy.send_event(UserEvent::Repaint(Duration::from_millis(100)));
            });
        }
        let mut tray = Tray::new(VECTRE_ICO, "VectRE", {
            let proxy = proxy.clone();
            move || {
                let _ = proxy.send_event(UserEvent::Repaint(Duration::ZERO));
            }
        });
        tray.show();

        Ok(Self {
            window,
            gpu,
            egui_ctx,
            egui_state,
            renderer,
            app,
            diag,
            profiling,
            tray,
            focused: true,
            redraw_at: Some(Instant::now()),
            last_paint: Instant::now() - MIN_FRAME_INTERVAL,
            ui_poisoned: false,
            occluded: false,
        })
    }

    fn handle_window_event(&mut self, event_loop: &ActiveEventLoop, event: WindowEvent) {
        if matches!(&event, WindowEvent::Resized(_)) {
            self.app.set_is_maximized(self.window.is_maximized());
        }
        let response = self.egui_state.on_window_event(&self.window, &event);
        match &event {
            WindowEvent::CloseRequested => self.on_exit_request(event_loop),
            WindowEvent::Resized(size) => {
                if size.width > 0 && size.height > 0 {
                    self.occluded = false;
                }
                self.gpu.resize(size.width, size.height);
                if let Err(e) = self.paint(event_loop) {
                    tracing::error!("paint on resize failed: {e:#}");
                }
            }
            WindowEvent::RedrawRequested => {
                if let Err(e) = self.paint(event_loop) {
                    tracing::error!("paint failed: {e:#}");
                }
            }
            WindowEvent::Occluded(occluded) => {
                self.occluded = *occluded;
                if !*occluded {
                    self.request_paint();
                }
            }
            WindowEvent::Focused(focused) => {
                self.focused = *focused;
                self.diag.set_focused(*focused);
                self.request_paint();
            }
            WindowEvent::KeyboardInput {
                event:
                    KeyEvent {
                        physical_key: PhysicalKey::Code(code),
                        state: ElementState::Pressed,
                        repeat: false,
                        ..
                    },
                ..
            } => {
                match code {
                    KeyCode::F12 => self.diag.toggle(),
                    KeyCode::F11 => self.profiling.toggle(),
                    _ => {}
                }
                if response.repaint || matches!(code, KeyCode::F11 | KeyCode::F12) {
                    self.request_paint();
                }
            }
            _ => {
                if response.repaint {
                    self.request_paint();
                }
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.poll_tray(event_loop);
        let now = Instant::now();
        let wake = if let Some(t) = self.redraw_at {
            if now >= t {
                self.redraw_at = None;
                if self.is_hidden() {
                    // Невидимое окно кадров не получает — логика тикает сама.
                    self.tick_hidden();
                } else {
                    self.window.request_redraw();
                }
                self.redraw_at
            } else {
                Some(t)
            }
        } else {
            None
        };
        event_loop.set_control_flow(match wake {
            Some(t) => ControlFlow::WaitUntil(t),
            None => ControlFlow::Wait,
        });
    }

    /// UI-C-20: события трея будят цикл сами (обработчик `tray-icon`) —
    /// здесь только разбор накопленного, без таймера опроса.
    fn poll_tray(&mut self, event_loop: &ActiveEventLoop) {
        let Some(action) = self.tray.poll() else {
            return;
        };
        match action {
            TrayAction::Restore => self.restore_window(),
            TrayAction::Quit => {
                self.window.set_visible(true);
                self.on_exit_request(event_loop);
            }
        }
    }

    /// Окно из трея или свёрнутого — вперёд (трей «Развернуть», MG-7).
    fn restore_window(&mut self) {
        self.window.set_minimized(false);
        self.window.set_visible(true);
        self.window.focus_window();
        self.request_paint();
    }

    /// MG-7: пути второго запуска — тем же путём, что аргументы старта и
    /// «Файл → Открыть» (те же пробы, отказы, тосты); окно — вперёд.
    /// Право на передний план дал второй (`AllowSetForegroundWindow`).
    fn open_forwarded(&mut self, paths: Vec<std::path::PathBuf>) {
        self.app.open_paths(paths);
        self.restore_window();
    }

    /// Close button, Alt+F4, tray Quit. UI-C-3: after a panic in
    /// `App::ui` no frame is drawn any more, so the exit confirmation would
    /// never appear and the window could not be closed — a poisoned UI
    /// exits at once (`exiting` still saves what it can).
    fn on_exit_request(&mut self, event_loop: &ActiveEventLoop) {
        if self.ui_poisoned {
            tracing::warn!("exit requested after a UI panic — closing without confirmation");
            event_loop.exit();
            return;
        }
        match self.app.request_exit() {
            ExitDecision::Immediate => event_loop.exit(),
            ExitDecision::PendingConfirmation => self.request_paint(),
        }
    }

    /// Окно не показывает кадров: закрыто другими, свёрнуто, нулевого размера.
    fn is_hidden(&self) -> bool {
        let size = self.window.inner_size();
        self.occluded
            || size.width == 0
            || size.height == 0
            || self.window.is_minimized() == Some(true)
    }

    /// UI-C-6: тик логики без отрисовки — ответы воркера разбираются и
    /// автоанализ подаёт задания, пока окно свёрнуто; следующий тик — не
    /// раньше [`HIDDEN_TICK`], и только если App ещё занят.
    fn tick_hidden(&mut self) {
        if self.ui_poisoned {
            return;
        }
        if catch_unwind(AssertUnwindSafe(|| self.app.tick_background())).is_err() {
            self.ui_poisoned = true;
            tracing::error!("App background tick panicked; further paints skipped");
            return;
        }
        self.attend_agent();
        if self.app.wants_animation() {
            let at = Instant::now() + HIDDEN_TICK;
            self.redraw_at = Some(self.redraw_at.map_or(at, |e| e.min(at)));
        }
    }

    /// MG-5 `gui_focus`: агент просит внимания пользователя. Окно не
    /// выводится вперёд (фокус у пользователя не отнимается): не в фокусе
    /// или свёрнуто — кнопка мигает в панели задач, пока окно не активируют
    /// (`Informational`); в фокусе — нечего звать. Окно, спрятанное в трей,
    /// кнопки не имеет — тогда не мигает ничего.
    fn attend_agent(&mut self) {
        if !self.app.take_attention_request() {
            return;
        }
        if !self.focused || self.window.is_minimized() == Some(true) {
            self.window.request_user_attention(Some(UserAttentionType::Informational));
        }
    }

    fn on_repaint_request(&mut self, delay: Duration) {
        let delay = if self.is_hidden() { delay.max(HIDDEN_TICK) } else { delay };
        if let Some(at) =
            next_paint_deadline(delay, self.frame_floor(), Instant::now(), self.last_paint)
        {
            self.redraw_at = Some(self.redraw_at.map_or(at, |e| e.min(at)));
        }
    }

    fn frame_floor(&self) -> Duration {
        if self.focused { MIN_FRAME_INTERVAL } else { UNFOCUSED_MIN_INTERVAL }
    }

    fn schedule_next(&mut self, repaint_after: Duration) {
        // Animations used to force delay=0 + 16ms floor (~60 FPS attempts). With a
        // heavy UI that meant ~30ms frames forever (AA strip / F12) ≈ several % CPU.
        let floor = if self.diag.wants_continuous() {
            Duration::from_millis(200) // HUD sparklines; 5 Hz is enough
        } else if self.app.wants_animation() {
            Duration::from_millis(100) // analysis pulse; 10 Hz
        } else {
            self.frame_floor()
        };
        let base = if self.app.wants_animation() || self.diag.wants_continuous() {
            Duration::ZERO
        } else {
            repaint_after
        };
        self.redraw_at = next_paint_deadline(base, floor, Instant::now(), self.last_paint);
    }

    fn request_paint(&mut self) {
        let at = self.last_paint + self.frame_floor();
        self.redraw_at = Some(self.redraw_at.map_or(at, |e| e.min(at)));
    }

    fn grow_to_main(&mut self) {
        let monitor_logical =
            self.window.current_monitor().or_else(|| self.window.primary_monitor()).map(|m| {
                let sf = self.window.scale_factor();
                let size = m.size().to_logical::<f64>(sf);
                (size.width, size.height)
            });
        let (w, h) = compute_default_main_size(monitor_logical);
        let _ = self.window.request_inner_size(winit::dpi::LogicalSize::new(w, h));
        self.window.set_min_inner_size(Some(winit::dpi::LogicalSize::new(
            MAIN_MIN_WIDTH,
            MAIN_MIN_HEIGHT,
        )));
        center_window(&self.window, w, h);
    }

    fn free_and_clear_textures(&mut self, delta: &mut egui::TexturesDelta) {
        for id in &delta.free {
            self.renderer.free_texture(id);
        }
        delta.clear();
    }

    fn paint(&mut self, event_loop: &ActiveEventLoop) -> Result<()> {
        self.last_paint = Instant::now();

        Profiling::frame_mark();

        self.diag.tick();
        self.diag.maybe_refresh_system();

        if self.ui_poisoned {
            // Hook already logged + MessageBox. Stay up on the last frame.
            return Ok(());
        }

        let raw_input = self.egui_state.take_egui_input(&self.window);
        let ctx = self.egui_ctx.clone();
        let locale = self.app.locale();
        let ui_start = Instant::now();
        let (mut full_output, chrome_action) = match catch_unwind(AssertUnwindSafe(|| {
            run_frame(&ctx, raw_input, |ui| {
                let action = {
                    let _ui = prof_core::profile_scope!("ui", category = "ui");
                    self.app.ui(ui)
                };
                self.diag.show(ui.ctx(), &vect_theme::NXT_DARK, locale);
                self.profiling.show(ui.ctx(), locale);
                action
            })
        })) {
            Ok(output) => output,
            Err(_) => {
                self.ui_poisoned = true;
                tracing::error!("App::ui panicked; further paints skipped (see panic-*.log)");
                return Ok(());
            }
        };
        let ui_ms = ms(ui_start.elapsed());
        let repaint_after = full_output
            .viewport_output
            .get(&ViewportId::ROOT)
            .map_or(Duration::MAX, |v| v.repaint_delay);
        if let Some(action) = chrome_action {
            match action {
                ChromeAction::Close => {
                    #[cfg(windows)]
                    close_self_win32(&self.window);
                    #[cfg(not(windows))]
                    self.on_exit_request(event_loop);
                }
                other => apply_chrome_action(&self.window, event_loop, other),
            }
        }
        if self.app.take_entered_main() {
            self.grow_to_main();
        }
        self.attend_agent();
        self.egui_state.handle_platform_output(&self.window, full_output.platform_output);

        let tess_start = Instant::now();
        let paint_jobs = {
            let _tess = prof_core::profile_scope!("tessellate", category = "ui");
            self.egui_ctx.tessellate(full_output.shapes, full_output.pixels_per_point)
        };
        let tess_ms = ms(tess_start.elapsed());
        let gpu_start = Instant::now();
        let _gpu = prof_core::profile_scope!("gpu", category = "ui");
        for (id, deltas) in &full_output.textures_delta.set {
            for delta in deltas {
                self.renderer.update_texture(&self.gpu.device, &self.gpu.queue, *id, delta);
            }
        }

        let frame = match self.gpu.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(t)
            | wgpu::CurrentSurfaceTexture::Suboptimal(t) => t,
            wgpu::CurrentSurfaceTexture::Outdated | wgpu::CurrentSurfaceTexture::Lost => {
                let size = self.window.inner_size();
                self.gpu.resize(size.width, size.height);
                self.gpu.reconfigure();
                self.free_and_clear_textures(&mut full_output.textures_delta);
                // UI-C-6: повтор не сразу — иначе при нулевом размере
                // (свёрнуто) это был busy-loop.
                self.redraw_at = Some(Instant::now() + SURFACE_RETRY);
                return Ok(());
            }
            wgpu::CurrentSurfaceTexture::Occluded => {
                // До `Occluded(false)` / Resized кадров не просим вовсе.
                self.occluded = true;
                self.free_and_clear_textures(&mut full_output.textures_delta);
                self.redraw_at = None;
                return Ok(());
            }
            _other => {
                self.free_and_clear_textures(&mut full_output.textures_delta);
                self.redraw_at = Some(Instant::now() + SURFACE_RETRY);
                return Ok(());
            }
        };
        let view = frame.texture.create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = self.gpu.device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("egui encoder"),
        });
        let screen_descriptor = ScreenDescriptor {
            size_in_pixels: [self.gpu.config.width, self.gpu.config.height],
            pixels_per_point: full_output.pixels_per_point,
        };
        let user_cmds = self.renderer.update_buffers(
            &self.gpu.device,
            &self.gpu.queue,
            &mut encoder,
            &paint_jobs,
            &screen_descriptor,
        );
        {
            let pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("egui pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(ground_clear_color()),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            let mut pass = pass.forget_lifetime();
            self.renderer.render(&mut pass, &paint_jobs, &screen_descriptor);
        }
        self.free_and_clear_textures(&mut full_output.textures_delta);
        self.gpu.queue.submit(user_cmds.into_iter().chain([encoder.finish()]));
        self.window.pre_present_notify();
        self.gpu.queue.present(frame);

        let gpu_ms = ms(gpu_start.elapsed());
        self.diag.set_ppp(full_output.pixels_per_point);
        self.diag.set_phases(ui_ms, tess_ms, gpu_ms);

        self.schedule_next(repaint_after);
        Ok(())
    }
}

/// Один кадр egui с действием chrome, собранным со **всех** проходов.
///
/// `Context::run_ui` зовёт замыкание ещё раз, если проход попросил
/// `request_discard` (egui-modal при смене раскладки футера, `Grid`,
/// `Resize`), и события ввода достаются только первому проходу. Действие
/// клика (подтверждённый выход, начало перетаскивания) случается в первом
/// проходе; второй, без событий, отвечает `None`. Прежде действие брали из
/// последнего прохода — и «Выйти» в диалоге выхода терялось: диалог
/// закрывался, окно оставалось (баг владельца на Engine.dll).
fn run_frame(
    ctx: &egui::Context,
    raw_input: egui::RawInput,
    mut pass: impl FnMut(&mut egui::Ui) -> Option<ChromeAction>,
) -> (egui::FullOutput, Option<ChromeAction>) {
    let mut action: Option<ChromeAction> = None;
    let output = ctx.run_ui(raw_input, |ui| action = merge_pass_action(action, pass(ui)));
    (output, action)
}

/// Действие кадра после ещё одного прохода: подтверждённый выход не
/// отменяется ничем; иначе — действие последнего прохода, что его дал.
fn merge_pass_action(
    earlier: Option<ChromeAction>,
    this_pass: Option<ChromeAction>,
) -> Option<ChromeAction> {
    if earlier == Some(ChromeAction::ConfirmedExit) {
        return earlier;
    }
    this_pass.or(earlier)
}

/// Duration → milliseconds, for the diagnostics HUD.
fn ms(d: Duration) -> f32 {
    d.as_secs_f32() * 1000.0
}

/// Short slug for a `wgpu::Backend` — matches the vocabulary the
/// diagnostics HUD displays. Kept here (not in `diag`) so `diag.rs`
/// doesn't have to pull `wgpu` into its own dependency list.
fn backend_slug(backend: wgpu::Backend) -> &'static str {
    match backend {
        wgpu::Backend::Vulkan => "vk",
        wgpu::Backend::Metal => "mtl",
        wgpu::Backend::Dx12 => "dx12",
        wgpu::Backend::Gl => "gl",
        wgpu::Backend::BrowserWebGpu => "webgpu",
        wgpu::Backend::Noop => "noop",
    }
}

fn compute_default_main_size(monitor_size: Option<(f64, f64)>) -> (f64, f64) {
    let (mw, mh) = monitor_size.unwrap_or((f64::MAX, f64::MAX));
    let w = MAIN_DEFAULT_WIDTH.min(mw - SCREEN_MARGIN).max(MAIN_MIN_WIDTH);
    let h = MAIN_DEFAULT_HEIGHT.min(mh - SCREEN_MARGIN).max(MAIN_MIN_HEIGHT);
    (w, h)
}

fn next_paint_deadline(
    base: Duration,
    floor: Duration,
    now: Instant,
    last_paint: Instant,
) -> Option<Instant> {
    if base == Duration::MAX { None } else { Some((now + base).max(last_paint + floor)) }
}

fn ground_clear_color() -> wgpu::Color {
    let c = vect_theme::NXT_DARK.ground;
    wgpu::Color {
        r: f64::from(c.0) / 255.0,
        g: f64::from(c.1) / 255.0,
        b: f64::from(c.2) / 255.0,
        a: 1.0,
    }
}

fn apply_chrome_action(window: &Window, event_loop: &ActiveEventLoop, action: ChromeAction) {
    match action {
        ChromeAction::Minimize => window.set_minimized(true),
        ChromeAction::ToggleMaximize => window.set_maximized(!window.is_maximized()),
        ChromeAction::Close => {}
        ChromeAction::ConfirmedExit => event_loop.exit(),
        ChromeAction::BeginDrag => {
            if let Err(e) = window.drag_window() {
                tracing::debug!("drag_window rejected: {e}");
            }
        }
        ChromeAction::BeginResize(dir) => {
            if let Err(e) = window.drag_resize_window(to_winit_resize(dir)) {
                tracing::debug!("drag_resize_window rejected: {e}");
            }
        }
    }
}

/// Map the chrome-local resize direction onto winit's — keeps the chrome layer
/// free of any `winit` dependency, translation happens only here.
fn to_winit_resize(dir: chrome::ResizeDir) -> winit::window::ResizeDirection {
    use chrome::ResizeDir;
    use winit::window::ResizeDirection as W;
    match dir {
        ResizeDir::North => W::North,
        ResizeDir::South => W::South,
        ResizeDir::East => W::East,
        ResizeDir::West => W::West,
        ResizeDir::NorthEast => W::NorthEast,
        ResizeDir::NorthWest => W::NorthWest,
        ResizeDir::SouthEast => W::SouthEast,
        ResizeDir::SouthWest => W::SouthWest,
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn close_self_win32(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

    let Ok(handle) = window.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(h) = handle.as_raw() else {
        return;
    };
    // SAFETY: `h.hwnd` is a live HWND borrowed from the window; PostMessageW
    // has no aliasing requirements and returning early on failure is fine.
    unsafe {
        PostMessageW(h.hwnd.get() as _, WM_CLOSE, 0, 0);
    }
}

fn center_window(window: &Window, logical_w: f64, logical_h: f64) {
    let Some(monitor) = window.current_monitor() else {
        return;
    };
    let scale = window.scale_factor();
    let win_w = logical_w * scale;
    let win_h = logical_h * scale;
    let msize = monitor.size();
    let mpos = monitor.position();
    let x = mpos.x + ((msize.width as f64 - win_w) / 2.0).round() as i32;
    let y = mpos.y + ((msize.height as f64 - win_h) / 2.0).round() as i32;
    window.set_outer_position(winit::dpi::PhysicalPosition::new(x, y));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_default_main_size_returns_configured_on_a_huge_monitor() {
        let (w, h) = compute_default_main_size(Some((3840.0, 2160.0)));
        assert_eq!(w, MAIN_DEFAULT_WIDTH);
        assert_eq!(h, MAIN_DEFAULT_HEIGHT);
    }

    #[test]
    fn deadline_parks_when_egui_is_idle() {
        let t = Instant::now();
        assert_eq!(next_paint_deadline(Duration::MAX, MIN_FRAME_INTERVAL, t, t), None);
    }

    #[test]
    fn resize_dir_maps_onto_winit_without_a_window() {
        use chrome::ResizeDir;
        use winit::window::ResizeDirection as W;
        assert_eq!(to_winit_resize(ResizeDir::North), W::North);
        assert_eq!(to_winit_resize(ResizeDir::SouthEast), W::SouthEast);
        assert_eq!(to_winit_resize(ResizeDir::West), W::West);
    }

    #[test]
    fn ground_clear_is_opaque_nxt_dark() {
        // Проверяем, что цвет очистки берётся из активной палитры
        // (Night Rider), а не хардкод-литерал. R-канал читается из того же
        // источника — тогда переключение пака автоматически подхватывается
        // тестом.
        let c = ground_clear_color();
        assert_eq!(c.a, 1.0);
        let expected_r = f64::from(vect_theme::NXT_DARK.ground.0) / 255.0;
        assert!((c.r - expected_r).abs() < 1e-9);
    }

    #[test]
    fn backend_slug_covers_dx12_without_a_window() {
        assert_eq!(backend_slug(wgpu::Backend::Dx12), "dx12");
        assert_eq!(backend_slug(wgpu::Backend::Vulkan), "vk");
        assert_eq!(backend_slug(wgpu::Backend::Noop), "noop");
    }

    #[test]
    fn ms_converts_a_frame_budget() {
        assert!((ms(Duration::from_micros(16_667)) - 16.667).abs() < 0.01);
    }

    #[test]
    fn a_confirmed_exit_outlives_later_passes_and_a_drag_is_kept() {
        use ChromeAction::*;
        assert_eq!(merge_pass_action(Some(ConfirmedExit), None), Some(ConfirmedExit));
        assert_eq!(merge_pass_action(Some(ConfirmedExit), Some(BeginDrag)), Some(ConfirmedExit));
        assert_eq!(merge_pass_action(Some(BeginDrag), None), Some(BeginDrag));
        assert_eq!(merge_pass_action(None, Some(ConfirmedExit)), Some(ConfirmedExit));
        assert_eq!(merge_pass_action(None, None), None);
    }

    /// Баг владельца: ✕ → «Выйти из VectRE?» → «Выйти» — и ничего. Кадр с
    /// кликом прогонялся вторым проходом (`request_discard`: egui-modal,
    /// `Grid`, `Resize`), второй проход без событий отвечал `None`, и
    /// событийный цикл брал его — `ConfirmedExit` терялся, а флаг выхода
    /// App уже был снят. Здесь каждый кадр просит второй проход, как кадр
    /// владельца с идущим discovery; клик по «Выйти» — через тот же
    /// `run_frame`, что у `paint`. Дальше — `App::shutdown`, как в `exiting`.
    #[test]
    fn clicking_exit_in_the_confirm_exits_even_when_the_frame_is_rerun() {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        egui_material_icons::initialize(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        let mut app = App::new(|| {});
        let screen = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));
        let t0 = Instant::now();
        let frame = |app: &mut App, events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                events,
                time: Some(t0.elapsed().as_secs_f64()),
                ..Default::default()
            };
            let mut passes = 0;
            let (mut out, action) = run_frame(&ctx, input, |ui| {
                passes += 1;
                let action = app.ui(ui);
                if passes == 1 {
                    ui.ctx().request_discard("test: a widget changed its layout");
                }
                action
            });
            assert_eq!(passes, 2, "the frame is rerun");
            let shapes = std::mem::take(&mut out.shapes);
            out.drop_without_applying_deltas();
            (action, shapes)
        };

        // Сплэш держится `SPLASH_HOLD` реального времени — здесь он уже
        // отстоял, первый же кадр входит в главный экран.
        app.end_splash_hold();
        let _ = frame(&mut app, vec![]);
        assert!(app.take_entered_main(), "the splash ended after its hold");
        assert_eq!(app.request_exit(), ExitDecision::PendingConfirmation);
        let mut shapes = Vec::new();
        for _ in 0..3 {
            shapes = frame(&mut app, vec![]).1;
        }
        let exit = crate::i18n::Locale::Ru.t(crate::i18n::Key::ConfirmExitCta);
        let pos = shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == exit => {
                    Some(t.pos + t.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("the exit button is painted");
        let modifiers = egui::Modifiers::default();
        let button = egui::PointerButton::Primary;
        let _ = frame(&mut app, vec![egui::Event::PointerMoved(pos)]);
        let press = egui::Event::PointerButton { pos, button, pressed: true, modifiers };
        assert_eq!(frame(&mut app, vec![press]).0, None, "nothing fires on press");
        let release = egui::Event::PointerButton { pos, button, pressed: false, modifiers };
        assert_eq!(frame(&mut app, vec![release]).0, Some(ChromeAction::ConfirmedExit));

        // Не граница по часам (RV-F1): выход завершился, и пул остановился
        // сам, а не по таймауту `SHUTDOWN_WAIT`.
        assert!(app.shutdown(), "the worker pool did not stop on exit");
    }

    #[test]
    fn event_loop_run_path_installs_panic_hook() {
        crate::panic_hook::install();
        assert!(
            crate::panic_hook::is_installed(),
            "vect_ui::run / event_loop::run install the process-wide hook"
        );
    }
}
