//! Активный хост окна: создание поверхности, события окна, трей, скрытый режим, расписание и отрисовка кадра.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use egui::ViewportId;
use egui_wgpu::{Renderer, RendererOptions, ScreenDescriptor};
use winit::event::{ElementState, KeyEvent, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoopProxy};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::{UserAttentionType, WindowAttributes};

#[cfg(windows)]
use super::util::close_self_win32;
use super::util::{
    apply_chrome_action, backend_slug, center_window, compute_default_main_size,
    ground_clear_color, ms, next_paint_deadline, run_frame,
};
use super::{
    ActiveHost, HIDDEN_TICK, MAIN_MIN_HEIGHT, MAIN_MIN_WIDTH, MIN_FRAME_INTERVAL, SPLASH_HEIGHT,
    SPLASH_WIDTH, SURFACE_RETRY, UNFOCUSED_MIN_INTERVAL, UserEvent, VECTRE_ICO,
};
use crate::app::{App, ExitDecision};
use crate::chrome::{self, ChromeAction};
use crate::diag::Diagnostics;
use crate::gpu::GpuState;
use crate::logs;
use crate::profiling::Profiling;
use crate::tray::{self, Tray, TrayAction};

impl ActiveHost {
    pub(super) fn new(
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
        // MEM-1b: сторож памяти и Job Object — только у окна GUI.
        app.install_memory_governor();
        // MCP-1: файл обнаружения GUI и ключи агентов — в каталоге
        // приложения пользователя (только у окна, не у харнесса).
        app.announce_gui();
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

    pub(super) fn handle_window_event(&mut self, event_loop: &ActiveEventLoop, event: WindowEvent) {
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

    pub(super) fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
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
    pub(super) fn open_forwarded(&mut self, paths: Vec<std::path::PathBuf>) {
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

    pub(super) fn on_repaint_request(&mut self, delay: Duration) {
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
