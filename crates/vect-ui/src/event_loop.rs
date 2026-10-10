//! winit + egui-winit + egui-wgpu. Один HWND: сплэш-размер, потом рост.
//! Образец — E-NxT `crates/shell/src/event_loop.rs`. Не eframe.

mod host;
pub(crate) mod util;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use egui_wgpu::Renderer;
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowId};

use crate::app::App;
use crate::gpu::GpuState;
use crate::logs::{self, LogRing, RING_CAPACITY, RingBufferLayer};
use crate::profiling::{Options as ProfOptions, Profiling};
use crate::single_instance::{Forwarded, Listener};
use crate::tray::Tray;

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
    // До журнала, окна и воркера: `VECTRE_PROF=1` пишет и их запуск, а
    // события журнала становятся сообщениями таймлайна (слой профайлера).
    let mut profiling = Profiling::install(ProfOptions::from_env());
    init_tracing(&profiling);
    // Транспорт во внешний `prof-viewer` — после журнала: его итог виден.
    profiling.start_transport();
    // LOG-1: версия и коммит в машинной строке; отчёты — в консоль и
    // `logs/perf.log`.
    vect_perf::set_build_from_env!();
    crate::perf_log::install();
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

fn init_tracing(profiling: &Profiling) {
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
    // PROF-1: события журнала программы (те же цели, что у консоли) —
    // сообщения таймлайна egui-prof; без записи слой отвечает одной
    // загрузкой флага.
    let prof_layer = profiling.tracing_layer();

    if let Err(e) =
        tracing_subscriber::registry().with(fmt_layer).with(ring_layer).with(prof_layer).try_init()
    {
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

#[cfg(test)]
mod tests;
