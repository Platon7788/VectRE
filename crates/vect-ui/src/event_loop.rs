//! winit + egui-winit + egui-wgpu. Один HWND: сплэш-размер, потом рост.
//! Образец — E-NxT `crates/shell/src/event_loop.rs`. Не eframe.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use egui::ViewportId;
use egui_wgpu::{Renderer, RendererOptions, ScreenDescriptor};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowAttributes, WindowId};

use crate::app::App;
use crate::gpu::GpuState;

const MAIN_DEFAULT_WIDTH: f64 = 1200.0;
const MAIN_DEFAULT_HEIGHT: f64 = 800.0;
const MAIN_MIN_WIDTH: f64 = 850.0;
const MAIN_MIN_HEIGHT: f64 = 700.0;
const SCREEN_MARGIN: f64 = 60.0;
const SPLASH_WIDTH: f64 = 480.0;
const SPLASH_HEIGHT: f64 = 360.0;
const UNFOCUSED_MIN_INTERVAL: Duration = Duration::from_millis(100);
const MIN_FRAME_INTERVAL: Duration = Duration::from_micros(16_667);

pub fn run(path: Option<std::path::PathBuf>) -> Result<()> {
    let event_loop =
        EventLoop::<UserEvent>::with_user_event().build().context("EventLoop build")?;
    event_loop.set_control_flow(ControlFlow::Wait);
    let proxy = event_loop.create_proxy();
    let mut host = AppHost { path, proxy, inner: None };
    event_loop.run_app(&mut host).context("run_app")
}

#[derive(Debug)]
enum UserEvent {
    Repaint(Duration),
}

struct AppHost {
    path: Option<std::path::PathBuf>,
    proxy: EventLoopProxy<UserEvent>,
    inner: Option<ActiveHost>,
}

struct ActiveHost {
    window: Arc<Window>,
    gpu: GpuState,
    egui_ctx: egui::Context,
    egui_state: egui_winit::State,
    renderer: Renderer,
    app: App,
    focused: bool,
    redraw_at: Option<Instant>,
    last_paint: Instant,
}

impl ApplicationHandler<UserEvent> for AppHost {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.inner.is_some() {
            return;
        }
        match ActiveHost::new(event_loop, self.path.clone(), &self.proxy) {
            Ok(host) => self.inner = Some(host),
            Err(e) => {
                eprintln!("failed to bring up vect-ui: {e:#}");
                event_loop.exit();
            }
        }
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, event: UserEvent) {
        if let Some(host) = self.inner.as_mut() {
            host.on_repaint_request(&event);
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        if let Some(host) = self.inner.as_ref() {
            let _ = host.gpu.device.poll(wgpu::PollType::wait_indefinitely());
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

impl ActiveHost {
    fn new(
        event_loop: &ActiveEventLoop,
        path: Option<std::path::PathBuf>,
        proxy: &EventLoopProxy<UserEvent>,
    ) -> Result<Self> {
        let attrs = WindowAttributes::default()
            .with_title("VectRE")
            .with_inner_size(winit::dpi::LogicalSize::new(SPLASH_WIDTH, SPLASH_HEIGHT))
            .with_decorations(true)
            .with_transparent(false)
            .with_visible(false)
            .with_resizable(true);
        let window = Arc::new(event_loop.create_window(attrs).context("create_window")?);
        center_window(&window, SPLASH_WIDTH, SPLASH_HEIGHT);
        let gpu = GpuState::new(Arc::clone(&window))?;
        window.set_visible(true);

        let egui_ctx = egui::Context::default();
        crate::theme::apply(&egui_ctx);
        {
            let proxy = proxy.clone();
            egui_ctx.set_request_repaint_callback(move |info| {
                let _ = proxy.send_event(UserEvent::Repaint(info.delay));
            });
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
        if let Some(path) = path {
            app.queue_open(path);
        }

        Ok(Self {
            window,
            gpu,
            egui_ctx,
            egui_state,
            renderer,
            app,
            focused: true,
            redraw_at: Some(Instant::now()),
            last_paint: Instant::now() - MIN_FRAME_INTERVAL,
        })
    }

    fn handle_window_event(&mut self, event_loop: &ActiveEventLoop, event: WindowEvent) {
        let response = self.egui_state.on_window_event(&self.window, &event);
        match &event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(size) => {
                self.gpu.resize(size.width, size.height);
                if let Err(e) = self.paint() {
                    eprintln!("paint on resize failed: {e:#}");
                }
            }
            WindowEvent::RedrawRequested => {
                if let Err(e) = self.paint() {
                    eprintln!("paint failed: {e:#}");
                }
            }
            WindowEvent::Focused(focused) => {
                self.focused = *focused;
                self.request_paint();
            }
            _ => {
                if response.repaint {
                    self.request_paint();
                }
            }
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let now = Instant::now();
        let wake = if let Some(t) = self.redraw_at {
            if now >= t {
                self.redraw_at = None;
                self.window.request_redraw();
                None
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

    fn on_repaint_request(&mut self, event: &UserEvent) {
        let UserEvent::Repaint(delay) = event;
        if let Some(at) =
            next_paint_deadline(*delay, self.frame_floor(), Instant::now(), self.last_paint)
        {
            self.redraw_at = Some(self.redraw_at.map_or(at, |e| e.min(at)));
        }
    }

    fn frame_floor(&self) -> Duration {
        if self.focused { MIN_FRAME_INTERVAL } else { UNFOCUSED_MIN_INTERVAL }
    }

    fn schedule_next(&mut self, repaint_after: Duration) {
        let base = if self.app.wants_animation() { Duration::ZERO } else { repaint_after };
        self.redraw_at =
            next_paint_deadline(base, self.frame_floor(), Instant::now(), self.last_paint);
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

    fn paint(&mut self) -> Result<()> {
        self.last_paint = Instant::now();
        let raw_input = self.egui_state.take_egui_input(&self.window);
        let app = &mut self.app;
        let mut full_output = self.egui_ctx.run_ui(raw_input, |ui| {
            app.ui(ui);
        });
        let repaint_after = full_output
            .viewport_output
            .get(&ViewportId::ROOT)
            .map_or(Duration::MAX, |v| v.repaint_delay);
        if self.app.take_entered_main() {
            self.grow_to_main();
        }
        self.egui_state.handle_platform_output(&self.window, full_output.platform_output);

        let paint_jobs = self.egui_ctx.tessellate(full_output.shapes, full_output.pixels_per_point);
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
                self.redraw_at = Some(Instant::now());
                return Ok(());
            }
            _other => {
                self.free_and_clear_textures(&mut full_output.textures_delta);
                self.redraw_at = Some(Instant::now());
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
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: 0.055,
                            g: 0.067,
                            b: 0.078,
                            a: 1.0,
                        }),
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
        self.schedule_next(repaint_after);
        Ok(())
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
}
