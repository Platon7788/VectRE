//! Помощники цикла событий: кадр egui, сроки отрисовки, цвет подложки, действия рамки окна, закрытие и центрирование окна.

use std::time::{Duration, Instant};

use winit::event_loop::ActiveEventLoop;
use winit::window::Window;

use super::{
    MAIN_DEFAULT_HEIGHT, MAIN_DEFAULT_WIDTH, MAIN_MIN_HEIGHT, MAIN_MIN_WIDTH, SCREEN_MARGIN,
};
use crate::chrome::{self, ChromeAction};

/// Один кадр egui с действием chrome, собранным со **всех** проходов.
///
/// `Context::run_ui` зовёт замыкание ещё раз, если проход попросил
/// `request_discard` (egui-modal при смене раскладки футера, `Grid`,
/// `Resize`), и события ввода достаются только первому проходу. Действие
/// клика (подтверждённый выход, начало перетаскивания) случается в первом
/// проходе; второй, без событий, отвечает `None`. Прежде действие брали из
/// последнего прохода — и «Выйти» в диалоге выхода терялось: диалог
/// закрывался, окно оставалось (баг владельца на Engine.dll).
pub(super) fn run_frame(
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
pub(super) fn merge_pass_action(
    earlier: Option<ChromeAction>,
    this_pass: Option<ChromeAction>,
) -> Option<ChromeAction> {
    if earlier == Some(ChromeAction::ConfirmedExit) {
        return earlier;
    }
    this_pass.or(earlier)
}

/// Duration → milliseconds, for the diagnostics HUD.
pub(super) fn ms(d: Duration) -> f32 {
    d.as_secs_f32() * 1000.0
}

/// Short slug for a `wgpu::Backend` — matches the vocabulary the
/// diagnostics HUD displays. Kept here (not in `diag`) so `diag.rs`
/// doesn't have to pull `wgpu` into its own dependency list.
pub(super) fn backend_slug(backend: wgpu::Backend) -> &'static str {
    match backend {
        wgpu::Backend::Vulkan => "vk",
        wgpu::Backend::Metal => "mtl",
        wgpu::Backend::Dx12 => "dx12",
        wgpu::Backend::Gl => "gl",
        wgpu::Backend::BrowserWebGpu => "webgpu",
        wgpu::Backend::Noop => "noop",
    }
}

pub(super) fn compute_default_main_size(monitor_size: Option<(f64, f64)>) -> (f64, f64) {
    let (mw, mh) = monitor_size.unwrap_or((f64::MAX, f64::MAX));
    let w = MAIN_DEFAULT_WIDTH.min(mw - SCREEN_MARGIN).max(MAIN_MIN_WIDTH);
    let h = MAIN_DEFAULT_HEIGHT.min(mh - SCREEN_MARGIN).max(MAIN_MIN_HEIGHT);
    (w, h)
}

pub(super) fn next_paint_deadline(
    base: Duration,
    floor: Duration,
    now: Instant,
    last_paint: Instant,
) -> Option<Instant> {
    if base == Duration::MAX { None } else { Some((now + base).max(last_paint + floor)) }
}

pub(super) fn ground_clear_color() -> wgpu::Color {
    let c = vect_theme::NXT_DARK.ground;
    wgpu::Color {
        r: f64::from(c.0) / 255.0,
        g: f64::from(c.1) / 255.0,
        b: f64::from(c.2) / 255.0,
        a: 1.0,
    }
}

pub(super) fn apply_chrome_action(
    window: &Window,
    event_loop: &ActiveEventLoop,
    action: ChromeAction,
) {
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
pub(super) fn to_winit_resize(dir: chrome::ResizeDir) -> winit::window::ResizeDirection {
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
pub(super) fn close_self_win32(window: &Window) {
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

pub(super) fn center_window(window: &Window, logical_w: f64, logical_h: f64) {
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
