//! Помощники окна: размер главного окна и цвет очистки снимков.
//!
//! Действия рамки (перетаскивание, ресайз, кнопки, подтверждённый выход)
//! `App::ui` пишет прямо в `egui_host::Frame`; хост сливает команды всех
//! проходов кадра (`request_discard`), так что «Выйти» второго прохода без
//! событий не теряется (баг владельца на Engine.dll, тест
//! `clicking_exit_in_the_confirm_exits_even_when_the_frame_is_rerun`).

use super::{
    MAIN_DEFAULT_HEIGHT, MAIN_DEFAULT_WIDTH, MAIN_MIN_HEIGHT, MAIN_MIN_WIDTH, SCREEN_MARGIN,
};

/// Размер главного окна, логические px: умолчание, но не больше монитора
/// за вычетом поля и не меньше минимума. Монитор неизвестен — умолчание.
pub(super) fn main_window_size(monitor: Option<egui::Vec2>) -> egui::Vec2 {
    let m = monitor.unwrap_or(egui::Vec2::splat(f32::MAX));
    egui::vec2(
        MAIN_DEFAULT_WIDTH.min(m.x - SCREEN_MARGIN).max(MAIN_MIN_WIDTH),
        MAIN_DEFAULT_HEIGHT.min(m.y - SCREEN_MARGIN).max(MAIN_MIN_HEIGHT),
    )
}

/// Подложка темы — цвет очистки кадра снимков (`shots/gpu.rs`), тот же,
/// что у окна (`HostConfig::clear_color`).
#[cfg(feature = "test-harness")]
pub(crate) fn ground_clear_color() -> wgpu::Color {
    let c = crate::theme::tokens().ground;
    wgpu::Color {
        r: f64::from(c.0) / 255.0,
        g: f64::from(c.1) / 255.0,
        b: f64::from(c.2) / 255.0,
        a: 1.0,
    }
}
