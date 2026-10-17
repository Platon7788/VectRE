//! Помощники окна: кадр egui со слиянием действий рамки по проходам (его
//! зовут и снимки без окна), размер главного окна, действия рамки → команды
//! `egui_host::Frame`.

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
/// закрывался, окно оставалось (баг владельца на Engine.dll). Окно (хост)
/// сливает команды проходов само; этот кадр — для снимков и тестов без окна.
#[cfg_attr(not(any(test, feature = "test-harness")), allow(dead_code))]
pub(crate) fn run_frame(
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

/// Действие рамки → команда окна. «Закрыть» идёт через запрос закрытия
/// (`HostApp::on_close_requested`: подтверждение на главном экране),
/// подтверждённый выход — сразу.
pub(super) fn apply_chrome_action(frame: &mut egui_host::Frame, action: ChromeAction) {
    match action {
        ChromeAction::Minimize => frame.minimize(),
        ChromeAction::ToggleMaximize => frame.toggle_maximize(),
        ChromeAction::Close => frame.close(),
        ChromeAction::ConfirmedExit => frame.exit(),
        ChromeAction::BeginDrag => frame.begin_drag(),
        ChromeAction::BeginResize(dir) => frame.begin_resize(to_host_resize(dir)),
    }
}

/// Направление рамки → хоста: слой рамки не знает хоста, перевод — здесь.
pub(super) fn to_host_resize(dir: chrome::ResizeDir) -> egui_host::ResizeDir {
    use chrome::ResizeDir;
    use egui_host::ResizeDir as H;
    match dir {
        ResizeDir::North => H::North,
        ResizeDir::South => H::South,
        ResizeDir::East => H::East,
        ResizeDir::West => H::West,
        ResizeDir::NorthEast => H::NorthEast,
        ResizeDir::NorthWest => H::NorthWest,
        ResizeDir::SouthEast => H::SouthEast,
        ResizeDir::SouthWest => H::SouthWest,
    }
}
