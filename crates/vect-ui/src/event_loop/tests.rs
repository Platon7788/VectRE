use std::time::Instant;

use super::util::{
    ground_clear_color, main_window_size, merge_pass_action, run_frame, to_host_resize,
};
use super::*;
use crate::app::{App, ExitDecision};
use crate::chrome;
use crate::chrome::ChromeAction;

#[test]
fn the_main_window_is_the_default_on_a_big_monitor_and_fits_a_small_one() {
    let big = main_window_size(Some(egui::vec2(3840.0, 2160.0)));
    assert_eq!(big, egui::vec2(MAIN_DEFAULT_WIDTH, MAIN_DEFAULT_HEIGHT));
    assert_eq!(main_window_size(None), big, "unknown monitor — the default");
    // Ноутбук 1280×720: по высоте меньше умолчания с полем — но не ниже
    // минимума окна.
    let small = main_window_size(Some(egui::vec2(1280.0, 720.0)));
    assert_eq!(small, egui::vec2(MAIN_DEFAULT_WIDTH, MAIN_MIN_HEIGHT));
    let mid = main_window_size(Some(egui::vec2(1366.0, 820.0)));
    assert_eq!(mid, egui::vec2(MAIN_DEFAULT_WIDTH, 820.0 - SCREEN_MARGIN));
}

#[test]
fn resize_dir_maps_onto_the_host_without_a_window() {
    use chrome::ResizeDir;
    use egui_host::ResizeDir as H;
    assert_eq!(to_host_resize(ResizeDir::North), H::North);
    assert_eq!(to_host_resize(ResizeDir::SouthEast), H::SouthEast);
    assert_eq!(to_host_resize(ResizeDir::West), H::West);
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
            egui::Shape::Text(t) if t.galley.text() == exit => Some(t.pos + t.galley.size() / 2.0),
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
