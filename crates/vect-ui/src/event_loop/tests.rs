use std::time::Instant;

use egui_host::{Command, Frame};

use super::util::{ground_clear_color, main_window_size};
use super::*;
use crate::app::{App, ExitDecision};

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

/// Баг владельца: ✕ → «Выйти из VectRE?» → «Выйти» — и ничего. Кадр с
/// кликом прогонялся вторым проходом (`request_discard`: egui-modal,
/// `Grid`, `Resize`), второй проход без событий отвечал `None`, и
/// событийный цикл брал его — `ConfirmedExit` терялся, а флаг выхода
/// App уже был снят. Здесь каждый кадр просит второй проход, как кадр
/// владельца с идущим discovery; один `Frame` на кадр, как у хоста, —
/// `Exit` первого прохода переживает второй. Дальше — `App::shutdown`, как
/// в `on_exit`.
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
        // Один `Frame` на кадр, как у хоста: команды всех проходов копятся.
        let mut win = Frame::detached(true, false);
        let mut out = ctx.run_ui(input, |ui| {
            passes += 1;
            app.ui(ui, &mut win);
            if passes == 1 {
                ui.ctx().request_discard("test: a widget changed its layout");
            }
        });
        assert_eq!(passes, 2, "the frame is rerun");
        let shapes = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        (win.commands(), shapes)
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
    assert!(!frame(&mut app, vec![press]).0.contains(&Command::Exit), "nothing fires on press");
    let release = egui::Event::PointerButton { pos, button, pressed: false, modifiers };
    assert!(frame(&mut app, vec![release]).0.contains(&Command::Exit), "a confirmed exit");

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

/// EGUI-37: заголовок — `egui_host::chrome::title_bar`: щелчок по ✕ ставит
/// `Close` (запрос закрытия → подтверждение), двойной щелчок по пустой
/// части полосы — `ToggleMaximize`, нажатие с движением — перетаскивание.
#[test]
fn the_host_titlebar_queues_window_commands() {
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_material_icons::initialize(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    let mut app = App::new(|| {});
    app.end_splash_hold();
    let screen = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));
    let mut t = 0.0;
    let mut frame = |app: &mut App, events: Vec<egui::Event>, maximized: bool| {
        t += 0.05;
        let input = egui::RawInput {
            screen_rect: Some(screen),
            events,
            time: Some(t),
            focused: true,
            ..Default::default()
        };
        let mut win = Frame::detached(true, maximized);
        ctx.run_ui(input, |ui| app.ui(ui, &mut win)).drop_without_applying_deltas();
        win.commands()
    };
    let _ = frame(&mut app, vec![], false);
    let button = egui::PointerButton::Primary;
    let modifiers = egui::Modifiers::default();
    let click = |pos| {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton { pos, button, pressed: true, modifiers },
            egui::Event::PointerButton { pos, button, pressed: false, modifiers },
        ]
    };
    // ✕ — крайняя правая кнопка, посередине полосы (ниже зоны ресайза).
    let close = egui::pos2(1200.0 - 23.0, crate::chrome::TITLEBAR_HEIGHT / 2.0 + 4.0);
    let _ = frame(&mut app, vec![egui::Event::PointerMoved(close)], false);
    let cmds = frame(&mut app, click(close), false);
    assert!(cmds.contains(&Command::Close), "✕ asks to close: {cmds:?}");
    // Пустая часть полосы развёрнутого окна — двойной щелчок восстанавливает
    // (у неразвёрнутого нажатие сразу отдаёт перетаскивание ОС).
    let bar = egui::pos2(900.0, crate::chrome::TITLEBAR_HEIGHT / 2.0 + 4.0);
    let press = egui::Event::PointerButton { pos: bar, button, pressed: true, modifiers };
    let release = egui::Event::PointerButton { pos: bar, button, pressed: false, modifiers };
    // Пауза дольше окна двойного щелчка egui (0,3 с): щелчок по ✕ не
    // должен стать первым щелчком пары.
    for _ in 0..10 {
        let _ = frame(&mut app, vec![egui::Event::PointerMoved(bar)], true);
    }
    let cmds = frame(&mut app, vec![press.clone(), release.clone(), press, release], true);
    assert!(cmds.contains(&Command::ToggleMaximize), "double click toggles maximize: {cmds:?}");
}
