//! UI-7 (UIA-2): геометрия окон программы переживает перезапуск —
//! `[windows]` в настройках; новый App с этими настройками и чистым
//! контекстом ставит окно туда, где его оставили.

use egui_window::{WindowPanel, WindowState};

use super::layout::{drag, pointer_frame};
use super::*;
use crate::app::window_layout::HEX;
use crate::settings::windows::WindowsSettings;

/// Нарисованный прямоугольник окна (слой `egui::Area` окна крейта).
fn drawn_rect(ctx: &egui::Context, id: &str) -> egui::Rect {
    let layer = egui::Id::new(("egui-window", id));
    ctx.memory(|m| m.area_rect(layer)).expect("the window is drawn")
}

/// App с открытым окном hex после пары установочных кадров.
fn with_hex(windows: WindowsSettings) -> (App, egui::Context) {
    let mut app = shell_app();
    app.settings.windows = windows;
    app.hex_open = true;
    let ctx = shell_ctx();
    pointer_frame(&mut app, &ctx, 0.0, vec![]);
    pointer_frame(&mut app, &ctx, 0.5, vec![]);
    (app, ctx)
}

fn shown(ctx: &egui::Context) -> (egui::Pos2, egui::Vec2) {
    let s = WindowPanel::state(ctx, HEX).expect("hex shown");
    (s.pos.expect("pos"), s.size.expect("size"))
}

#[test]
fn a_dragged_window_is_remembered_and_restored_on_the_next_start() {
    let (mut app, ctx) = with_hex(WindowsSettings::default());
    let (pos, _) = shown(&ctx);
    assert_eq!(app.settings.windows.get("hex"), None, "shown, not moved — nothing remembered");
    let grab = pos + egui::vec2(200.0, 12.0);
    let button = |p, pressed| egui::Event::PointerButton {
        pos: p,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    // Посреди жеста — запись не идёт.
    pointer_frame(&mut app, &ctx, 1.0, vec![egui::Event::PointerMoved(grab)]);
    pointer_frame(&mut app, &ctx, 1.1, vec![button(grab, true)]);
    let mid = grab + egui::vec2(100.0, 50.0);
    pointer_frame(&mut app, &ctx, 1.2, vec![egui::Event::PointerMoved(mid)]);
    assert_eq!(app.settings.windows.get("hex"), None, "no write mid-drag");
    let to = grab + egui::vec2(200.0, 100.0);
    pointer_frame(&mut app, &ctx, 1.3, vec![egui::Event::PointerMoved(to)]);
    pointer_frame(&mut app, &ctx, 1.4, vec![button(to, false)]);
    let moved = pos + egui::vec2(200.0, 100.0);
    let remembered = app.settings.windows.get("hex").expect("remembered on release");
    assert_eq!(remembered.pos, Some(moved));
    assert!(app.settings_dirty_at.is_some(), "saved by the shared settings path");

    let (_, ctx2) = with_hex(app.settings.windows.clone());
    assert_eq!(shown(&ctx2).0, moved);
    assert!((drawn_rect(&ctx2, HEX).min - moved).length() < 0.5);
}

#[test]
fn a_resized_window_is_remembered_and_restored() {
    let (mut app, ctx) = with_hex(WindowsSettings::default());
    let rect = drawn_rect(&ctx, HEX);
    let corner = rect.max - egui::vec2(2.0, 2.0);
    drag(&mut app, &ctx, 1.0, corner, corner + egui::vec2(80.0, 60.0));
    let remembered = app.settings.windows.get("hex").expect("remembered on release");
    let size = remembered.size.expect("size");
    assert!((size - (rect.size() + egui::vec2(80.0, 60.0))).length() <= 1.0, "{size:?}");

    let (_, ctx2) = with_hex(app.settings.windows.clone());
    assert!((drawn_rect(&ctx2, HEX).size() - size).length() <= 0.5);
}

/// Отменённая тяга (окно потеряло фокус посреди жеста): крейт оставляет
/// окно там, где его отпустили, и README велит сохранять именно это —
/// запомнено то, что на экране, без записи на промежуточных кадрах.
#[test]
fn a_cancelled_drag_remembers_what_the_window_shows() {
    let (mut app, ctx) = with_hex(WindowsSettings::default());
    let (pos, _) = shown(&ctx);
    let grab = pos + egui::vec2(200.0, 12.0);
    let press = egui::Event::PointerButton {
        pos: grab,
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    };
    pointer_frame(&mut app, &ctx, 1.0, vec![egui::Event::PointerMoved(grab)]);
    pointer_frame(&mut app, &ctx, 1.1, vec![press]);
    let to = grab + egui::vec2(120.0, 40.0);
    pointer_frame(&mut app, &ctx, 1.2, vec![egui::Event::PointerMoved(to)]);
    assert_eq!(app.settings.windows.get("hex"), None);
    let unfocused = egui::RawInput { time: Some(1.3), focused: false, ..screen_input() };
    run_ui(&ctx, unfocused, |ui| {
        let _ = app.ui(ui);
    });
    let (now, _) = shown(&ctx);
    assert_eq!(now, pos + egui::vec2(120.0, 40.0), "the crate keeps the applied position");
    assert_eq!(app.settings.windows.get("hex").and_then(|s| s.pos), Some(now));
}

/// Геометрия с большего монитора: окно рисуется в области окон, а
/// запомненное не портится — на большом экране оно вернётся на место.
#[test]
fn geometry_from_a_bigger_screen_is_drawn_inside_the_window_area() {
    let mut windows = WindowsSettings::default();
    let big = WindowState {
        pos: Some(egui::pos2(2600.0, 1500.0)),
        size: Some(egui::vec2(1100.0, 780.0)),
        ..WindowState::default()
    };
    assert!(windows.remember("hex", big));
    let (app, ctx) = with_hex(windows);
    let area = crate::windows::window_area(&ctx);
    let drawn = drawn_rect(&ctx, HEX);
    // Крейт ужимает размер под область и держит заголовок досягаемым:
    // целиком по высоте и не меньше 96 px по ширине (`KEEP_VISIBLE`).
    assert!(drawn.width() <= area.width() && drawn.height() <= area.height(), "{drawn:?}");
    assert!(drawn.top() >= area.top() && drawn.top() + 26.0 <= area.bottom(), "{drawn:?}");
    assert!(drawn.left() <= area.right() - 96.0 + 0.5, "{drawn:?} in {area:?}");
    assert_eq!(WindowPanel::state(&ctx, HEX).and_then(|s| s.pos), big.pos, "requested kept");
    assert_eq!(app.settings.windows.get("hex"), Some(big), "showing it does not rewrite it");
}

/// Невалидная геометрия из файла — «не задано»: размер по умолчанию,
/// позиция из файла.
#[test]
fn invalid_geometry_from_the_file_is_ignored() {
    let doc = crate::settings::format::parse(
        "[windows]\nhex.x = 300\nhex.y = 200\nhex.w = 0\nhex.h = -4\n",
    )
    .unwrap();
    let windows = WindowsSettings::from_document(&doc);
    let (_, ctx) = with_hex(windows);
    let (pos, size) = shown(&ctx);
    assert_eq!(pos, egui::pos2(300.0, 200.0));
    assert_eq!(size, egui::vec2(640.0, 420.0), "the window's default size");
}

/// Окна вкладки (строки и т. п.) в `[windows]` не попадают, а окно куч
/// закрытой вкладки забывается, как строки и диагностики.
#[test]
fn per_tab_windows_are_session_only_and_forgotten_with_the_tab() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let id = crate::SCRATCH_IMAGE_ID;
    assert!(app.open_strings_window());
    pointer_frame(&mut app, &ctx, 0.0, vec![]);
    pointer_frame(&mut app, &ctx, 0.5, vec![]);
    let strings = crate::strings_window::window_id(id);
    let rect = {
        let layer = egui::Id::new(("egui-window", strings));
        ctx.memory(|m| m.area_rect(layer)).expect("strings drawn")
    };
    let grab = rect.min + egui::vec2(200.0, 12.0);
    drag(&mut app, &ctx, 1.0, grab, grab + egui::vec2(60.0, 30.0));
    let moved = WindowPanel::state(&ctx, strings).and_then(|s| s.pos);
    assert_eq!(moved, Some(rect.min + egui::vec2(60.0, 30.0)), "the drag happened");
    assert_eq!(app.settings.windows, WindowsSettings::default(), "nothing persisted");

    let heaps = crate::heaps_window::window_id(id);
    WindowPanel::set_state(
        &ctx,
        heaps,
        WindowState { pos: Some(egui::pos2(5.0, 50.0)), ..Default::default() },
    );
    app.close_sample_tab(id);
    pointer_frame(&mut app, &ctx, 3.0, vec![]);
    assert_eq!(WindowPanel::state(&ctx, heaps), None, "heaps forgotten with the tab");
}

/// Простой: в кадрах программы с восстановленной раскладкой слой окон
/// ничего не пишет и очередь жестов пуста. Что сама рама в простое кадров
/// не заказывает (задержка `MAX`), проверяет детерминированно
/// `windows::tests::a_restored_window_idles_without_frames_or_geometry_events`:
/// у всей программы есть свои таймеры на `Instant`, их задержка от
/// нагрузки машины плавает.
#[test]
fn a_restored_layout_writes_nothing_while_idle() {
    let mut windows = WindowsSettings::default();
    let state = WindowState {
        pos: Some(egui::pos2(300.0, 200.0)),
        size: Some(egui::vec2(500.0, 300.0)),
        ..WindowState::default()
    };
    assert!(windows.remember("hex", state));
    let (mut app, ctx) = with_hex(windows.clone());
    for k in 0..4 {
        pointer_frame(&mut app, &ctx, 2.0 + f64::from(k), vec![]);
        assert!(app.settings_dirty_at.is_none(), "an idle frame writes nothing");
        assert!(crate::windows::take_geometry_events(&ctx).is_empty());
    }
    assert_eq!(app.settings.windows, windows);
    assert_eq!(shown(&ctx), (state.pos.unwrap(), state.size.unwrap()));
}

/// «Свернуть» (двойной щелчок по заголовку) — не жест, но тоже раскладка:
/// запоминается и возвращается при следующем запуске.
#[test]
fn a_collapsed_window_is_remembered() {
    let mut app = shell_app();
    app.imports_open = true;
    let ctx = shell_ctx();
    pointer_frame(&mut app, &ctx, 0.0, vec![]);
    pointer_frame(&mut app, &ctx, 0.5, vec![]);
    let rect = drawn_rect(&ctx, crate::app::window_layout::IMPORTS);
    let at = rect.min + egui::vec2(200.0, 12.0);
    let button = |pressed| egui::Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    pointer_frame(&mut app, &ctx, 1.0, vec![egui::Event::PointerMoved(at)]);
    pointer_frame(&mut app, &ctx, 1.05, vec![button(true), button(false)]);
    pointer_frame(&mut app, &ctx, 1.1, vec![button(true), button(false)]);
    pointer_frame(&mut app, &ctx, 1.5, vec![]);
    let remembered = app.settings.windows.get("imports").expect("remembered");
    assert!(remembered.collapsed, "{remembered:?}");

    let mut again = shell_app();
    again.settings.windows = app.settings.windows.clone();
    again.imports_open = true;
    let ctx2 = shell_ctx();
    pointer_frame(&mut again, &ctx2, 0.0, vec![]);
    let state = WindowPanel::state(&ctx2, crate::app::window_layout::IMPORTS).expect("shown");
    assert!(state.collapsed);
}
