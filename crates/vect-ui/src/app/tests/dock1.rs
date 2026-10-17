//! DOCK-1: основные сплиттеры на `egui_docking::splitter` — двойной щелчок
//! возвращает умолчание, клавиатура двигает линию, узкое окно не съедает
//! рабочую область.

use super::layout::{drag, pointer_frame};
use super::*;

/// Середина зазора колонки и середина зазора Сегменты / Функции.
fn gaps(app: &mut App, ctx: &egui::Context) -> (egui::Pos2, egui::Pos2) {
    let (segments, functions, content) =
        painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
            app.ui(ui, &mut egui_host::Frame::detached(true, false));
        })));
    let column =
        egui::pos2((segments.right().max(functions.right()) + content.left()) / 2.0, 400.0);
    let rows = egui::pos2(segments.center().x, (segments.bottom() + functions.top()) / 2.0);
    (column, rows)
}

fn click(at: egui::Pos2, pressed: bool) -> egui::Event {
    egui::Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    }
}

fn key(key: egui::Key) -> egui::Event {
    egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }
}

#[test]
fn a_double_click_on_a_dragged_line_brings_back_the_default_and_forgets_the_size() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (column, _) = gaps(&mut app, &ctx);
    drag(&mut app, &ctx, 1.0, column, column + egui::vec2(60.0, 0.0));
    assert!(app.settings.layout.left_width > 0, "{:?}", app.settings.layout);

    let (moved, _) = gaps(&mut app, &ctx);
    assert!((moved.x - column.x - 60.0).abs() <= 1.0, "{column:?} → {moved:?}");
    let mut t = 3.0;
    for pressed in [true, false, true, false] {
        pointer_frame(
            &mut app,
            &ctx,
            t,
            vec![egui::Event::PointerMoved(moved), click(moved, pressed)],
        );
        t += 0.05;
    }
    pointer_frame(&mut app, &ctx, t, vec![]);
    assert_eq!(app.settings.layout.left_width, 0, "the default is stored as 0");
    let (back, _) = gaps(&mut app, &ctx);
    assert!((back.x - column.x).abs() <= 1.0, "{column:?} → {back:?}");
}

#[test]
fn the_arrow_keys_move_a_focused_line_and_remember_it() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (column, rows) = gaps(&mut app, &ctx);
    for (id, k, t) in [
        ("vect_column_split", egui::Key::ArrowRight, 1.0),
        ("vect_segments_split", egui::Key::ArrowDown, 2.0),
    ] {
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique(id)));
        pointer_frame(&mut app, &ctx, t, vec![]);
        pointer_frame(&mut app, &ctx, t + 0.1, vec![key(k)]);
        pointer_frame(&mut app, &ctx, t + 0.2, vec![]);
    }
    let layout = app.settings.layout;
    assert!(layout.left_width > 0 && layout.segments_height > 0, "{layout:?}");
    let (c2, r2) = gaps(&mut app, &ctx);
    assert!((c2.x - column.x - 10.0).abs() <= 1.0, "a 10 px step: {column:?} → {c2:?}");
    assert!((r2.y - rows.y - 10.0).abs() <= 1.0, "a 10 px step: {rows:?} → {r2:?}");
}

#[test]
fn a_remembered_width_wider_than_the_window_leaves_the_content_its_minimum() {
    let mut app = shell_app();
    app.settings.layout.left_width = 5000;
    let ctx = shell_ctx();
    let (_, _, content) = painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })));
    assert!(content.width() >= 300.0, "the content keeps its minimum: {content:?}");
    assert_eq!(app.settings.layout.left_width, 5000, "no gesture — the stored size stays");
}

#[test]
fn a_narrow_window_does_not_overwrite_the_dragged_width() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (column, _) = gaps(&mut app, &ctx);
    drag(&mut app, &ctx, 1.0, column, column + egui::vec2(300.0, 0.0));
    let (wide, _) = gaps(&mut app, &ctx);
    let narrow = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 800.0));
    run_ui(&ctx, egui::RawInput { screen_rect: Some(narrow), ..Default::default() }, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    });
    let (back, _) = gaps(&mut app, &ctx);
    assert!((back.x - wide.x).abs() <= 1.0, "the session size returns: {wide:?} → {back:?}");
}
