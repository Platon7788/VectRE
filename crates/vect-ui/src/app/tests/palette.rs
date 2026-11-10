//! Ctrl+K — палитра команд (`app/palette.rs`): открытие, выполнение
//! команды по фильтру и Enter, закрытие по Esc, выбор вкладки.

use super::*;

/// Кадр с событиями `events`.
fn events_frame(app: &mut App, ctx: &egui::Context, events: Vec<egui::Event>) {
    let input = egui::RawInput { screen_rect: Some(SCREEN), events, ..Default::default() };
    let _ = shapes_of(ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
}

/// Нажатие и отпускание `key` с `modifiers` в одном кадре.
fn press(key: egui::Key, modifiers: egui::Modifiers) -> Vec<egui::Event> {
    [true, false]
        .into_iter()
        .map(|pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        })
        .collect()
}

fn ctrl_k() -> Vec<egui::Event> {
    press(egui::Key::K, egui::Modifiers::COMMAND)
}

fn open_palette(app: &mut App, ctx: &egui::Context) {
    for _ in 0..2 {
        events_frame(app, ctx, vec![]);
    }
    events_frame(app, ctx, ctrl_k());
    events_frame(app, ctx, vec![]);
    assert!(app.palette_open(), "Ctrl+K opens the palette");
}

#[test]
fn ctrl_k_runs_a_menu_command_by_filter_and_enter() {
    let mut app = shell_app();
    app.settings.application.language = Locale::En;
    let ctx = shell_ctx();
    open_palette(&mut app, &ctx);
    assert!(!app.hex_open);
    events_frame(&mut app, &ctx, vec![egui::Event::Text("Hex".into())]);
    events_frame(&mut app, &ctx, press(egui::Key::Enter, egui::Modifiers::NONE));
    assert!(app.hex_open, "Enter runs the menu's Hex command");
    assert!(!app.palette_open(), "a run command closes the palette");
}

#[test]
fn esc_with_an_empty_query_closes_and_with_a_query_clears() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    open_palette(&mut app, &ctx);
    events_frame(&mut app, &ctx, vec![egui::Event::Text("zz".into())]);
    events_frame(&mut app, &ctx, press(egui::Key::Escape, egui::Modifiers::NONE));
    assert!(app.palette_open(), "the first Esc clears the query");
    events_frame(&mut app, &ctx, press(egui::Key::Escape, egui::Modifiers::NONE));
    assert!(!app.palette_open(), "Esc on an empty query closes");
}

#[test]
fn the_palette_switches_sample_tabs() {
    let mut app = shell_app();
    app.view.add_scratch(scratch_tab_id("bar.exe", 77));
    app.analysis_unlocked.insert(77);
    assert!(app.view.select_tab(crate::SCRATCH_IMAGE_ID));
    let ctx = shell_ctx();
    open_palette(&mut app, &ctx);
    events_frame(&mut app, &ctx, vec![egui::Event::Text("bar.exe".into())]);
    events_frame(&mut app, &ctx, press(egui::Key::Enter, egui::Modifiers::NONE));
    assert_eq!(app.view.current_tab(), Some(77));
}

#[test]
fn a_blocking_modal_keeps_ctrl_k_out() {
    let mut app = shell_app();
    app.project_open = true;
    let ctx = shell_ctx();
    for _ in 0..2 {
        events_frame(&mut app, &ctx, vec![]);
    }
    events_frame(&mut app, &ctx, ctrl_k());
    assert!(!app.palette_open(), "the project hub owns the keyboard");
}
