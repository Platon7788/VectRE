//! UIA-3: вкладки образцов в App — Ctrl+W и меню вкладки идут через наше
//! подтверждение; несколько вкладок — одно подтверждение на всех.

use super::*;
use crate::confirm::ConfirmKind;

/// Shell с тремя вкладками: 1, 2, 3 (текущая — 3).
fn three_tabs() -> App {
    let mut app = shell_app();
    for (id, name) in [(1, "a.exe"), (2, "b.exe"), (3, "c.exe")] {
        app.view.add_scratch(scratch_tab_id(name, id));
        app.analysis_unlocked.insert(id);
    }
    app
}

fn ctrl_key_frame(app: &mut App, ctx: &egui::Context, key: egui::Key) {
    let ctrl = egui::Modifiers::COMMAND;
    let input = egui::RawInput {
        events: vec![
            egui::Event::ModifiersChanged(ctrl),
            egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: ctrl,
            },
            egui::Event::Key {
                key,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: ctrl,
            },
        ],
        ..screen_input()
    };
    ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })
    .drop_without_applying_deltas();
}

#[test]
fn ctrl_w_asks_to_close_the_current_tab_and_ctrl_digit_switches() {
    let mut app = three_tabs();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    ctrl_key_frame(&mut app, &ctx, egui::Key::W);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::CloseTab { image_id: 3 }));
    assert!(app.tab_open(3), "nothing closes before the confirmation");
    app.confirm.close();
    // Кадр без модалки: клавиши полосы под модальным слоем не работают.
    let _ = frame(&mut app, &ctx);
    ctrl_key_frame(&mut app, &ctx, egui::Key::Num2);
    let _ = frame(&mut app, &ctx);
    assert_eq!(
        app.view.current_tab(),
        Some(1),
        "Ctrl+2 — the second tab in the strip (foo.exe, a.exe, …)"
    );
}

#[test]
fn several_tabs_are_confirmed_once_and_dirty_ones_offer_save() {
    let mut app = three_tabs();
    app.request_close_tabs(vec![1, 2]);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::CloseTabs { image_ids: vec![1, 2], dirty: 0 }));
    app.dirty_tabs.insert(2);
    app.request_close_tabs(vec![2]);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::CloseTabDirty { image_id: 2 }));
    app.request_close_tabs(vec![1, 2]);
    assert_eq!(app.confirm.kind, Some(ConfirmKind::CloseTabs { image_ids: vec![1, 2], dirty: 1 }));

    // Enter — «Сохранить» (основная кнопка при несохранённом): обе вкладки
    // закрыты, третья осталась.
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
    let _ = frame(&mut app, &ctx);
    assert!(!app.tab_open(1) && !app.tab_open(2), "both closed");
    assert!(app.tab_open(3));
    assert!(!app.confirm.open);
}
