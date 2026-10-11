//! UIA-1: рамы окон по текущему API egui-window — центр «Настроек»,
//! забытые окна закрытой вкладки, Esc у окон-справочников, черновик
//! восстановления на общей раме.

use egui_window::WindowPanel;

use super::*;

/// Окна строк и диагностик закрытой вкладки забыты (место, размер), а не
/// копятся в `ctx.data` до конца сессии.
#[test]
fn closing_a_tab_forgets_its_strings_and_diagnostics_windows() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let id = crate::SCRATCH_IMAGE_ID;
    assert!(app.open_strings_window() && app.open_diagnostics_window());
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let strings = crate::strings_window::window_id(id);
    let diagnostics = crate::diagnostics_window::window_id(id);
    assert!(WindowPanel::state(&ctx, strings).is_some(), "the strings window was shown");
    assert!(WindowPanel::state(&ctx, diagnostics).is_some(), "the diagnostics window was shown");

    app.close_sample_tab(id);
    let _ = frame(&mut app, &ctx);
    assert_eq!(WindowPanel::state(&ctx, strings), None);
    assert_eq!(WindowPanel::state(&ctx, diagnostics), None);
    assert!(app.forgotten_windows.is_empty());
}

/// «Настройки» при первом открытии — по центру области окон (под
/// заголовком программы), без ручного расчёта от `viewport`.
#[test]
fn settings_open_centred_in_the_window_area() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    app.settings_open = true;
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let state = WindowPanel::state(&ctx, "vect_settings_window_v1").expect("shown");
    let (pos, size) = (state.pos.expect("pos"), state.size.expect("size"));
    let centre = pos + size / 2.0;
    let area = crate::windows::window_area(&ctx);
    assert!((centre.x - area.center().x).abs() <= 1.0, "{centre:?} vs {area:?}");
    assert!((centre.y - area.center().y).abs() <= 1.0, "{centre:?} vs {area:?}");
}

/// Esc закрывает окно-справочник (Импорты), но не рабочее окно рядом с
/// листингом (граф).
#[test]
fn escape_closes_reference_windows_but_not_working_ones() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    app.imports_open = true;
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(!app.imports_open, "Esc closes the imports window");

    app.graph_open = true;
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.graph_open, "Esc leaves the graph alone");
}

/// Черновик восстановления — на общей раме: иконка и заголовок в шапке,
/// текст на языке интерфейса; крестика нет — его не закрыть мимо кнопок.
#[test]
fn the_recovery_draft_window_uses_the_tool_window_frame() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    app.on_listing_frame(
        crate::SCRATCH_IMAGE_ID,
        crate::listing_pane::PaneOutput {
            events: egui_listing::ListingEvents {
                edit_interrupted: Some(egui_listing::EditInterrupted {
                    reason: egui_listing::EditInterruptionReason::Offscreen,
                    draft: egui_listing::EditContext {
                        line: 0,
                        address: Some(0x1400_1000),
                        role: egui_listing::EditableRole::Comment,
                        symbol: None,
                        token: None,
                        old: Default::default(),
                        buffer: "draft".into(),
                        focus_pending: false,
                    },
                }),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    let title = Locale::Ru.t(Key::RecoveryTitle);
    assert_eq!(text_count(&shapes, title), 1, "the title is painted in the title bar");
    let icon = egui_material_icons::icons::ICON_EDIT_NOTE.codepoint;
    assert_eq!(text_count(&shapes, icon), 1, "with the tool-window icon");
    let state = WindowPanel::state(&ctx, "vect_listing_recovery_v1").expect("an egui-window");
    assert!(state.pos.is_some());
    assert_eq!(app.listing_recovery.len(), 1, "painting keeps the draft");
}
