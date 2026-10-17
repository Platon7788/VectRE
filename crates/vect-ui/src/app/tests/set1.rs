//! SET-1: Настройки прокручиваются на любом размере окна и экрана; между
//! списками хаба — сплиттер, его доля переживает перезапуск.

use egui_window::{WindowPanel, WindowState};

use super::*;
use crate::app::window_layout::SETTINGS;
use crate::settings::SettingsTab;
use crate::settings::view::{MIN_SIZE, SIZE};

/// Кадр на экране `screen` с событиями `events`.
fn frame_on(
    app: &mut App,
    ctx: &egui::Context,
    screen: egui::Rect,
    events: Vec<egui::Event>,
) -> Vec<egui::epaint::ClippedShape> {
    let input = egui::RawInput { screen_rect: Some(screen), events, ..Default::default() };
    shapes_of(ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }))
}

/// Рамка надписи `text` в кадре (`None` — не нарисована).
fn text_rect(shapes: &[egui::epaint::ClippedShape], text: &str) -> Option<egui::Rect> {
    shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text() == text => Some(s.shape.visual_bounding_rect()),
        _ => None,
    })
}

/// Колесо над точкой `at`, пока прокрутка не успокоится (egui сглаживает
/// колесо по кадрам). Итог — последний кадр.
fn wheel_to_end(
    app: &mut App,
    ctx: &egui::Context,
    screen: egui::Rect,
    at: egui::Pos2,
) -> Vec<egui::epaint::ClippedShape> {
    let wheel = egui::Event::MouseWheel {
        source: egui::MouseWheelSource::Wheel,
        unit: egui::MouseWheelUnit::Point,
        delta: egui::vec2(0.0, -5000.0),
        phase: egui::TouchPhase::Move,
        modifiers: egui::Modifiers::NONE,
    };
    let _ = frame_on(app, ctx, screen, vec![egui::Event::PointerMoved(at), wheel]);
    let mut last = Vec::new();
    for _ in 0..240 {
        last = frame_on(app, ctx, screen, vec![egui::Event::PointerMoved(at)]);
    }
    last
}

/// Настройки на вкладке `tab`, окно — `size` в `pos` (как его
/// восстановил бы `[windows]`, UI-7); итог — App, контекст и рамка окна.
fn settings_at(
    tab: SettingsTab,
    screen: egui::Rect,
    pos: egui::Pos2,
    size: egui::Vec2,
) -> (App, egui::Context, egui::Rect) {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let ctx = shell_ctx();
    let _ = frame_on(&mut app, &ctx, screen, vec![]);
    WindowPanel::set_state(
        &ctx,
        SETTINGS,
        WindowState { pos: Some(pos), size: Some(size), ..Default::default() },
    );
    app.settings_open = true;
    app.settings_tab = tab;
    let _ = frame_on(&mut app, &ctx, screen, vec![]);
    let _ = frame_on(&mut app, &ctx, screen, vec![]);
    let rect = WindowPanel::drawn_rect(&ctx, SETTINGS).expect("the settings window is drawn");
    (app, ctx, rect)
}

/// Последняя надпись вкладки: её нужно достать прокруткой.
fn last_text(app: &App, tab: SettingsTab) -> &'static str {
    let loc = app.locale();
    match tab {
        SettingsTab::Program => loc.t(Key::SettingsAutosaveLogsHint),
        SettingsTab::Projects => loc.t(Key::SettingsAutosaveAutoanalyzeHint),
        SettingsTab::Mcp => loc.t(Key::SettingsAdvanced),
    }
}

/// SET-2 (владелец): флажки индекса функций — в конце вкладки «Проекты»
/// (пишут в `.vectre`), журнал консоли — в конце «Программы»; отдельный
/// `vectre-mcp` свёрнут под «Дополнительно».
#[test]
fn the_index_autosave_is_in_projects_and_the_standalone_server_is_folded() {
    let size = egui::vec2(MIN_SIZE[0], MIN_SIZE[1]);
    let at_end = |tab: SettingsTab| {
        let (mut app, ctx, win) = settings_at(tab, SCREEN, egui::pos2(200.0, 120.0), size);
        let shapes = wheel_to_end(&mut app, &ctx, SCREEN, win.center());
        (app.locale(), shapes)
    };
    let (loc, program) = at_end(SettingsTab::Program);
    let index = loc.t(Key::SettingsAutosaveDiscover);
    assert!(text_rect(&program, loc.t(Key::SettingsAutosaveLogs)).is_some(), "log in «Программа»");
    assert!(text_rect(&program, index).is_none(), "the index flags left «Программа»");
    let (_, projects) = at_end(SettingsTab::Projects);
    assert!(text_rect(&projects, index).is_some(), "the index flags are in «Проекты»");
    let (_, mcp) = at_end(SettingsTab::Mcp);
    assert!(text_rect(&mcp, loc.t(Key::SettingsAdvanced)).is_some(), "«Дополнительно»");
    assert!(
        text_rect(&mcp, loc.t(Key::SettingsMcpCopyUrl)).is_none(),
        "the standalone server is folded by default"
    );
}

#[test]
fn every_settings_tab_scrolls_to_its_last_line_in_a_small_restored_window() {
    // Владелец 2026-10-14: «Программа» уходила за нижний край окна без
    // полосы прокрутки. Окно наименьшего размера (как его вернул бы
    // `[windows]`): последняя строка каждой вкладки сперва за краем, после
    // колеса — целиком внутри окна; ряд вкладок при этом на месте.
    for tab in [SettingsTab::Program, SettingsTab::Projects, SettingsTab::Mcp] {
        let size = egui::vec2(MIN_SIZE[0], MIN_SIZE[1]);
        let (mut app, ctx, win) = settings_at(tab, SCREEN, egui::pos2(200.0, 120.0), size);
        assert!((win.size() - size).length() < 1.0, "{tab:?}: drawn {win:?}");
        let last = last_text(&app, tab);
        let before = frame_on(&mut app, &ctx, SCREEN, vec![]);
        let tab_row = text_rect(&before, app.locale().t(Key::SettingsTabProgram));
        let tab_row = tab_row.expect("the tab row is painted");
        assert!(
            text_rect(&before, last).is_none_or(|r| r.bottom() > win.bottom()),
            "{tab:?}: {last:?} is below the edge before scrolling"
        );
        let after = wheel_to_end(&mut app, &ctx, SCREEN, win.center());
        let r = text_rect(&after, last).unwrap_or_else(|| panic!("{tab:?}: {last:?} painted"));
        assert!(win.contains_rect(r), "{tab:?}: {last:?} at {r:?} inside the window {win:?}");
        let still = text_rect(&after, app.locale().t(Key::SettingsTabProgram));
        assert_eq!(still, Some(tab_row), "{tab:?}: the tab row does not scroll away");
    }
}

#[test]
fn settings_fit_a_640_by_480_screen_and_still_reach_the_bottom() {
    // Маленький экран: окно впервые открыто размером по умолчанию — крейт
    // ужимает его под область окон, а страница прокручивается до конца.
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(640.0, 480.0));
    let size = egui::vec2(SIZE[0], SIZE[1]);
    let (mut app, ctx, win) = settings_at(SettingsTab::Program, screen, egui::pos2(0.0, 0.0), size);
    let area = crate::windows::window_area(&ctx);
    assert!(area.contains_rect(win), "the window {win:?} fits the area {area:?}");
    let last = last_text(&app, SettingsTab::Program);
    let after = wheel_to_end(&mut app, &ctx, screen, win.center());
    let r = text_rect(&after, last).expect("the last hint is painted");
    assert!(win.contains_rect(r), "{r:?} inside {win:?}");
    // Длинное пояснение переносится по ширине окна, а не уходит вправо.
    let memory = app.locale().t(Key::SettingsMemoryHint);
    let all = wheel_to_end(&mut app, &ctx, screen, win.center());
    if let Some(m) = text_rect(&all, memory) {
        assert!(m.right() <= win.right(), "{m:?} wraps inside {win:?}");
    }
}

/// Хаб открыт на экране теста; итог — App, контекст и прямоугольник
/// сплиттера (его зона захвата).
fn hub_with(settings: crate::settings::Settings) -> (App, egui::Context, egui::Rect) {
    let mut app = App::headless(settings, || {});
    app.phase = Phase::Main;
    app.project_open = true;
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let hit = split_rect(&ctx);
    (app, ctx, hit)
}

fn split_rect(ctx: &egui::Context) -> egui::Rect {
    ctx.read_response(project_hub::split_id()).expect("the hub splitter is laid out").rect
}

fn button(pos: egui::Pos2, pressed: bool) -> egui::Event {
    egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    }
}

#[test]
fn the_hub_splitter_drags_persists_and_double_click_resets() {
    let (mut app, ctx, hit) = hub_with(crate::settings::Settings::default());
    assert_eq!(app.settings.layout.hub_split, 0, "never dragged");
    let from = hit.center();
    let to = from + egui::vec2(-120.0, 0.0);
    for events in [
        vec![egui::Event::PointerMoved(from)],
        vec![button(from, true)],
        vec![egui::Event::PointerMoved(from + egui::vec2(-60.0, 0.0))],
        vec![egui::Event::PointerMoved(to)],
        vec![button(to, false)],
    ] {
        let _ = frame_on(&mut app, &ctx, SCREEN, events);
    }
    let away = egui::pos2(5.0, 700.0);
    for _ in 0..2 {
        let _ = frame_on(&mut app, &ctx, SCREEN, vec![egui::Event::PointerMoved(away)]);
    }
    let stored = app.settings.layout.hub_split;
    assert!(
        stored > 0 && stored < project_hub::SPLIT_DEFAULT,
        "a drag left stores a smaller share: {stored}"
    );
    let moved = split_rect(&ctx);
    assert!((moved.center().x - to.x).abs() <= 2.0, "the line follows: {moved:?} vs {to:?}");
    // В файл настроек — и обратно.
    let doc = app.settings.to_document();
    let back = crate::settings::Settings::from_document(&doc);
    assert_eq!(back.layout.hub_split, stored);

    // «Перезапуск»: новый App с теми же настройками — линия там же.
    let (_, _, again) = hub_with(back);
    assert!((again.center().x - moved.center().x).abs() <= 2.0, "{again:?} vs {moved:?}");

    // Двойной щелчок — умолчание (в настройках снова `0`).
    let at = moved.center();
    for _ in 0..2 {
        let _ = frame_on(&mut app, &ctx, SCREEN, vec![button(at, true)]);
        let _ = frame_on(&mut app, &ctx, SCREEN, vec![button(at, false)]);
    }
    // `read_response` — рамки прошлого прохода: ещё кадр после сброса.
    for _ in 0..2 {
        let _ = frame_on(&mut app, &ctx, SCREEN, vec![egui::Event::PointerMoved(away)]);
    }
    assert_eq!(app.settings.layout.hub_split, 0, "double click resets the share");
    let reset = split_rect(&ctx);
    assert!((reset.center().x - from.x).abs() <= 2.0, "{reset:?} vs {from:?}");
}

/// Хаб на экране `screen`, линия дотянута до `x`; итог — кадр, карточка и
/// линия.
fn hub_dragged_to(
    screen: egui::Rect,
    x: f32,
) -> (App, Vec<egui::epaint::ClippedShape>, egui::Rect, egui::Rect) {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.project_open = true;
    let ctx = shell_ctx();
    let _ = frame_on(&mut app, &ctx, screen, vec![]);
    let _ = frame_on(&mut app, &ctx, screen, vec![]);
    let from = split_rect(&ctx).center();
    let to = egui::pos2(x, from.y);
    for events in [
        vec![egui::Event::PointerMoved(from)],
        vec![button(from, true)],
        vec![egui::Event::PointerMoved(to)],
        vec![button(to, false)],
        vec![egui::Event::PointerMoved(egui::pos2(2.0, 2.0))],
    ] {
        let _ = frame_on(&mut app, &ctx, screen, events);
    }
    let shapes = frame_on(&mut app, &ctx, screen, vec![]);
    let card = egui_modal::Modal::card_rect(&ctx, "vect_project_hub_v1").expect("the hub card");
    let line = split_rect(&ctx);
    (app, shapes, card, line)
}

#[test]
fn the_hub_lists_keep_their_columns_at_any_split_on_a_1024_screen() {
    // Владелец: у «Свободных семплов» обрезался «Каталог». Сплиттер не
    // отдаёт списку меньше, чем нужно его колонкам: линия, дотянутая до
    // правого края, оставляет «Каталог» в карточке, до левого — «Состояние»
    // дерева левее линии.
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 768.0));
    let (app, shapes, card, line) = hub_dragged_to(screen, screen.right() - 4.0);
    let folder = app.locale().t(Key::HubColDir);
    let r = text_rect(&shapes, folder).expect("the «Каталог» header is painted");
    assert!(r.left() > line.right() && r.right() <= card.right(), "{r:?}, {line:?}, {card:?}");

    let (app, shapes, card, line) = hub_dragged_to(screen, 4.0);
    let state = app.locale().t(Key::HubColState);
    let r = text_rect(&shapes, state).expect("the «Состояние» header is painted");
    assert!(r.left() >= card.left() && r.right() <= line.left(), "{r:?}, {line:?}, {card:?}");
    let folder = text_rect(&shapes, app.locale().t(Key::HubColDir)).expect("«Каталог»");
    assert!(folder.right() <= card.right(), "{folder:?} in {card:?}");
}

#[test]
fn tab_walks_the_settings_page_and_the_page_follows_the_focus() {
    // Сама egui за фокусом не прокручивает: без `keep_focus_visible` Tab
    // уводил фокус под нижний край маленького окна.
    let size = egui::vec2(MIN_SIZE[0], MIN_SIZE[1]);
    let (mut app, ctx, win) =
        settings_at(SettingsTab::Program, SCREEN, egui::pos2(200.0, 120.0), size);
    let last = last_text(&app, SettingsTab::Program);
    let tab = |pressed| egui::Event::Key {
        key: egui::Key::Tab,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let mut seen = false;
    for _ in 0..160 {
        let _ = frame_on(&mut app, &ctx, SCREEN, vec![tab(true), tab(false)]);
        let mut shapes = Vec::new();
        for _ in 0..3 {
            shapes = frame_on(&mut app, &ctx, SCREEN, vec![]);
        }
        if text_rect(&shapes, last).is_some_and(|r| win.contains_rect(r)) {
            seen = true;
            break;
        }
    }
    assert!(seen, "Tab reaches the last setting and the page scrolls to it");
}
