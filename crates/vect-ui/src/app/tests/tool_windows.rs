//! Полоса инструментов, окна инструментов, хаб и предложение образца на экране.

use super::*;

#[test]
fn tool_strip_chips_sit_centred_in_the_strip_and_their_labels_in_the_chips() {
    // Владелец (скриншот 2026-09-24): подписи чипов не по центру кнопок,
    // кнопки — не по центру полосы; справа — иконки. Мерим: равные поля
    // сверху и снизу у каждой коробки; у текста — заглавная буква по
    // центру коробки (±0.5 px), у иконки — её чернила по центру.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let _ = tool_strip_geometry(&mut app, &ctx);
    let (strip, chips, inks) = tool_strip_geometry(&mut app, &ctx);
    // 2 стрелки + 7 текстовых (UI-2: Граф, C, Hex, Перекрёстки, Строки,
    // Типы, «Окна ▾») + пауза, «Запустить автоанализ» (UIFIX-1: у
    // `shell_app` он ещё не запускался), сохранить, перечитать, поиск.
    assert_eq!(chips.len(), 14, "chips: {chips:?}");
    for chip in &chips {
        let (top, bottom) = (chip.top() - strip.top(), strip.bottom() - chip.bottom());
        assert!((top - bottom).abs() <= 0.5, "chip {chip:?} in {strip:?}: {top} vs {bottom}");
        assert!(top >= 2.0, "the chip has air above it: {top}");
    }
    let labels =
        ["Граф", "C", "Hex", "Перекрёстки", "Строки", "Типы", "Окна ▾", "Запустить автоанализ"];
    let mut seen = 0;
    for (text, ink) in &inks {
        let Some(chip) = chips.iter().find(|c| c.contains(ink.center())) else {
            continue;
        };
        seen += 1;
        let dy = ink.center().y - chip.center().y;
        assert!(dy.abs() <= 0.5, "{text:?}: ink {ink:?} off the chip centre {chip:?} by {dy}");
        let icon = !labels.contains(&text.as_str());
        if icon {
            let dx = ink.center().x - chip.center().x;
            assert!(dx.abs() <= 0.5, "{text:?}: icon off horizontally by {dx}");
        }
    }
    for l in labels {
        assert!(inks.iter().any(|(t, _)| t == l), "{l:?} painted: {inks:?}");
    }
    assert_eq!(seen, 14, "one label per chip: {inks:?}");
    // Одна базовая линия у всех подписей-текстов.
    let baselines: Vec<f32> = inks
        .iter()
        .filter(|(t, _)| labels.contains(&t.as_str()))
        .map(|(_, ink)| ink.bottom())
        .collect();
    let (lo, hi) = baselines.iter().fold((f32::MAX, f32::MIN), |(a, b), &y| (a.min(y), b.max(y)));
    assert!(hi - lo <= 1.0, "labels share one baseline: {baselines:?}");
}

#[test]
fn the_strip_search_button_opens_the_search_window_like_ctrl_f() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (_, chips, inks) = tool_strip_geometry(&mut app, &ctx);
    let icon = ICON_SEARCH.codepoint;
    let ink = inks.iter().find(|(t, _)| t == icon).map(|(_, r)| *r).expect("magnifier painted");
    let chip = *chips.iter().find(|c| c.contains(ink.center())).expect("in a chip");
    assert!(!app.search_open);
    let click = |pressed: bool| egui::Event::PointerButton {
        pos: chip.center(),
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    for events in
        [vec![egui::Event::PointerMoved(chip.center())], vec![click(true)], vec![click(false)]]
    {
        let input = egui::RawInput { events, ..screen_input() };
        ctx.run_ui(input, |ui| app.paint_tools_strip(ui)).drop_without_applying_deltas();
    }
    assert!(app.search_open, "the magnifier opens the search window");
    assert_eq!(Locale::Ru.t(Key::SearchButtonTip), "Поиск (Ctrl+F)");
    assert_eq!(Locale::En.t(Key::SearchButtonTip), "Search (Ctrl+F)");
}

/// Щёлкнуть чип с подписью `label` полосы инструментов; итог — тексты
/// последнего кадра (меню, если чип его открыл).
fn click_strip_chip(app: &mut App, ctx: &egui::Context, label: &str) -> Vec<String> {
    let (_, chips, inks) = tool_strip_geometry(app, ctx);
    let ink = inks.iter().find(|(t, _)| t == label).map(|(_, r)| *r).expect("label painted");
    let chip = *chips.iter().find(|c| c.contains(ink.center())).expect("in a chip");
    let click = |pressed: bool| egui::Event::PointerButton {
        pos: chip.center(),
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    let mut texts = Vec::new();
    for events in [
        vec![egui::Event::PointerMoved(chip.center())],
        vec![click(true)],
        vec![click(false)],
        vec![],
        vec![],
    ] {
        let input = egui::RawInput { events, ..screen_input() };
        texts = painted_texts(&shapes_of(ctx.run_ui(input, |ui| app.paint_tools_strip(ui))));
    }
    texts
}

#[test]
fn the_windows_menu_lists_the_rare_windows_with_their_hotkeys() {
    // UI-2 (UI-TB): Импорты, Экспорты, Диагностики, Поиск, Консоль — в
    // «Окна ▾», у каждого — клавиша; «Отладки» на вкладке PE нет (она
    // только у минидампа); на самой полосе этих чипов больше нет.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (_, _, strip) = tool_strip_geometry(&mut app, &ctx);
    for gone in ["Импорты", "Экспорты", "Диагностики", "Отладка", "Локальные типы"]
    {
        assert!(!strip.iter().any(|(t, _)| t == gone), "{gone:?} left the strip");
    }
    let texts = click_strip_chip(&mut app, &ctx, "Окна ▾");
    for (item, keys) in [
        ("Импорты", "Ctrl+Shift+I"),
        ("Экспорты", "Ctrl+Shift+E"),
        ("Диагностики", "Ctrl+Shift+D"),
        ("Поиск", "Ctrl+F"),
        ("Консоль", "`"),
    ] {
        assert!(texts.iter().any(|t| t == item), "{item:?} in the menu: {texts:?}");
        assert!(texts.iter().any(|t| t == keys), "{keys:?} in the menu: {texts:?}");
    }
    assert!(!texts.iter().any(|t| t == "Отладка"), "no Debug on a PE tab: {texts:?}");
    assert!(!texts.iter().any(|t| t == "Ctrl+Shift+M"), "{texts:?}");
}

#[test]
fn window_hotkeys_toggle_the_rare_windows_through_the_main_menu() {
    // UI-M1: клавиши ловит главное меню в заголовке (полный кадр App), не
    // чип «Окна ▾» и не ручной разбор.
    use crate::app::windows_menu::WindowItem;
    let mut app = shell_app();
    let ctx = shell_ctx();
    let press = |ks: egui::KeyboardShortcut| egui::Event::Key {
        key: ks.logical_key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: ks.modifiers,
    };
    for (item, open) in [
        (WindowItem::Imports, (|a: &App| a.imports_open) as fn(&App) -> bool),
        (WindowItem::Exports, |a: &App| a.exports_open),
    ] {
        assert!(!open(&app));
        let input = egui::RawInput { events: vec![press(item.shortcut())], ..screen_input() };
        run_ui(&ctx, input, |ui| app.ui(ui, &mut egui_host::Frame::detached(true, false)));
        assert!(open(&app), "{item:?} opened by its key");
    }
    let input = egui::RawInput {
        events: vec![press(WindowItem::Diagnostics.shortcut())],
        ..screen_input()
    };
    run_ui(&ctx, input, |ui| app.ui(ui, &mut egui_host::Frame::detached(true, false)));
    assert!(app.diagnostics_window_open(crate::SCRATCH_IMAGE_ID));
    // «Отладка» — только у минидампа: на PE её клавиша ничего не делает.
    let input =
        egui::RawInput { events: vec![press(WindowItem::Debug.shortcut())], ..screen_input() };
    run_ui(&ctx, input, |ui| app.ui(ui, &mut egui_host::Frame::detached(true, false)));
    assert!(!app.debug_open);
}

#[test]
fn local_types_are_now_types_in_both_languages() {
    assert_eq!(Locale::Ru.t(Key::PaneTypes), "Типы");
    assert_eq!(Locale::En.t(Key::PaneTypes), "Types");
}

#[test]
fn tool_windows_paint_icon_and_title_only_while_open() {
    // Каждое окно — на `egui_window::WindowPanel`: в заголовке глиф
    // Material и текст `Key::*Title`; с опущенным флагом окно не
    // рисуется вовсе, и флаг после кадра не трогается.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let closed = frame(&mut app, &ctx);
    set_all_tool_windows(&mut app, true);
    // Первый кадр новой `Area` у egui — sizing pass с невидимым
    // painter'ом (`area.rs`: `sizing_pass = state.is_none()`); фигуры
    // берут со второго.
    let _ = frame(&mut app, &ctx);
    let open = frame(&mut app, &ctx);
    let titles = tool_window_titles(&app);
    for (title, icon) in &titles {
        assert_eq!(
            text_count(&open, title),
            text_count(&closed, title) + 1,
            "title {title:?} is painted once more while the window is open"
        );
        assert_eq!(
            text_count(&open, icon),
            text_count(&closed, icon) + 1,
            "the icon of {title:?} is painted in its title bar"
        );
    }
    assert!(app.console_open && app.graph_open && app.c_open && app.hex_open);
    assert!(app.xrefs_open && app.imports_open && app.exports_open && app.types_open);
    assert!(app.search_open && app.rename.is_some() && app.settings_open);

    set_all_tool_windows(&mut app, false);
    let closed_again = frame(&mut app, &ctx);
    for (title, icon) in &titles {
        assert_eq!(text_count(&closed_again, title), text_count(&closed, title), "{title:?}");
        assert_eq!(text_count(&closed_again, icon), text_count(&closed, icon), "{title:?}");
    }
}

/// EXT-1: F3 переключает окно графа, но не под указателем над окном
/// профайлера — там F3 — поиск зоны egui-prof.
#[test]
fn f3_toggles_the_graph_except_over_the_profiler_window() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    assert!(!app.graph_open);
    let _ = key_frame(&mut app, &ctx, egui::Key::F3);
    assert!(app.graph_open, "F3 opens the graph");
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique("vect_profiler.hovered"), true));
    assert!(crate::profiling::pointer_over_window(&ctx));
    let _ = key_frame(&mut app, &ctx, egui::Key::F3);
    assert!(app.graph_open, "F3 over the profiler is the profiler's");
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique("vect_profiler.hovered"), false));
    let _ = key_frame(&mut app, &ctx, egui::Key::F3);
    assert!(!app.graph_open, "away from it F3 is the graph's again");
}

#[test]
fn settings_window_paints_its_tabs_and_closes_via_the_flag() {
    // «Настройки» — окно на `egui_window` (иконка ICON_SETTINGS, заголовок
    // `Key::SettingsTitle`), не модалка: вкладки Программа / Проекты / MCP
    // внутри, опущенный флаг убирает окно, Esc тоже (SET-2).
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let ctx = shell_ctx();
    let closed = frame(&mut app, &ctx);
    app.settings_open = true;
    let _ = frame(&mut app, &ctx);
    let open = frame(&mut app, &ctx);
    let loc = app.locale();
    let title = loc.t(Key::SettingsTitle);
    assert_eq!(text_count(&open, title), text_count(&closed, title) + 1);
    let icon = ICON_SETTINGS.codepoint;
    assert_eq!(text_count(&open, icon), text_count(&closed, icon) + 1, "icon in the title bar");
    for key in [Key::SettingsTabProgram, Key::SettingsTabProjects, Key::SettingsMcp] {
        let tab = loc.t(key);
        assert_eq!(text_count(&open, tab), text_count(&closed, tab) + 1, "tab {tab:?}");
    }
    // SET-2 (владелец): Esc закрывает окно, как Импорты / Поиск / Типы.
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    let _ = frame(&mut app, &ctx);
    assert!(!app.settings_open, "Esc closes the settings window");
    assert_eq!(app.nav.selected, NavItem::Workspace);

    let again = frame(&mut app, &ctx);
    assert_eq!(text_count(&again, title), text_count(&closed, title));
    assert_eq!(text_count(&again, icon), text_count(&closed, icon));
}

#[test]
fn project_hub_paints_its_footer_and_escape_cancels_it() {
    // «Проект» — `egui_modal::Modal`: заголовок `Key::ProjectTitle`, в
    // футере Отмена / Принять, панели «Проекты» и «Свободные семплы»;
    // Esc — это Отмена. Отложенные правки Esc без вопроса не бросает.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.project_open = true;
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let open = painted_texts(&frame(&mut app, &ctx));
    let loc = app.locale();
    for key in [Key::ProjectTitle, Key::HubAccept, Key::HubCancel] {
        let t = loc.t(key);
        assert!(open.iter().any(|p| p == t), "{t:?} painted: {open:?}");
    }
    for key in [Key::HubProjects, Key::HubFreeSamples] {
        let t = loc.t(key);
        assert!(open.iter().any(|p| p.starts_with(t)), "{t:?} pane painted: {open:?}");
    }
    assert!(app.project_open);
    assert_eq!(app.nav.selected, NavItem::Workspace);

    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(!app.project_open, "Esc closes the hub");

    app.project_open = true;
    app.project_modal.stage_free_for_test(PathBuf::from("C:/samples/a.exe"));
    assert_eq!(app.project_modal.pending(), 1);
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.project_open, "pending edits: Esc asks before discarding them");
    assert_eq!(app.project_modal.pending(), 1, "…and keeps them meanwhile");
}

#[test]
fn enter_accepts_the_project_hub_unless_a_field_is_being_edited() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.project_open = true;
    let ctx = shell_ctx();
    // Первый кадр — sizing pass, якорь по центру ставит карточку по
    // размеру прошлого кадра — с третьего она стоит на месте (списки
    // панелей — ровно `LIST_H`, см. `project_hub::panes::list_frame`), и
    // позиции фигур годятся для клика.
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let settled = frame(&mut app, &ctx);
    let hint = app.locale().t(Key::HubFilterHint);
    let field_of = |shapes: &[egui::epaint::ClippedShape]| {
        shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == hint => {
                    Some(t.pos + t.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("the filter field is painted")
    };
    let field = field_of(&settled);
    assert_eq!(field_of(&frame(&mut app, &ctx)), field, "the card does not drift");

    // Клик в поле фильтра даёт ему фокус; Enter теперь принадлежит
    // полю, а не «Принять».
    let modifiers = egui::Modifiers::default();
    let button = egui::PointerButton::Primary;
    let pointer = |events: Vec<egui::Event>, t: f64| egui::RawInput {
        screen_rect: Some(SCREEN),
        events,
        time: Some(t),
        ..Default::default()
    };
    run_ui(&ctx, pointer(vec![egui::Event::PointerMoved(field)], 2.0), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    });
    let press = egui::Event::PointerButton { pos: field, button, pressed: true, modifiers };
    run_ui(&ctx, pointer(vec![press], 2.1), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    });
    let release = egui::Event::PointerButton { pos: field, button, pressed: false, modifiers };
    run_ui(&ctx, pointer(vec![release], 2.2), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    });
    assert!(ctx.text_edit_focused(), "the click focused the filter field");
    let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
    assert!(app.project_open, "Enter while editing does not accept the hub");

    // Без фокуса в поле Enter — «Принять».
    ctx.memory_mut(|m| m.stop_text_input());
    let _ = frame(&mut app, &ctx);
    assert!(!ctx.egui_wants_keyboard_input());
    let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
    assert!(!app.project_open, "Enter accepts the hub");
}

#[test]
fn sample_offer_paints_the_facts_and_enter_starts_autoanalyze() {
    // «Образ открыт» — `egui_modal::Modal` с иконкой Info: имя образа и
    // факты в теле, в футере «Не сейчас» / «Анализировать»; Enter —
    // «Анализировать».
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.sample_offer = Some(offer_for_test());
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let open = painted_texts(&frame(&mut app, &ctx));
    let loc = app.locale();
    for t in [
        loc.t(Key::SampleOfferTitle),
        loc.t(Key::SampleOfferAuto),
        loc.t(Key::SampleOfferLater),
        loc.t(Key::SampleOfferLabelEntry),
        "0x140001000",
    ] {
        assert!(open.iter().any(|p| p == t), "{t:?} painted: {open:?}");
    }
    assert!(app.sample_offer.is_some());

    let id = crate::SCRATCH_IMAGE_ID;
    let _ = key_frame(&mut app, &ctx, egui::Key::Enter);
    assert!(app.sample_offer.is_none(), "Enter dismisses the offer");
    assert!(app.analysis_unlocked.contains(&id));
    assert!(app.pending_autoanalyze.contains(&id), "…with autoanalyze queued");
}

#[test]
fn escape_defers_the_sample_offer_without_autoanalyze() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.sample_offer = Some(offer_for_test());
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let id = crate::SCRATCH_IMAGE_ID;
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.sample_offer.is_none(), "Esc is «Не сейчас»");
    assert!(app.analysis_unlocked.contains(&id), "the sample is unlocked either way");
    assert!(!app.pending_autoanalyze.contains(&id), "…but nothing is queued");
}

#[test]
fn catalog_tool_windows_paint_without_a_window() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.imports_open = true;
    app.exports_open = true;
    app.types_open = true;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
    app.view.set_catalog(
        crate::SCRATCH_IMAGE_ID,
        vec![crate::view::ImportRow {
            iat_addr: 0x1400_3000,
            ordinal: None,
            name: "GetProcAddress".into(),
            library: "KERNEL32.dll".into(),
            delay: false,
            importer: None,
        }],
        vec![crate::view::ExportRow {
            name: "DriverEntry".into(),
            aliases: Vec::new(),
            addr: 0x1400_1000,
            ordinal: 1,
            is_entry: true,
        }],
        Ok(vec![crate::view::TypeRow {
            id: 1,
            name: "point".into(),
            size: 8,
            kind: crate::view::LocalTypeKind::Struct,
            definition: "00000000 struct point  // sizeof=0x8\n{\n00000000   int32_t x;\n};\n"
                .into(),
        }]),
    );
    let ctx = shell_ctx();
    // Первый кадр новой `Area` — sizing pass с невидимым painter'ом.
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(app.imports_open && app.exports_open && app.types_open);
    // Три каталога: Импорты (дерево DLL→импорт на `virtual_tree`;
    // индент рисует сам виджет, cell возвращает чистое имя),
    // Экспорты и Типы — таблицы на `virtual_table`.
    for t in [
        "KERNEL32.dll  (1)",
        "GetProcAddress",
        "DriverEntry",
        "[main entry]",
        "point",
        "00000008",
        "00000000 struct point  // sizeof=0x8",
    ] {
        assert!(texts.iter().any(|s| s == t), "{t:?} painted: {texts:?}");
    }
    let tables = &app.tables[&crate::SCRATCH_IMAGE_ID];
    assert_eq!(tables.imports.sort(), Some((crate::catalog_rows::IMP_COL_IAT, true)));
    assert_eq!(tables.imports.filter(), "", "the Imports widget never filters");
    assert_eq!(tables.selected_type, Some(1), "the first type is selected, per image");
    assert_eq!(tables.types.selected().collect::<Vec<_>>(), vec![0]);
}

#[test]
fn default_app_does_not_paint_c_without_a_tab() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    assert!(!app.c_open);
    assert!(app.view.current_tab().is_none());
    let ctx = shell_ctx();
    assert!(!c_window_painted(&mut app, &ctx), "C must not paint on an empty workspace");
    assert!(!app.c_open);
    assert!(app.view.current_tab().is_none());
}

#[test]
fn c_open_does_not_paint_c_without_a_tab() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.c_open = true;
    assert!(app.view.current_tab().is_none());
    let ctx = shell_ctx();
    assert!(
        !c_window_painted(&mut app, &ctx),
        "C stays hidden while only the project hub is visible"
    );
    // …и рисуется, как только появляется вкладка.
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    assert!(c_window_painted(&mut app, &ctx), "C paints once a tab is current");
}

#[test]
fn workspace_paints_on_nxt_dark_without_a_window() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let ctx = egui::Context::default();
    vect_theme::install_fonts(&ctx);
    egui_icons::install(&ctx);
    vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
    ctx.run_ui(egui::RawInput::default(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })
    .drop_without_applying_deltas();
    assert_eq!(app.nav.selected, NavItem::Workspace);
    assert_eq!(ctx.global_style().visuals.panel_fill, vect_theme::NXT_DARK.ground.to_color32());
}
