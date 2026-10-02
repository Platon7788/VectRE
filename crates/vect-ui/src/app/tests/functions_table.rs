//! Таблица Функций: фильтр, сортировка, выбор, прокрутка.

use super::*;

#[test]
fn the_functions_table_takes_its_filter_and_sort_from_the_per_image_state() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let base = 0x1400_0000;
    app.view.set_functions(
        crate::SCRATCH_IMAGE_ID,
        vec![
            crate::view::FunctionRow::folded(base + 0x2000, base, Some("b"), None),
            crate::view::FunctionRow::folded(base + 0x1000, base, Some("a"), None),
        ],
        None,
    );
    app.function_filter = "  A ".into();
    let ctx = shell_ctx();
    let texts = painted_texts(&frame(&mut app, &ctx));
    let table = functions_table(&app);
    assert_eq!(table.filter(), "a", "the widget gets the normalized filter");
    assert_eq!(table.sort(), Some((crate::vtable::FN_COL_START, true)), "by Start by default");
    assert!(texts.iter().any(|t| t == "a"), "'A' matches the row named 'a': {texts:?}");
    assert!(!texts.iter().any(|t| t == "b"), "…and hides 'b': {texts:?}");
    // Разрядность — вкладки (64), не догадка по адресам ниже 4 GiB.
    assert!(texts.iter().any(|t| t == "0000000014001000"), "16-digit VA: {texts:?}");
}

#[test]
fn changing_the_sort_does_not_bump_the_functions_version() {
    let mut app = shell_app();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let version = app.view.functions_version(crate::SCRATCH_IMAGE_ID);
    let sort = Some((crate::vtable::FN_COL_NAME, false));
    app.tables.get_mut(&crate::SCRATCH_IMAGE_ID).unwrap().functions.set_sort(sort);
    let _ = frame(&mut app, &ctx);
    assert_eq!(app.view.functions_version(crate::SCRATCH_IMAGE_ID), version);
    assert_eq!(functions_table(&app).sort(), sort, "the sort lives in the table state");
}

#[test]
fn the_table_selection_follows_select_function_and_a_row_click_selects_the_function() {
    let mut app = shell_app();
    let a = main_row();
    let b = crate::view::FunctionRow::folded(0x1400_2000, 0x1400_0000, Some("second"), None);
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone(), b.clone()], None);
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    assert_eq!(app.view.current_rva(), Some(a.rva));
    assert_eq!(functions_table(&app).selected().collect::<Vec<_>>(), vec![0]);

    // Selection from outside the table (listing, navigator, search).
    assert!(app.view.select_function(b.rva));
    let _ = frame(&mut app, &ctx);
    assert_eq!(functions_table(&app).selected().collect::<Vec<_>>(), vec![1]);
    assert_eq!(app.tables[&crate::SCRATCH_IMAGE_ID].synced_rva, Some(b.rva));

    // A click through the events path: the function is selected and the
    // listing goes to it; the sync mark moves with it (no scroll jump).
    let id = crate::SCRATCH_IMAGE_ID;
    app.handle_function_events(id, &ev_click(0));
    assert_eq!(app.view.current_rva(), Some(a.rva));
    assert_eq!(pending_goto(&app), Some(a.addr));
    assert_eq!(app.tables[&id].synced_rva, Some(a.rva));
    assert!(app.rename.is_none());

    // Enter does the same as a click.
    app.handle_function_events(id, &ev_activate(1));
    assert_eq!(app.view.current_rva(), Some(b.rva));
    assert_eq!(pending_goto(&app), Some(b.addr));

    // A double click opens the rename dialog on that function.
    app.handle_function_events(id, &ev_double(0));
    let r = app.rename.as_ref().expect("rename dialog");
    assert_eq!((r.rva, r.text.as_str()), (a.rva, "main"));
}

#[test]
fn the_functions_table_stays_put_while_snapshots_arrive() {
    // Autoanalyze lands one snapshot at a time; the table must neither
    // re-sort nor drift: the selected first function stays painted at
    // the top frame after frame, without any input.
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = (0..200u64)
        .map(|i| {
            crate::view::FunctionRow::folded(
                base + 0x1000 + i * 0x40,
                base,
                Some(&format!("f_{i:03}")),
                None,
            )
        })
        .collect();
    app.view.set_functions(id, rows, None);
    assert_eq!(app.view.current_rva(), Some(0x1000));
    let version = app.view.functions_version(id);
    let ctx = shell_ctx();
    for step in 0..6u64 {
        let texts = painted_texts(&frame(&mut app, &ctx));
        assert!(texts.iter().any(|t| t == "f_000"), "frame {step}: first row visible: {texts:?}");
        assert!(!texts.iter().any(|t| t == "f_199"), "frame {step}: last row not visible");
        for i in step * 10..step * 10 + 10 {
            app.view.set_snapshot(id, 0x1000 + i * 0x40, light_snapshot());
        }
    }
    assert_eq!(app.view.functions_version(id), version, "no snapshot bumped the key");
}

#[test]
fn a_segment_row_click_through_the_table_events_moves_the_listing() {
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    app.sample_sections.insert(
        id,
        vec![
            section(".text", 0x1400_1000, 0x1400_2000),
            section(".rdata", 0x1400_5000, 0x1400_6000),
        ],
    );
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let segments = |app: &App| app.tables[&id].segments.selected().collect::<Vec<_>>();
    assert_eq!(segments(&app), vec![0], "the current function is in .text");

    // Click on `.rdata` (no functions): the listing goes to its start,
    // the selected row follows the listing position on the next frame.
    app.handle_segment_events(id, &ev_click(1));
    assert_eq!(pending_goto(&app), Some(0x1400_5000));
    assert_eq!(app.view.highlighted_listing_addrs(), &[0x1400_5000]);
    assert!(!app.hex_open);
    let _ = frame(&mut app, &ctx);
    assert_eq!(segments(&app), vec![1]);

    // Enter on `.text`: back to its first function.
    app.handle_segment_events(id, &ev_activate(0));
    assert_eq!(pending_goto(&app), Some(0x1400_1000));
    let _ = frame(&mut app, &ctx);
    assert_eq!(segments(&app), vec![0]);
}

#[test]
fn clicking_the_current_function_brings_the_segments_selection_back_to_its_segment() {
    // После клика по сегменту данных функция осталась текущей; клик (или
    // Enter) по ней в Функциях ставит позицию листинга на её старт — как
    // `jump_to_section` — и Сегменты снова показывают `.text`.
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    app.sample_sections.insert(
        id,
        vec![
            section(".text", 0x1400_1000, 0x1400_2000),
            section(".rdata", 0x1400_5000, 0x1400_6000),
        ],
    );
    let ctx = shell_ctx();
    let segments = |app: &App| app.tables[&id].segments.selected().collect::<Vec<_>>();
    let _ = frame(&mut app, &ctx);
    app.handle_segment_events(id, &ev_click(1));
    let _ = frame(&mut app, &ctx);
    assert_eq!(segments(&app), vec![1]);
    assert_eq!(app.view.current_rva(), Some(main_row().rva), "still the current function");

    app.handle_function_events(id, &ev_click(0));
    assert_eq!(app.view.highlighted_listing_addrs(), &[main_row().addr]);
    assert_eq!(pending_goto(&app), Some(main_row().addr));
    let _ = frame(&mut app, &ctx);
    assert_eq!(segments(&app), vec![0], "the listing position is back in .text");

    app.handle_segment_events(id, &ev_click(1));
    app.handle_function_events(id, &ev_activate(0));
    let _ = frame(&mut app, &ctx);
    assert_eq!(segments(&app), vec![0], "Enter does the same");
}

#[test]
fn clearing_the_filter_scrolls_the_table_back_to_the_selected_function() {
    // Выбранная функция отфильтрована — `scroll_to_row` уходит впустую;
    // после снятия фильтра таблица должна снова подъехать к ней, а не
    // остаться на нулевой прокрутке, куда её прижал короткий список.
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = (0..200u64)
        .map(|i| {
            crate::view::FunctionRow::folded(
                base + 0x1000 + i * 0x40,
                base,
                Some(&format!("f_{i:03}")),
                None,
            )
        })
        .collect();
    app.view.set_functions(id, rows, None);
    assert!(app.view.select_function(0x1000 + 150 * 0x40));
    let ctx = shell_ctx();
    let visible = |texts: &[String], name: &str| texts.iter().any(|t| t == name);

    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(visible(&texts, "f_150") && !visible(&texts, "f_000"), "centred on f_150");

    app.function_filter = "f_00".into();
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(visible(&texts, "f_000") && !visible(&texts, "f_150"), "f_150 filtered out");

    app.function_filter.clear();
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(
        visible(&texts, "f_150") && !visible(&texts, "f_000"),
        "back at the selected function after the filter is cleared: {texts:?}"
    );
}

#[test]
fn the_functions_name_column_never_collapses_in_the_default_left_column() {
    // Владелец: в панели 260 px три правые колонки съедали всю ширину, и
    // «Имя» схлопывалась в ноль — имён не видно. Теперь колонка по
    // умолчанию 400 px, а «Имя» не уже 140 px: имя первой строки рисуется
    // целиком (без «…») левее колонки «Старт».
    let mut app = shell_app();
    let ctx = shell_ctx();
    let shapes = frame(&mut app, &ctx);
    let start_x = header_x(&shapes, app.locale().t(Key::ColStart));
    let names: Vec<egui::Rect> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "main" => {
                Some(s.shape.visual_bounding_rect())
            }
            _ => None,
        })
        .collect();
    assert!(
        names.iter().any(|r| r.width() > 0.0 && r.right() < start_x),
        "the name 'main' is painted whole in the Name column, left of Start at {start_x}: {names:?}"
    );
}
