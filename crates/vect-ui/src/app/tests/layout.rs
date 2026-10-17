//! Раскладка оболочки: колонки, рамки, заголовки, ширина адресов.

use super::*;

#[test]
fn the_left_column_and_the_content_are_separated_by_the_gap_with_the_line_and_grip_inside() {
    // Владелец: вертикальный сплиттер — такой же, как горизонтальный
    // между блоками: от рамок колонки до рамки контента ровно `LEFT_GAP`,
    // в зазоре ничего, кроме линии сплиттера в покое (UI-2, 1 px тона
    // `splitter`) и грипа «⋮» на ней по центру высоты. Всё — по
    // нарисованным фигурам, не по геометрии панели.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    let (segments, functions, content) = painted_boxes(&shapes);
    let gap = f32::from(LEFT_GAP);
    let column_right = segments.right().max(functions.right());
    let gap_rect = egui::Rect::from_min_max(
        egui::pos2(column_right, segments.top()),
        egui::pos2(content.left(), functions.bottom()),
    );
    // Внутренность зазора — без его собственных рёбер, на которых
    // лежат рамки блоков и заливки панелей.
    let interior = gap_rect.shrink2(egui::vec2(0.5, 0.0));
    let rest = crate::theme::dock_theme().splitter;
    // Линия сплиттера в покое (DOCK-1: `egui_docking::splitter` рисует её
    // залитым прямоугольником) — вертикальная полоса `LINE` тона покоя.
    let is_line = |r: &egui::epaint::RectShape| {
        r.fill == rest && r.rect.width() == crate::splitter::LINE && r.rect.height() > 100.0
    };
    let intruders: Vec<egui::Rect> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            // Прозрачные рамки панелей (`Frame::NONE`) не видны — не в счёт.
            egui::Shape::Rect(r)
                if r.rect.intersects(interior)
                    && !is_line(r)
                    && (r.fill != egui::Color32::TRANSPARENT
                        || (r.stroke.width > 0.0
                            && r.stroke.color != egui::Color32::TRANSPARENT)) =>
            {
                Some(r.rect)
            }
            _ => None,
        })
        .collect();
    let mut dots: Vec<egui::Pos2> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Circle(c) if gap_rect.contains_rect(s.shape.visual_bounding_rect()) => {
                Some(c.center)
            }
            _ => None,
        })
        .collect();

    assert!(
        (content.left() - column_right - gap).abs() <= 0.5,
        "{segments:?} {functions:?} | {content:?}"
    );
    assert!(intruders.is_empty(), "rects inside the gap {gap_rect:?}: {intruders:?}");
    let lines: Vec<f32> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r)
                if is_line(r) && gap_rect.x_range().contains(r.rect.center().x) =>
            {
                Some(r.rect.center().x)
            }
            _ => None,
        })
        .collect();
    assert_eq!(lines.len(), 1, "one splitter line at rest in the gap: {lines:?}");
    assert!((lines[0] - gap_rect.center().x).abs() <= 0.5, "line at mid-gap: {lines:?}");
    assert_eq!(dots.len(), 3, "three grip dots inside the gap {gap_rect:?}: {dots:?}");
    dots.sort_by(|a, b| a.y.total_cmp(&b.y));
    let x = gap_rect.center().x;
    assert!(dots.iter().all(|c| (c.x - x).abs() <= 0.5), "vertical, centred: {dots:?}");
    assert!((dots[1].y - gap_rect.center().y).abs() <= 0.5, "mid-height: {dots:?}");
    assert_eq!(dots[1].y - dots[0].y, crate::shell::GRIP_STEP);
    assert_eq!(dots[2].y - dots[1].y, crate::shell::GRIP_STEP);
}

#[test]
fn the_content_box_is_framed_level_with_the_left_boxes() {
    // Макет: контент — такой же блок в рамке 1 px, верх вровень с верхом
    // «Сегментов», низ — с низом «Функций», от колонки — зазор с грипом,
    // 6 px до правого края окна; линии на рёбрах рамки не двоятся.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    let (segments, functions, content) = painted_boxes(&shapes);
    let tall_vlines: Vec<f32> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::LineSegment { points, .. }
                if points[0].x == points[1].x && (points[0].y - points[1].y).abs() > 100.0 =>
            {
                Some(points[0].x)
            }
            _ => None,
        })
        .collect();

    assert!((content.top() - segments.top()).abs() <= 0.5, "level tops: {segments:?} {content:?}");
    assert!(
        (content.bottom() - functions.bottom()).abs() <= 0.5,
        "level bottoms: {functions:?} {content:?}"
    );
    let column_right = segments.right().max(functions.right());
    assert!((content.left() - column_right - f32::from(LEFT_GAP)).abs() <= 0.5, "{content:?}");
    assert!((content.right() - (SCREEN.right() - f32::from(LEFT_PAD))).abs() <= 0.5, "{content:?}");
    for x in tall_vlines {
        assert!(
            (x - content.left()).abs() > 1.5 && (x - content.right()).abs() > 1.5,
            "a line at x={x} doubles the content frame {content:?}"
        );
    }
}

#[test]
fn the_functions_header_is_name_and_start_without_a_length_column() {
    // A11 (владелец: «от Длины особо толку нет»): в блоке Функций —
    // заголовки Имя и Старт, ни «Длина» / «Length», ни «—» неизвестной
    // длины; сортировка по умолчанию по-прежнему по Старту.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let loc = app.locale();
    let texts = painted_texts(&shapes_of(ctx.run_ui(screen_input(), |ui| {
        ui.set_max_width(540.0);
        app.functions(ui);
    })));
    assert!(texts.iter().any(|t| t == loc.t(Key::ColName)), "Name header: {texts:?}");
    assert!(texts.iter().any(|t| t == loc.t(Key::ColStart)), "Start header: {texts:?}");
    assert!(!texts.iter().any(|t| t == "Длина" || t == "Length"), "no Length: {texts:?}");
    assert!(!texts.iter().any(|t| t == "—"), "no unknown-length dash: {texts:?}");
    assert!(texts.iter().any(|t| t == "main"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "0000000014001000"), "{texts:?}");
    assert_eq!(functions_table(&app).sort(), Some((crate::vtable::FN_COL_START, true)));
}

#[test]
fn the_name_column_stretches_and_the_numbers_sit_at_the_right_edge() {
    // Спецификация: Имя тянется на остаток, Старт — по содержимому у
    // правого края, текст выровнен вправо моноширинным —
    // в обеих таблицах и с первого кадра (ширины считает painter, а не
    // sizing pass).
    // Вкладка 64-битная: 16 hex-цифр в обеих таблицах.
    let mut app = shell_app();
    app.sample_sections
        .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x1400_1000, 0x1400_3000)]);
    let ctx = shell_ctx();
    let loc = app.locale();
    let (name, start) = (loc.t(Key::ColName), loc.t(Key::ColStart));
    for pane in [0, 1] {
        let shapes = shapes_of(ctx.run_ui(screen_input(), |ui| {
            ui.set_max_width(540.0);
            if pane == 0 { app.sections_pane(ui) } else { app.functions(ui) }
        }));
        let (name_x, start_x) = (header_x(&shapes, name), header_x(&shapes, start));
        let va: Vec<(egui::Rect, egui::FontId)> = shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "0000000014001000" => Some((
                    s.shape.visual_bounding_rect(),
                    t.galley.job.sections[0].format.font_id.clone(),
                )),
                _ => None,
            })
            .collect();
        assert!(name_x < 20.0, "pane {pane}: Name header at the left edge: {name_x}");
        assert!(
            start_x > 300.0 && start_x < 540.0,
            "pane {pane}: Start header in the right part of a 540 px box: {start_x}"
        );
        assert_eq!(va.len(), 1, "pane {pane}: one VA cell: {va:?}");
        let (cell, font) = &va[0];
        assert_eq!(font.family, egui::FontFamily::Monospace, "pane {pane}");
        assert!(cell.right() > 400.0, "pane {pane}: VA right-aligned near the edge: {cell:?}");
    }
}

#[test]
fn the_scrollbar_reserves_its_strip_instead_of_covering_the_last_column() {
    // Владелец: полоса прокрутки рисовалась поверх последней колонки.
    // Полоса — не плавающая: таблица отдаёт ей место справа.
    let mut app = shell_app();
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = (1..=200u64)
        .map(|i| crate::view::FunctionRow::folded(base + i * 0x40, base, None, None))
        .collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);
    let ctx = shell_ctx();
    // Окно пониже — блок Функций ~300 px; три кадра с ходом времени, чтобы
    // полоса появилась (её нужность известна с прошлого кадра) и
    // анимация её ширины закончилась.
    let input = |t: f64| egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 660.0))),
        time: Some(t),
        ..Default::default()
    };
    for t in 0..2 {
        run_ui(&ctx, input(f64::from(t)), |ui| {
            app.ui(ui, &mut egui_host::Frame::detached(true, false));
        });
    }
    let shapes = shapes_of(ctx.run_ui(input(2.0), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    let (_, functions, _) = painted_boxes(&shapes);
    let body_top = functions.top() + crate::shell::PANEL_HEADER_H + 80.0;
    let body: Vec<(egui::Rect, egui::Rect)> = shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t)
                if t.pos.y >= body_top
                    && t.pos.y < functions.bottom()
                    && t.pos.x > functions.left() =>
            {
                Some((s.shape.visual_bounding_rect(), s.clip_rect))
            }
            _ => None,
        })
        .collect();
    assert!((250.0..=350.0).contains(&functions.height()), "a ~300 px box: {functions:?}");
    assert!(body.len() >= 10, "body rows painted: {}", body.len());
    let inner_right = functions.right() - 1.0;
    // Полоса `egui-vtable` — своя колонка 10 px справа (`SCROLLBAR_W`,
    // у крейта приватная).
    let bar = 10.0;
    for (text, clip) in &body {
        assert!(text.right() <= inner_right - bar + 0.5, "text {text:?} under the bar");
        assert!(
            clip.right() <= inner_right - bar + 0.5,
            "cell clip {clip:?} reaches under the bar (inner right {inner_right}, bar {bar})"
        );
    }
}

#[test]
fn va_width_comes_from_the_probe_or_the_farthest_segment_not_64_by_default() {
    // Владелец: «Старт» печатал 16 цифр, пока образ грузился (bits ещё
    // 0), и 8 после — ширина скакала. Разрядность — из пробы вкладки, а
    // пока её нет — по самому дальнему концу сегмента.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 0, 0);
    app.sample_sections
        .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x40_1000, 0x41_0000)]);
    assert_eq!(app.va_bits(), 32, "segments end below 4 GiB → 8 digits");
    app.sample_sections
        .insert(crate::SCRATCH_IMAGE_ID, vec![section(".text", 0x1_4000_1000, 0x1_4003_0000)]);
    assert_eq!(app.va_bits(), 64, "a segment end past u32::MAX → 16 digits");

    // Проба знает разрядность раньше списка функций: вкладка берёт её.
    app.sample_sections.remove(&crate::SCRATCH_IMAGE_ID);
    app.handle_msg(Msg::SampleProbed {
        image_id: crate::SCRATCH_IMAGE_ID,
        probe: Ok(crate::sample_probe::SampleProbe {
            path: PathBuf::from("foo.exe"),
            name: "foo.exe".into(),
            kind: ImageKind::Pe,
            bits: 32,
            base: 0x40_0000,
            entry: None,
            entry_rva: None,
            size_of_image: 0,
            file_size: 0,
            timestamp: None,
            subsystem: None,
            sections: vec![section(".text", 0x40_1000, 0x41_0000)],
            pdb: None,
            version: Default::default(),
            module_count: None,
            captured_bytes: None,
        }),
    });
    assert_eq!(app.view.current_image().map(|i| i.bits), Some(32));
    assert_eq!(app.va_bits(), 32);
    // Загрузка функций подтверждает: ширина та же, без скачка.
    app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 32, 0x40_0000);
    assert_eq!(app.va_bits(), 32);
}

/// RV-H H4 (31): пока разрядность не известна, `va_bits` (≈12 вызовов
/// за кадр) не обходит секции дампа и строки функций на каждый вызов:
/// конец секций — один проход на список, строка — последняя.
#[test]
fn va_bits_before_the_probe_scans_the_sections_once_per_list() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.view.add_scratch(scratch_tab("dump.dmp"));
    app.view.set_image_meta(crate::SCRATCH_IMAGE_ID, 0, 0);
    let regions: Vec<_> = (0..20_000u64)
        .map(|i| section("r", 0x1000_0000 + i * 0x2_0000, 0x1000_0000 + i * 0x2_0000 + 0x1_0000))
        .collect();
    app.sample_sections.insert(crate::SCRATCH_IMAGE_ID, regions);
    for _ in 0..12 {
        assert_eq!(app.va_bits(), 32);
    }
    assert_eq!(app.far_section_scans.get(), 1);
    app.sample_sections.insert(
        crate::SCRATCH_IMAGE_ID,
        vec![section("r", 0x1000_0000, 0x1001_0000), section("hi", 0x1_0000_0000, 0x1_0001_0000)],
    );
    assert_eq!(app.va_bits(), 64, "a new list is scanned again");
    assert_eq!(app.far_section_scans.get(), 2);
}

/// Кадр App с событиями указателя `events` в момент `t`.
pub(super) fn pointer_frame(app: &mut App, ctx: &egui::Context, t: f64, events: Vec<egui::Event>) {
    let input = egui::RawInput { time: Some(t), events, ..screen_input() };
    run_ui(ctx, input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    });
}

/// Перетащить указатель из `from` в `to` с нажатой левой кнопкой.
/// `t0` — время первого кадра (у egui время не идёт назад).
pub(super) fn drag(app: &mut App, ctx: &egui::Context, t0: f64, from: egui::Pos2, to: egui::Pos2) {
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    let mid = from + (to - from) / 2.0;
    let steps = [
        vec![egui::Event::PointerMoved(from)],
        vec![button(from, true)],
        vec![egui::Event::PointerMoved(mid)],
        vec![egui::Event::PointerMoved(to)],
        vec![button(to, false)],
        vec![],
    ];
    for (k, events) in steps.into_iter().enumerate() {
        pointer_frame(app, ctx, t0 + k as f64 * 0.1, events);
    }
}

#[test]
fn dragged_splitters_are_remembered_and_restored_on_the_next_start() {
    // UI-2: размеры колонки и блока Сегментов переживают перезапуск —
    // `[layout]` в настройках; новый App с этими настройками и чистым
    // контекстом (память egui не сохраняется) показывает те же размеры.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (segments, functions, content) =
        painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
            app.ui(ui, &mut egui_host::Frame::detached(true, false));
        })));
    assert_eq!(app.settings.layout, Default::default(), "nothing dragged — nothing remembered");
    let column_right = segments.right().max(functions.right());
    let x = (column_right + content.left()) / 2.0;
    drag(&mut app, &ctx, 1.0, egui::pos2(x, 400.0), egui::pos2(x + 60.0, 400.0));
    let y = (segments.bottom() + functions.top()) / 2.0;
    let cx = segments.center().x;
    drag(&mut app, &ctx, 2.0, egui::pos2(cx, y), egui::pos2(cx, y + 40.0));
    let remembered = app.settings.layout;
    assert!(remembered.left_width > 0 && remembered.segments_height > 0, "{remembered:?}");

    let mut again = shell_app();
    again.settings.layout = remembered;
    let ctx = shell_ctx();
    let (s2, f2, c2) = painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
        again.ui(ui, &mut egui_host::Frame::detached(true, false));
    })));
    assert!((s2.right() - (segments.right() + 60.0)).abs() <= 1.0, "{segments:?} → {s2:?}");
    assert!((c2.left() - (content.left() + 60.0)).abs() <= 1.0, "{content:?} → {c2:?}");
    assert!((s2.bottom() - (segments.bottom() + 40.0)).abs() <= 1.0, "{segments:?} → {s2:?}");
    assert!((f2.top() - (functions.top() + 40.0)).abs() <= 1.0, "{functions:?} → {f2:?}");
}

#[test]
fn the_column_keeps_its_minimum_width() {
    // Минимум на панель: колонку не сжать уже 314 px блоков (три колонки
    // Функций с именем), сколько ни тяни влево.
    let mut app = shell_app();
    let ctx = shell_ctx();
    let (segments, _, content) = painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })));
    let x = (segments.right() + content.left()) / 2.0;
    drag(&mut app, &ctx, 1.0, egui::pos2(x, 400.0), egui::pos2(60.0, 400.0));
    let (s2, _, _) = painted_boxes(&shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    })));
    assert!((s2.width() - 314.0).abs() <= 1.5, "column at its minimum: {s2:?}");
}
