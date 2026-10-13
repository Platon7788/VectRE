//! Каркас рабочей области по макету владельца (2026-09-18): рейл │ вкладки на
//! всю ширину → навигатор на всю ширину → чипы инструментов → [блок «Сегменты»
//! над блоком «Функции», «• • •» в зазоре между ними] «• • •» контент;
//! статус-бар внизу.
//!
//! Здесь — детали каркаса, которых нет в egui: блок панели в рамке с
//! заголовком внутри, грип-точки на разделителях, текстовый чип инструмента
//! и счётчик «[всего/проанализировано]» для заголовка Функций.

use egui::{Color32, CornerRadius, InnerResponse, Margin, Sense, Stroke, Ui};

use crate::theme::{accent, chrome_bg, hair, ink, ink_dim, muted, ok, ok_soft, warn, warn_soft};

/// Высота заголовка блока («Сегменты»).
pub const PANEL_HEADER_H: f32 = 22.0;
/// Отступ названия и счётчика от краёв заголовка блока.
const PANE_HEADER_PAD: f32 = 8.0;
/// Высота чипа инструмента.
pub const CHIP_H: f32 = 20.0;

/// Ряд каркаса (вкладки, чипы инструментов): полоса цвета chrome на всю
/// ширину и одна волосяная линия снизу. Рамка `Frame::stroke` по размеру
/// содержимого давала «короткую вертикальную линию» после последней вкладки
/// и удваивала линию на стыке с соседним рядом — рамки нет, ряд владеет
/// только своей нижней линией; всё рисуется в его прямоугольнике.
pub(crate) fn chrome_row<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    let resp =
        egui::Frame::new().fill(chrome_bg()).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui)
        });
    let rect = resp.response.rect;
    ui.painter_at(rect).hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));
    resp
}

/// «[всего/проанализировано]» — правое поле заголовка Функций. Проанализировано
/// не может превышать всего: снимки переживают перезагрузку списка функций,
/// счётчик — нет.
pub fn functions_count_text(total: usize, analyzed: usize) -> String {
    format!("[{total}/{}]", analyzed.min(total))
}

/// Сколько hex-цифр в VA образа: 8 у x86, 16 у x64 — как в IDA.
pub(crate) fn va_digits(bits: u32) -> usize {
    if bits == 32 { 8 } else { 16 }
}

/// VA по разрядности образа ([`va_digits`]) — одна функция для таблиц и
/// листинга.
pub(crate) fn format_va(addr: u64, bits: u32) -> String {
    format!("{addr:0width$X}", width = va_digits(bits))
}

/// Блок панели по макету: рамка 1 px hair, заголовок внутри, содержимое
/// заполняет остаток блока (пустота остаётся внутри рамки). Тело рисуется
/// только внутри рамки: таблица со скроллом не выходит за нижнюю линию.
pub(crate) fn pane_box<R>(
    ui: &mut Ui,
    header: impl FnOnce(&mut Ui),
    body: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::new()
        .stroke(Stroke::new(1.0, hair()))
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.take_available_space();
            header(ui);
            let inside = ui.available_rect_before_wrap();
            ui.scope(|ui| {
                ui.shrink_clip_rect(inside);
                body(ui)
            })
            .inner
        })
        .inner
}

/// Полоса заголовка блока: заливка chrome и волосяная линия снизу; текст —
/// у вызывающего.
fn pane_header_band(ui: &mut Ui) -> (egui::Rect, egui::Painter) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), PANEL_HEADER_H), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, chrome_bg());
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));
    (rect, painter)
}

/// Заголовок блока: название по центру, линия снизу. Сворачивания нет —
/// блоки «Сегменты» и «Функции» всегда открыты (решение владельца).
pub(crate) fn pane_header(ui: &mut Ui, title: &str) {
    let (rect, painter) = pane_header_band(ui);
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::proportional(12.0),
        ink(),
    );
}

/// Заголовок блока с двумя полями: название слева, `right` справа
/// («Функции    [N/M]»).
pub(crate) fn pane_header_split(ui: &mut Ui, title: &str, right: &str) {
    let (rect, painter) = pane_header_band(ui);
    let y = rect.center().y;
    painter.text(
        egui::pos2(rect.left() + PANE_HEADER_PAD, y),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(12.0),
        ink(),
    );
    painter.text(
        egui::pos2(rect.right() - PANE_HEADER_PAD, y),
        egui::Align2::RIGHT_CENTER,
        right,
        egui::FontId::proportional(12.0),
        muted(),
    );
}

/// Шаг между точками грипа.
pub(crate) const GRIP_STEP: f32 = 6.0;
/// Радиус точки грипа.
const GRIP_DOT_R: f32 = 1.5;

/// Прямоугольник грипа с центром `center`: три точки плюс пиксель на
/// сглаживание с каждой стороны — всё, что грип имеет право закрасить.
pub(crate) fn grip_rect(center: egui::Pos2, horizontal: bool) -> egui::Rect {
    let along = 2.0 * GRIP_STEP + 2.0 * GRIP_DOT_R + 2.0;
    let across = 2.0 * GRIP_DOT_R + 2.0;
    let size = if horizontal { egui::vec2(along, across) } else { egui::vec2(across, along) };
    egui::Rect::from_center_size(center, size)
}

/// Три точки на разделителе — грип, как на макете. `horizontal` — точки в
/// ряд (разделитель между Сегментами и Функциями), иначе столбиком (между
/// левой колонкой и контентом). Рисует только внутри [`grip_rect`].
pub(crate) fn grip_dots(ui: &Ui, center: egui::Pos2, horizontal: bool) {
    let painter = ui.painter_at(grip_rect(center, horizontal));
    for k in -1..=1 {
        let c = if horizontal {
            egui::pos2(center.x + k as f32 * GRIP_STEP, center.y)
        } else {
            egui::pos2(center.x, center.y + k as f32 * GRIP_STEP)
        };
        painter.circle_filled(c, GRIP_DOT_R, muted());
    }
}

/// Текстовый чип инструмента: рамка, заливка при `on`, приглушён при
/// `!enabled`. Возвращает `true` по клику.
pub(crate) fn tool_chip(ui: &mut Ui, label: &str, on: bool, enabled: bool, tip: &str) -> bool {
    tool_chip_resp(ui, label, on, enabled, tip).clicked()
}

/// Кегль подписи текстового чипа.
const CHIP_TEXT_SIZE: f32 = 11.0;
/// Кегль иконки Material в чипе.
const CHIP_ICON_SIZE: f32 = 13.0;
/// Ширина чипа с иконкой.
pub const CHIP_ICON_W: f32 = CHIP_H + 6.0;

/// Тон чипа: обычный, «включён» (окно открыто, пауза стоит) или сигнал
/// состояния — «есть что сохранить» (успех), «идёт работа» (внимание).
/// Цвета сигналов — токены палитры `ok` / `warn` (заливка — их мягкий
/// вариант), не свои RGB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChipTone {
    Plain,
    On,
    Success,
    Warning,
}

impl ChipTone {
    pub(crate) const fn on(on: bool) -> Self {
        if on { Self::On } else { Self::Plain }
    }
}

/// Цвет подписи/иконки чипа по состоянию.
fn chip_fg(tone: ChipTone, enabled: bool) -> Color32 {
    if !enabled {
        return muted();
    }
    match tone {
        ChipTone::Plain => ink_dim(),
        ChipTone::On => crate::theme::on_accent(),
        ChipTone::Success => ok(),
        ChipTone::Warning => warn(),
    }
}

/// Коробка чипа ровно `width × CHIP_H`: заливка, обводка внутрь, подсказка.
/// Своя, а не `egui::Button`: у кнопки egui подпись ставится по коробке
/// галеи (от верха строки шрифта до низа descender'а), и буквы визуально
/// «съезжают» вверх, а высота кнопки зависит от кегля — у иконок и текста
/// она разная.
fn chip_box(
    ui: &mut Ui,
    width: f32,
    tone: ChipTone,
    enabled: bool,
    tip: &str,
    label: &str,
) -> egui::Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, CHIP_H), sense);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if ui.is_rect_visible(rect) {
        let hot = enabled && (resp.hovered() || resp.has_focus());
        let (fill, edge) = match (tone, enabled) {
            (ChipTone::On, _) => (crate::theme::accent_fill(), crate::theme::accent_fill()),
            (ChipTone::Success, true) => (ok_soft(), ok()),
            (ChipTone::Warning, true) => (warn_soft(), warn()),
            _ => (chrome_bg(), if hot { accent() } else { hair() }),
        };
        let stroke = Stroke::new(1.0, edge);
        ui.painter().rect(rect, CornerRadius::same(3), fill, stroke, egui::StrokeKind::Inside);
    }
    if tip.is_empty() { resp } else { resp.on_hover_text(tip) }
}

/// Верх галеи подписи так, чтобы **высота заглавных** шрифта (чернила `H`
/// от вершины до базовой линии) стояла по центру `rect` по вертикали. По
/// метрике шрифта, а не по буквам подписи: у «Перекрёстки» и «Hex» одна
/// базовая линия, выносные элементы и диакритика в расчёт не входят.
/// Округлено до пикселя, как сам тесселятор округляет позицию текста.
pub(crate) fn cap_centered_top(ui: &Ui, font: &egui::FontId, center_y: f32) -> f32 {
    // Цвет не рисуется — галея только меряет.
    let reference = ui.painter().layout_no_wrap("H".to_owned(), font.clone(), Color32::PLACEHOLDER);
    // Чернила `H` в координатах галеи: квад глифа тесселятора.
    let ink_center = reference
        .rows
        .first()
        .and_then(|row| {
            let g = row.glyphs.first()?;
            let top = row.pos.y + (g.pos.y + g.uv_rect.offset.y).round();
            Some(top + 0.5 * g.uv_rect.size.y)
        })
        .unwrap_or(0.5 * reference.size().y);
    let ppp = ui.ctx().pixels_per_point();
    ((center_y - ink_center) * ppp).round() / ppp
}

pub(crate) fn tool_chip_resp(
    ui: &mut Ui,
    label: &str,
    on: bool,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    tool_chip_tone(ui, label, ChipTone::on(on), enabled, tip)
}

/// Текстовый чип с тоном ([`ChipTone`]): «Диагностики» — жёлтый, когда у
/// образца есть warn/error (LST-4).
pub(crate) fn tool_chip_tone(
    ui: &mut Ui,
    label: &str,
    tone: ChipTone,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    let font = egui::FontId::proportional(CHIP_TEXT_SIZE);
    let fg = chip_fg(tone, enabled);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font.clone(), fg);
    let width = galley.size().x + 2.0 * ui.spacing().button_padding.x.max(4.0);
    let resp = chip_box(ui, width.ceil(), tone, enabled, tip, label);
    let rect = resp.rect;
    if ui.is_rect_visible(rect) {
        let x = rect.center().x - 0.5 * galley.size().x;
        let y = cap_centered_top(ui, &font, rect.center().y);
        let ppp = ui.ctx().pixels_per_point();
        let x = (x * ppp).round() / ppp;
        ui.painter().galley(egui::pos2(x, y), galley, fg);
    }
    resp
}

/// Чип с иконкой Material той же высоты, что текстовые чипы, — стрелки
/// навигации и пауза автоанализа стоят в одном ряду с ними и не выше.
pub(crate) fn tool_chip_icon(
    ui: &mut Ui,
    icon: egui_material_icons::MaterialIcon,
    on: bool,
    enabled: bool,
    tip: &str,
) -> bool {
    tool_chip_icon_resp(ui, icon, on, enabled, tip).clicked()
}

/// Иконка — по центру своих **чернил** (у глифа Material они и есть
/// значок), а не по коробке строки шрифта иконок.
pub(crate) fn tool_chip_icon_resp(
    ui: &mut Ui,
    icon: egui_material_icons::MaterialIcon,
    on: bool,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    tool_chip_icon_tone(ui, icon, ChipTone::on(on), enabled, tip)
}

/// Чип с иконкой и тоном ([`ChipTone`]): «Сохранить» — зелёный, когда
/// есть несохранённое; «Пауза» — жёлтая, пока идёт автоанализ.
pub(crate) fn tool_chip_icon_tone(
    ui: &mut Ui,
    icon: egui_material_icons::MaterialIcon,
    tone: ChipTone,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    let fg = chip_fg(tone, enabled);
    let font = egui::FontId::new(CHIP_ICON_SIZE, icon.font_family());
    let galley = ui.painter().layout_no_wrap(icon.codepoint.to_owned(), font, fg);
    let resp = chip_box(ui, CHIP_ICON_W, tone, enabled, tip, tip);
    let rect = resp.rect;
    if ui.is_rect_visible(rect) {
        let ink = galley.mesh_bounds;
        let ink = if ink.is_positive() { ink } else { galley.rect };
        let ppp = ui.ctx().pixels_per_point();
        let snap = |v: f32| (v * ppp).round() / ppp;
        let pos = egui::pos2(
            snap(rect.center().x - ink.center().x),
            snap(rect.center().y - ink.center().y),
        );
        ui.painter().galley(pos, galley, fg);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_count_shows_total_and_analyzed_in_brackets() {
        assert_eq!(functions_count_text(1234, 1222), "[1234/1222]");
        assert_eq!(functions_count_text(0, 0), "[0/0]");
    }

    #[test]
    fn analyzed_never_exceeds_total_in_the_count() {
        // Снимки могут пережить перезагрузку списка функций; счётчик не врёт.
        assert_eq!(functions_count_text(3, 7), "[3/3]");
    }

    /// Прямоугольники с обводкой и тексты кадра — то, по чему тесты судят о
    /// блоке: рамка (stroke > 0) и подписи.
    fn stroked_rects_and_texts(
        out: egui::FullOutput,
    ) -> (Vec<egui::Rect>, Vec<(egui::Pos2, String)>) {
        // Сначала забрать из `out` владеемые значения и отпустить его: красный
        // assert при живом `out` уронил бы debug_assert в Drop `TexturesDelta`
        // и убил бы весь тестовый бинарник.
        let rects: Vec<egui::Rect> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.stroke.width > 0.0 => Some(r.rect),
                _ => None,
            })
            .collect();
        let texts: Vec<(egui::Pos2, String)> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some((t.pos, t.galley.text().to_owned())),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        (rects, texts)
    }

    #[test]
    fn pane_box_frames_header_and_body_and_fills_the_given_height() {
        // Макет: блок — рамка 1 px на всю высоту, заголовок внутри, пустота
        // под содержимым остаётся внутри рамки (а не «заголовок повис»).
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(240.0);
            ui.set_max_height(300.0);
            pane_box(
                ui,
                |ui| pane_header(ui, "Сегменты"),
                |ui| {
                    ui.label("x");
                },
            );
        });
        let (rects, texts) = stroked_rects_and_texts(out);
        assert_eq!(rects.len(), 1, "exactly one stroked rect — the box frame: {rects:?}");
        assert!(rects[0].height() >= 290.0, "the frame spans the given height: {:?}", rects[0]);
        assert!(rects[0].width() >= 230.0, "…and the given width: {:?}", rects[0]);
        assert!(texts.iter().any(|(_, t)| t == "Сегменты"), "title painted: {texts:?}");
        assert!(texts.iter().any(|(_, t)| t == "x"), "body painted: {texts:?}");
    }

    #[test]
    fn pane_header_split_puts_title_left_and_count_right() {
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(240.0);
            pane_header_split(ui, "Функции", "[3/1]");
        });
        let (_, texts) = stroked_rects_and_texts(out);
        let at = |needle: &str| {
            texts.iter().find(|(_, t)| t == needle).map(|(p, _)| *p).unwrap_or_else(|| {
                panic!("{needle:?} painted as text: {texts:?}");
            })
        };
        let title = at("Функции");
        let count = at("[3/1]");
        assert!(title.x < count.x, "title left of the count: {title:?} vs {count:?}");
        assert!(title.x < 20.0, "title hugs the left edge: {title:?}");
        assert!(count.x > 120.0, "count sits at the right edge: {count:?}");
        for p in [title, count] {
            assert!((0.0..PANEL_HEADER_H).contains(&p.y), "inside one header line: {p:?}");
        }
    }

    #[test]
    fn format_va_is_eight_hex_digits_on_x86_and_sixteen_on_x64() {
        assert_eq!(format_va(0x0040_1000, 32), "00401000");
        assert_eq!(format_va(0x1_4000_1000, 64), "0000000140001000");
    }

    #[test]
    fn pane_header_paints_title_only_no_toggle_square() {
        // Макет: заголовок — название по центру и линия снизу. Квадрата «−»
        // нет, кликать не по чему: сворачивание убрано по просьбе владельца.
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(240.0);
            pane_header(ui, "Сегменты");
        });
        let (rects, texts) = stroked_rects_and_texts(out);
        assert!(rects.is_empty(), "no stroked box, no 12×12 toggle square: {rects:?}");
        let title = texts.iter().find(|(_, t)| t == "Сегменты").map(|(p, _)| *p);
        let title = title.unwrap_or_else(|| panic!("title painted as text: {texts:?}"));
        assert!(title.x > 60.0, "centred, not flush left: {title:?}");
    }

    #[test]
    fn a_chrome_row_spans_the_full_width_and_keeps_every_line_inside_itself() {
        // Ряд вкладок был рамкой по размеру содержимого: её правый штрих —
        // та самая «короткая вертикальная линия» после последней вкладки.
        let ctx = egui::Context::default();
        let mut row = egui::Rect::NOTHING;
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(400.0);
            row = chrome_row(ui, |ui| {
                ui.label("one tab");
            })
            .response
            .rect;
        });
        let shapes = out.shapes.clone();
        out.drop_without_applying_deltas();
        assert_eq!(row.left(), 0.0, "{row:?}");
        assert_eq!(row.width(), 400.0, "the band is the whole row, not its content: {row:?}");
        let tolerant = row.expand(0.5);
        for s in &shapes {
            let r = s.shape.visual_bounding_rect();
            if !r.is_positive() {
                continue;
            }
            assert!(tolerant.contains_rect(r), "shape at {r:?} escapes the row {row:?}");
            // Свои линии ряд рисует через `painter_at(rect)`; заливка `Frame`
            // и текст — фигуры egui с его клипом.
            if matches!(s.shape, egui::Shape::LineSegment { .. }) {
                assert!(
                    tolerant.contains_rect(s.clip_rect),
                    "clip {:?} wider than {row:?}",
                    s.clip_rect
                );
            }
        }
        // Ни одной рамки вокруг содержимого — только волосяная линия снизу.
        let boxed = shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.stroke.width > 0.0))
            .count();
        assert_eq!(boxed, 0, "no stroked box inside the row");
        let bottom_lines = shapes
            .iter()
            .filter(|s| match &s.shape {
                egui::Shape::LineSegment { points, .. } => {
                    points[0].y == points[1].y
                        && (points[0].y - (row.bottom() - 0.5)).abs() < 0.01
                        && points[0].x.min(points[1].x) == row.left()
                        && points[0].x.max(points[1].x) == row.right()
                }
                _ => false,
            })
            .count();
        assert_eq!(bottom_lines, 1, "exactly one full-width hairline at the bottom");
    }

    #[test]
    fn grip_dots_stay_inside_their_own_rect_in_both_orientations() {
        let ctx = egui::Context::default();
        for horizontal in [true, false] {
            let center = egui::pos2(100.0, 50.0);
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                grip_dots(ui, center, horizontal);
            });
            let shapes = out.shapes.clone();
            out.drop_without_applying_deltas();
            let grip = grip_rect(center, horizontal);
            let dots: Vec<egui::Rect> = shapes
                .iter()
                .filter_map(|s| {
                    let r = s.shape.visual_bounding_rect();
                    r.is_positive().then_some((r, s.clip_rect))
                })
                .map(|(r, clip)| {
                    assert!(grip.contains_rect(r), "dot at {r:?} escapes {grip:?}");
                    assert_eq!(clip, grip, "grip paints through painter_at(grip)");
                    r
                })
                .collect();
            assert_eq!(dots.len(), 3, "three dots, horizontal={horizontal}");
            let along = |r: egui::Rect| if horizontal { r.center().x } else { r.center().y };
            let mut xs: Vec<f32> = dots.iter().map(|&r| along(r)).collect();
            xs.sort_by(f32::total_cmp);
            assert_eq!(xs[1] - xs[0], GRIP_STEP);
            assert_eq!(xs[2] - xs[1], GRIP_STEP);
        }
    }

    #[test]
    fn a_chip_paints_in_both_states_without_a_window() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(!tool_chip(ui, "Graph", false, true, "tip"));
            assert!(!tool_chip(ui, "Hex", true, true, "tip"));
            assert!(!tool_chip(ui, "Types", false, false, "tip"));
            let back = egui_material_icons::icons::ICON_ARROW_BACK;
            assert!(!tool_chip_icon(ui, back, false, true, "tip"));
            assert!(!tool_chip_icon(ui, back, true, false, "tip"));
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn icon_chips_are_exactly_as_tall_as_text_chips() {
        // Стрелки в одном ряду с чипами и не выше их — просьба владельца.
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut heights = (0.0f32, 0.0f32);
        ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.horizontal(|ui| {
                let text = tool_chip_resp(ui, "Graph", false, true, "");
                let icon = tool_chip_icon_resp(
                    ui,
                    egui_material_icons::icons::ICON_ARROW_BACK,
                    false,
                    true,
                    "",
                );
                heights = (text.rect.height(), icon.rect.height());
            });
        })
        .drop_without_applying_deltas();
        assert!((heights.0 - heights.1).abs() < 0.5, "text {} vs icon {}", heights.0, heights.1);
    }

    /// STR-UI: тон чипа — цвета палитры: «успех» — рамка и иконка `ok`,
    /// «внимание» — `warn`, выключенный чип тона не показывает.
    #[test]
    fn chip_tones_paint_with_the_palette_tokens() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let icon = egui_material_icons::icons::ICON_SAVE;
        let paint = |tone: ChipTone, enabled: bool| {
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                let _ = tool_chip_icon_tone(ui, icon, tone, enabled, "tip");
            });
            let mut stroke = None;
            let mut fg = None;
            for s in &out.shapes {
                match &s.shape {
                    egui::Shape::Rect(r) if r.stroke.width > 0.0 => stroke = Some(r.stroke.color),
                    egui::Shape::Text(t) => fg = Some(t.fallback_color),
                    _ => {}
                }
            }
            out.drop_without_applying_deltas();
            (stroke.expect("the chip box"), fg.expect("the icon"))
        };
        assert_eq!(paint(ChipTone::Success, true), (ok(), ok()));
        assert_eq!(paint(ChipTone::Warning, true), (warn(), warn()));
        assert_eq!(paint(ChipTone::Plain, true), (hair(), ink_dim()));
        assert_eq!(paint(ChipTone::Success, false), (hair(), muted()));
    }
}
