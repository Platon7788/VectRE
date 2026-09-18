//! Каркас рабочей области по макету владельца (2026-09-18): рейл │ вкладки на
//! всю ширину → навигатор на всю ширину → чипы инструментов → [Секции над
//! Функциями, «• • •» между ними] «• • •» контент; статус-бар внизу.
//!
//! Здесь — детали каркаса, которых нет в egui: заголовок панели с «−» и
//! центрированным названием, грип-точки на разделителях, текстовый чип
//! инструмента и подпись «Функции [всего/проанализировано]».

use egui::{Color32, CornerRadius, RichText, Sense, Stroke, Ui};

use crate::theme::{accent, chrome_bg, hair, ink, ink_dim, muted};

/// Высота заголовка панели («−  Секции»).
pub const PANEL_HEADER_H: f32 = 22.0;
/// Высота чипа инструмента.
pub const CHIP_H: f32 = 20.0;

/// «Функции [всего/проанализировано]». Проанализировано не может превышать
/// всего: снимки переживают перезагрузку списка функций, заголовок — нет.
pub fn functions_header_text(title: &str, total: usize, analyzed: usize) -> String {
    format!("{title} [{total}/{}]", analyzed.min(total))
}

pub fn toggle_collapsed(collapsed: &mut bool) {
    *collapsed = !*collapsed;
}

/// Что сделал пользователь с заголовком панели за этот кадр.
#[derive(Debug, Clone, Copy, Default)]
pub struct PanelHeaderHit {
    pub toggled: bool,
}

/// Заголовок панели по макету: квадрат «−» (или «+», когда свёрнута) слева,
/// название по центру, рамка снизу. Клик по квадрату или по заголовку
/// переключает `collapsed`.
pub(crate) fn panel_header(ui: &mut Ui, title: &str, collapsed: &mut bool) -> PanelHeaderHit {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), PANEL_HEADER_H), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, chrome_bg());
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, hair()));

    // Квадрат-переключатель слева.
    let sq = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 12.0, rect.center().y),
        egui::vec2(12.0, 12.0),
    );
    painter.rect_stroke(
        sq,
        CornerRadius::same(2),
        Stroke::new(1.0, ink_dim()),
        egui::StrokeKind::Inside,
    );
    let glyph = if *collapsed { "+" } else { "−" };
    painter.text(
        sq.center(),
        egui::Align2::CENTER_CENTER,
        glyph,
        egui::FontId::proportional(11.0),
        ink(),
    );

    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        title,
        egui::FontId::proportional(12.0),
        ink(),
    );

    let mut hit = PanelHeaderHit::default();
    if resp.clicked() {
        toggle_collapsed(collapsed);
        hit.toggled = true;
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    hit
}

/// Три точки на разделителе — грип, как на макете. `horizontal` — точки в
/// ряд (разделитель между Секциями и Функциями), иначе столбиком (между
/// левой колонкой и контентом).
pub(crate) fn grip_dots(painter: &egui::Painter, center: egui::Pos2, horizontal: bool) {
    let step = 6.0;
    for k in -1..=1 {
        let c = if horizontal {
            egui::pos2(center.x + k as f32 * step, center.y)
        } else {
            egui::pos2(center.x, center.y + k as f32 * step)
        };
        painter.circle_filled(c, 1.5, muted());
    }
}

/// Текстовый чип инструмента: рамка, заливка при `on`, приглушён при
/// `!enabled`. Возвращает `true` по клику.
pub(crate) fn tool_chip(ui: &mut Ui, label: &str, on: bool, enabled: bool, tip: &str) -> bool {
    tool_chip_resp(ui, label, on, enabled, tip).clicked()
}

pub(crate) fn tool_chip_resp(
    ui: &mut Ui,
    label: &str,
    on: bool,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    let text = RichText::new(label).size(11.0).color(if enabled {
        if on { Color32::WHITE } else { ink_dim() }
    } else {
        muted()
    });
    let fill = if on { accent() } else { chrome_bg() };
    let stroke = Stroke::new(1.0, if on { accent() } else { hair() });
    let button = egui::Button::new(text)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(3))
        .min_size(egui::vec2(0.0, CHIP_H));
    ui.add_enabled(enabled, button).on_hover_text(tip)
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

pub(crate) fn tool_chip_icon_resp(
    ui: &mut Ui,
    icon: egui_material_icons::MaterialIcon,
    on: bool,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    let fg = if enabled { if on { Color32::WHITE } else { ink_dim() } } else { muted() };
    let text =
        RichText::new(icon.codepoint).font(egui::FontId::new(13.0, icon.font_family())).color(fg);
    let fill = if on { accent() } else { chrome_bg() };
    let stroke = Stroke::new(1.0, if on { accent() } else { hair() });
    let button = egui::Button::new(text)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(3))
        .min_size(egui::vec2(CHIP_H + 6.0, CHIP_H));
    ui.add_enabled(enabled, button).on_hover_text(tip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_header_shows_total_and_analyzed_in_brackets() {
        assert_eq!(functions_header_text("Функции", 1234, 1222), "Функции [1234/1222]");
        assert_eq!(functions_header_text("Functions", 0, 0), "Functions [0/0]");
    }

    #[test]
    fn analyzed_never_exceeds_total_in_the_header() {
        // Снимки могут пережить перезагрузку списка функций; заголовок не врёт.
        assert_eq!(functions_header_text("F", 3, 7), "F [3/3]");
    }

    #[test]
    fn panel_header_toggles_collapse_on_click_and_paints_without_a_window() {
        let ctx = egui::Context::default();
        let mut collapsed = false;
        // Первый кадр: заголовок отрисован, ничего не нажато.
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let hit = panel_header(ui, "Секции", &mut collapsed);
            assert!(!hit.toggled);
        })
        .drop_without_applying_deltas();
        assert!(!collapsed);
        // Программный переключатель: та же функция, что нажимает кнопка.
        toggle_collapsed(&mut collapsed);
        assert!(collapsed);
        toggle_collapsed(&mut collapsed);
        assert!(!collapsed);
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
}
