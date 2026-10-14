//! Сплиттеры основных панелей (SPLIT-UI, UI-2): штатные изменяемые панели
//! egui (`egui::Panel::resizable`) с видом из токенов темы.
//!
//! Почему не свой виджет и не egui-docking — вердикт в
//! `docs/superpowers/plans/2026-09-27-sequence.md`, раздел «UI-2 — сделано»:
//! у egui-docking у каждой группы обязательная лента вкладок и один общий
//! минимум, отдельного виджета-сплиттера тогда ни один крейт
//! egui-custom-mods не экспортировал (с тех пор есть
//! `egui_docking::splitter` — им SET-1 делит списки хаба проектов,
//! `project_hub/split.rs`). Панели egui здесь остаются, а мы задаём им
//! только то, что они сами читают из стиля:
//!
//! - **линия в покое** — `widgets.noninteractive.bg_stroke` при
//!   `show_separator_line(true)`: 1 px цвета покоя (`hair`, поднятый до 3:1 — UI-6);
//! - **наведение / перетаскивание** — `widgets.hovered.fg_stroke` /
//!   `widgets.active.fg_stroke`: 2 px `splitter_hover` / `splitter_active`;
//! - **зона захвата** — `interaction.resize_grab_radius_side`: половина
//!   зазора по обе стороны ребра, на котором лежит линия.
//!
//! Цвета — то же правило, что у моста `egui_theme_kit::widgets::dock_theme`
//! (сплиттеры egui-docking): покой → смесь покоя и `accent` 50 % → `accent`.
//! Стиль ставится только на вызов панели и снимается сразу после, а
//! содержимое панели рисуется исходным стилем ([`styled`]).
//!
//! Геометрия зазора `gap` между блоками: у панели внутреннее поле
//! [`near`] на стороне ребра, egui добавляет к внешнему полю ширину линии
//! покоя ([`LINE`]), соседний блок отступает на [`far`]. Итого
//! `near + LINE + far = gap`, линия — у середины зазора, захват — ребро ±
//! `gap / 2`.

use std::sync::Arc;

use egui::{Color32, Stroke, Style, Ui};

/// Ширина линии покоя, px. egui резервирует её во внешнем поле панели.
pub(crate) const LINE: f32 = 1.0;
/// Ширина линии при наведении и перетаскивании, px.
pub(crate) const LINE_HOT: f32 = 2.0;

/// Цвета сплиттера: покой, наведение, перетаскивание.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SplitterColors {
    pub rest: Color32,
    pub hover: Color32,
    pub active: Color32,
}

/// Цвета темы (`egui_theme_kit::widgets::splitter_colors`, ADOPT-1):
/// покой — `hair`, поднятый до 3:1 на фонах пака (WCAG 1.4.11: линию
/// видно, но она тише вторичного текста; чистый `hair` Night Rider давал
/// 1,8:1 — «почти не видно», снимки UI-2), наведение — смесь покоя и
/// акцента 50 %, перетаскивание — акцент (правило `widgets::dock_theme`).
#[must_use]
pub(crate) fn colors() -> SplitterColors {
    let [rest, hover, active] = crate::theme::splitter();
    SplitterColors { rest, hover, active }
}

/// Поле панели со стороны ребра: блок кончается за `near` до линии.
#[must_use]
pub(crate) fn near(gap: i8) -> i8 {
    gap / 2
}

/// Отступ соседнего блока от ребра панели: остаток зазора за линией.
#[must_use]
pub(crate) fn far(gap: i8) -> f32 {
    f32::from(gap) - f32::from(near(gap)) - LINE
}

/// Центр линии покоя относительно ребра панели (`outer_rect` со стороны
/// ресайза): egui кладёт её внутрь внешнего поля, вплотную к ребру.
#[must_use]
pub(crate) fn line_center_inset() -> f32 {
    LINE / 2.0
}

/// Показать панель `show` со стилем сплиттера зазора `gap`; содержимое
/// панели получает исходный стиль через второй аргумент `show`.
pub(crate) fn styled<R>(ui: &mut Ui, gap: i8, show: impl FnOnce(&mut Ui, Arc<Style>) -> R) -> R {
    let saved = ui.style().clone();
    let c = colors();
    {
        let s = ui.style_mut();
        s.interaction.resize_grab_radius_side = f32::from(gap) / 2.0;
        s.visuals.widgets.noninteractive.bg_stroke = Stroke::new(LINE, c.rest);
        s.visuals.widgets.hovered.fg_stroke = Stroke::new(LINE_HOT, c.hover);
        s.visuals.widgets.active.fg_stroke = Stroke::new(LINE_HOT, c.active);
    }
    let out = show(ui, Arc::clone(&saved));
    ui.set_style(saved);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gap_splits_into_near_line_and_far() {
        for gap in [6i8, 10, 11] {
            let total = f32::from(near(gap)) + LINE + far(gap);
            assert_eq!(total, f32::from(gap), "gap {gap}");
            assert!(far(gap) >= 0.0);
        }
    }

    #[test]
    fn three_distinct_states_from_the_palette() {
        let c = colors();
        let p = &egui_theme_kit::default_pack().palette;
        // Покой — видимая, но тихая линия: 3:1 на ground, тише `ink_dim`.
        let on_ground = egui_mods_core::color::contrast_ratio(c.rest, p.ground.to_color32());
        assert!(on_ground >= egui_mods_core::color::AA_NON_TEXT, "rest {on_ground:.2}:1");
        assert!(
            on_ground
                < egui_mods_core::color::contrast_ratio(
                    p.ink_dim.to_color32(),
                    p.ground.to_color32()
                )
        );
        assert_eq!(c.active, p.accent.to_color32());
        assert_ne!(c.rest, c.hover);
        assert_ne!(c.hover, c.active);
    }

    #[test]
    fn the_style_is_restored_after_the_panel() {
        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let before = ui.style().clone();
            let inner = styled(ui, 10, |ui, saved| {
                assert_eq!(ui.style().interaction.resize_grab_radius_side, 5.0);
                assert_eq!(*saved, *before);
                ui.style().visuals.widgets.active.fg_stroke
            });
            assert_eq!(inner, Stroke::new(LINE_HOT, colors().active));
            assert_eq!(**ui.style(), *before, "the rest of the frame keeps its style");
        });
        out.drop_without_applying_deltas();
    }
}
