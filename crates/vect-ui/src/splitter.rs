//! Сплиттеры основных панелей (DOCK-1): `egui_docking::splitter` перед
//! панелями фиксированного размера, цвета — мост kit
//! (`crate::theme::dock_theme`, тот же, что у сплиттера хаба,
//! `project_hub/split.rs`).
//!
//! До DOCK-1 здесь были штатные изменяемые панели egui
//! (`egui::Panel::resizable`) со стилем на время вызова (UI-2). Сплиттер
//! крейта даёт то, чего у них нет: Tab до линии, стрелки (Shift — по
//! пикселю), Home/End, роль `Splitter` с числом для AccessKit, двойной
//! щелчок — умолчание, и `committed` — один раз на законченный жест, по
//! нему и пишется `[layout]`. Правила крейта
//! (`../egui-custom-mods/docs/VECTRE-DOCK-HOST-2026-10-11.md`): вызывать до
//! соседних панелей (отпускание применяется в этом же кадре), не сочетать с
//! `Panel::resizable`, размеры — логические px.
//!
//! Геометрия зазора `gap` между блоками: у панели внутреннее поле
//! [`edge`] на стороне ребра — [`near`] и место линии покоя ([`LINE`]),
//! соседний блок отступает на [`far`]. Итого `near + LINE + far = gap`,
//! линия — у середины зазора, захват — весь зазор.
//!
//! Цвета — `crate::theme::dock_theme` (мост kit `splitter_colors`,
//! ADOPT-1): покой — `hair`, поднятый до 3:1 на фонах пака (WCAG 1.4.11:
//! линию видно, но она тише вторичного текста; чистый `hair` Night Rider
//! давал 1,8:1 — «почти не видно», снимки UI-2), наведение — смесь покоя и
//! акцента 50 %, перетаскивание и фокус — акцент.

use egui::{Id, Rect, Ui, pos2, vec2};
use egui_docking::{SplitAxis, SplitterConfig};

/// Ширина линии покоя, px.
pub(crate) const LINE: f32 = 1.0;
/// Ширина линии при наведении, перетаскивании и фокусе, px.
pub(crate) const LINE_HOT: f32 = 2.0;

/// Поле панели со стороны ребра до линии.
#[must_use]
pub(crate) fn near(gap: i8) -> i8 {
    gap / 2
}

/// Поле панели со стороны ребра целиком: `near` и место линии покоя.
#[must_use]
pub(crate) fn edge(gap: i8) -> i8 {
    near(gap) + LINE as i8
}

/// Отступ соседнего блока от ребра панели: остаток зазора за линией.
#[must_use]
pub(crate) fn far(gap: i8) -> f32 {
    f32::from(gap) - f32::from(edge(gap))
}

/// Центр линии покоя относительно ребра панели: место линии — последний
/// [`LINE`] её поля [`edge`].
#[must_use]
pub(crate) fn line_center_inset() -> f32 {
    LINE / 2.0
}

/// Размер из `[layout]`: `0` — умолчание.
#[must_use]
pub(crate) fn remembered(stored: u32, default: f32) -> f32 {
    if stored == 0 { default } else { stored as f32 }
}

/// Что пишется в `[layout]` после жеста: размер в целых px, умолчание
/// (двойной щелчок) — `0`, чтобы новое умолчание версии доходило и до тех,
/// кто вернул линию на место.
#[must_use]
pub(crate) fn to_layout(size: f32, default: f32) -> u32 {
    if (size - default).abs() < 0.5 {
        return 0;
    }
    (size.round().max(1.0) as u32).min(crate::settings::model::LAYOUT_MAX_PX)
}

/// Основной сплиттер: панель первой стороны занимает `area` от её начала
/// по `axis` на возвращаемый размер.
pub(crate) struct Main<'a> {
    /// Id сплиттера (стабилен; под ним же — размер сеанса).
    pub id: Id,
    /// `Horizontal` — ширина (вертикальная линия), `Vertical` — высота.
    pub axis: SplitAxis,
    /// Прямоугольник обеих сторон до раскладки.
    pub area: Rect,
    /// Пределы размера первой панели; второй мин. — в `max`.
    pub limits: (f32, f32),
    /// Размер по умолчанию (первый запуск, двойной щелчок).
    pub default: f32,
    /// Размер из `[layout]` (`0` — умолчание).
    pub stored: u32,
    /// Зазор между блоками, в нём линия и зона захвата.
    pub gap: i8,
    /// Подпись для AccessKit.
    pub label: &'a str,
}

/// Показать основной сплиттер до панелей. Итог — внешний размер первой
/// панели в этом кадре и значение для `[layout]`, если жест закончен.
///
/// Размер сеанса живёт в памяти egui под `id`; до первого кадра — из
/// `stored`. Пределы применяются к нему только при показе (окно сузилось —
/// панель следует, расширилось — размер сеанса возвращается); в память
/// попадает лишь размер, изменённый жестом, а в `[layout]` — законченный
/// жест.
pub(crate) fn main(ui: &mut Ui, m: Main<'_>) -> (f32, Option<u32>) {
    let (min, max) = m.limits;
    let mut size = ui
        .data(|d| d.get_temp::<f32>(m.id))
        .unwrap_or_else(|| remembered(m.stored, m.default))
        .clamp(min, max.max(min));
    let gap = f32::from(m.gap);
    let rect = match m.axis {
        SplitAxis::Horizontal => {
            let x = m.area.left() + size - line_center_inset();
            Rect::from_center_size(pos2(x, m.area.center().y), vec2(gap, m.area.height()))
        }
        SplitAxis::Vertical => {
            let y = m.area.top() + size - line_center_inset();
            Rect::from_center_size(pos2(m.area.center().x, y), vec2(m.area.width(), gap))
        }
    };
    let config = SplitterConfig {
        min,
        max,
        default_size: m.default,
        width: LINE,
        active_width: LINE_HOT,
        splitter_hit: gap,
        resizable: true,
        keyboard_splitters: true,
        label: m.label.to_owned(),
    };
    let resp = egui_docking::splitter(
        ui,
        m.id,
        m.axis,
        &mut size,
        rect,
        &config,
        crate::theme::dock_theme(),
    );
    if resp.changed || resp.committed {
        ui.data_mut(|d| d.insert_temp(m.id, size));
    }
    (size, resp.committed.then(|| to_layout(size, m.default)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gap_splits_into_edge_and_far() {
        for gap in [6i8, 10, 11] {
            let total = f32::from(edge(gap)) + far(gap);
            assert_eq!(total, f32::from(gap), "gap {gap}");
            assert_eq!(f32::from(edge(gap)), f32::from(near(gap)) + LINE);
            assert!(far(gap) >= 0.0);
        }
    }

    #[test]
    fn the_layout_keeps_the_default_as_zero_and_whole_pixels_otherwise() {
        assert_eq!(to_layout(400.2, 400.0), 0);
        assert_eq!(to_layout(460.4, 400.0), 460);
        assert_eq!(remembered(0, 400.0), 400.0);
        assert_eq!(remembered(460, 400.0), 460.0);
        assert_eq!(to_layout(1e9, 400.0), crate::settings::model::LAYOUT_MAX_PX);
    }

    #[test]
    fn three_distinct_states_from_the_palette() {
        let c = crate::theme::dock_theme();
        let (rest, hover, active) = (c.splitter, c.splitter_hover, c.splitter_active);
        let p = &egui_theme_kit::default_pack().palette;
        // Покой — видимая, но тихая линия: 3:1 на ground, тише `ink_dim`.
        let on_ground = egui_mods_core::color::contrast_ratio(rest, p.ground.to_color32());
        assert!(on_ground >= egui_mods_core::color::AA_NON_TEXT, "rest {on_ground:.2}:1");
        assert!(
            on_ground
                < egui_mods_core::color::contrast_ratio(
                    p.ink_dim.to_color32(),
                    p.ground.to_color32()
                )
        );
        assert_eq!(active, p.accent.to_color32());
        assert_ne!(rest, hover);
        assert_ne!(hover, active);
    }
}
