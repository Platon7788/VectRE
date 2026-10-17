//! SET-1: сплиттер между списками хаба — «Проекты» слева, «Свободные
//! семплы» справа. Отдельный `egui_docking::splitter` (без дока и вкладок),
//! цвета — мост kit (`crate::theme::dock_theme`, те же, что у сплиттеров
//! основных панелей). Доля дерева живёт в `[layout] hub_split` файла
//! `VectRE.app` (‰ ширины обоих списков, `0` — умолчание [`DEFAULT`]): она,
//! а не ширина в пикселях, переживает другой экран и узкое окно. Двойной
//! щелчок — умолчание; Tab до линии и стрелки (Shift — по пикселю) тоже
//! двигают её.

use egui::{Id, Pos2, Rect, Ui, pos2, vec2};
use egui_docking::{SplitAxis, SplitterConfig};

use super::LIST_H;

/// Доля дерева по умолчанию, ‰.
pub(crate) const DEFAULT: u16 = 550;
/// Наименьшая ширина каждого списка, px: имя и «Каталог» свободных
/// семплов ещё читаются.
pub(super) const PANE_MIN: f32 = 450.0;
/// Зазор между списками; в нём — линия и зона захвата сплиттера.
pub(super) const GAP: f32 = 12.0;
/// Высота линии до первого кадра: заголовок панели и список.
const FIRST_BLOCK_H: f32 = LIST_H + 30.0;

/// Состояние сплиттера между кадрами.
#[derive(Debug, Default)]
pub(super) struct SplitState {
    /// Доля дерева в этом сеансе, ‰; `None` — ещё не взята из настроек.
    live: Option<u16>,
    /// Доля после законченного жеста (`0` — умолчание): её App пишет в
    /// `[layout]` ([`super::ProjectModalState::take_split`]).
    committed: Option<u16>,
    /// Высота блока списков прошлого кадра — высота линии.
    block_h: f32,
}

impl SplitState {
    pub(super) fn take_committed(&mut self) -> Option<u16> {
        self.committed.take()
    }

    /// Высота блока списков, нарисованного в этом кадре.
    pub(super) fn set_block_height(&mut self, h: f32) {
        if h.is_finite() && h > 0.0 {
            self.block_h = h;
        }
    }
}

/// Id сплиттера (тесты и снимки находят по нему линию).
pub(crate) fn id() -> Id {
    Id::unique("vect_hub_split")
}

/// Пределы ширины дерева при ширине обоих списков `total`.
fn limits(total: f32) -> (f32, f32) {
    let min = PANE_MIN.min(total / 2.0);
    (min, total - min)
}

/// Ширины дерева и свободных при ширине строки `full` и доле `per_mille`.
#[must_use]
pub(super) fn widths(full: f32, per_mille: u16) -> (f32, f32) {
    let total = (full - GAP).max(0.0);
    let (min, max) = limits(total);
    let left = (total * f32::from(per_mille) / 1000.0).floor().max(min).min(max);
    (left, total - left)
}

/// Доля ширины `left` из `total`, ‰.
fn per_mille(left: f32, total: f32) -> u16 {
    if total <= 0.0 {
        return DEFAULT;
    }
    ((left / total) * 1000.0).round().clamp(0.0, 1000.0) as u16
}

/// Сплиттер строки списков, левый верхний угол которой `at`, ширина
/// `full`; `stored` — доля из настроек. Вызывается до списков (правило
/// крейта: отпускание применяется в этом же кадре). Итог — ширины дерева и
/// свободных.
pub(super) fn show(
    ui: &mut Ui,
    state: &mut SplitState,
    stored: u16,
    at: Pos2,
    full: f32,
    label: &str,
) -> (f32, f32) {
    let ratio = *state.live.get_or_insert(if stored == 0 { DEFAULT } else { stored });
    let total = (full - GAP).max(0.0);
    let (min, max) = limits(total);
    let (mut left, _) = widths(full, ratio);
    let h = if state.block_h > 0.0 { state.block_h } else { FIRST_BLOCK_H };
    let rect = Rect::from_min_size(pos2(at.x + left, at.y), vec2(GAP, h));
    let config = SplitterConfig {
        min,
        max,
        default_size: total * f32::from(DEFAULT) / 1000.0,
        width: crate::splitter::LINE,
        active_width: crate::splitter::LINE_HOT,
        splitter_hit: GAP,
        resizable: true,
        keyboard_splitters: true,
        label: label.to_owned(),
    };
    let resp = egui_docking::splitter(
        ui,
        id(),
        SplitAxis::Horizontal,
        &mut left,
        rect,
        &config,
        crate::theme::dock_theme(),
    );
    if resp.changed || resp.committed {
        let now = per_mille(left, total);
        state.live = Some(now);
        if resp.committed {
            state.committed = Some(if now == DEFAULT { 0 } else { now });
        }
    }
    (left, total - left)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ширина строки хаба на широком экране (карточка [`super::super::WIDTH`]
    /// минус поля).
    const ROW: f32 = 1150.0;

    #[test]
    fn widths_keep_both_lists_readable_and_fill_the_row() {
        let (l, r) = widths(ROW, DEFAULT);
        assert_eq!(l + r + GAP, ROW);
        assert_eq!(l, ((ROW - GAP) * f32::from(DEFAULT) / 1000.0).floor());
        assert!(l >= PANE_MIN && r >= PANE_MIN, "the default leaves both their minimum");
        // Крайняя доля упирается в минимум другого списка.
        let (l, r) = widths(ROW, 1000);
        assert_eq!((l, r), (ROW - GAP - PANE_MIN, PANE_MIN));
        let (l, r) = widths(ROW, 0);
        assert_eq!((l, r), (PANE_MIN, ROW - GAP - PANE_MIN));
        // Строка уже двух минимумов — пополам, без отрицательных ширин.
        let (l, r) = widths(400.0, 900);
        assert_eq!((l, r), (194.0, 194.0));
        assert_eq!(widths(0.0, DEFAULT), (0.0, 0.0));
    }

    #[test]
    fn the_share_round_trips_through_pixels() {
        let total = ROW - GAP;
        for pm in [420_u16, 500, DEFAULT, 600] {
            let (l, _) = widths(ROW, pm);
            assert!(per_mille(l, total).abs_diff(pm) <= 1, "{pm}");
        }
        assert_eq!(per_mille(10.0, 0.0), DEFAULT);
    }
}
