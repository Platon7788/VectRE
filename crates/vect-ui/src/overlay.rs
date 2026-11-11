//! UI-POP: всплывающие слои программы в одном виде — скин оверлеев
//! (`egui_mods_core::overlay::OverlaySkin`, мост kit `overlay_skin`,
//! [`crate::theme::overlay_skin`]).
//!
//! - **Меню у точки** ([`menu_at`]): контекстные меню, которые открывает
//!   событие виджета с позицией (`egui-hex` `context`, клик по блоку графа,
//!   строка таблицы), а не правый клик по `Response`, — `egui_popup::
//!   context_menu` берёт только `Response`. Тот же порядок стиля, что у
//!   него: скин, затем `menu_style` egui (`OverlaySkin::apply_menu` —
//!   пункты без рамок), рамка скина, одна ширина [`MENU_WIDTH`].
//! - **Меню под кнопкой** ([`menu_below`]): выпадающий список чипа.
//! - **Подсказки** ([`Tip`]): `egui-hint` (задержка, одна подсказка на слой,
//!   ширина и отступы скина) на включённом виджете; на выключенном — тело
//!   той же подсказки через `on_disabled_hover_ui` (`egui-hint` выключенный
//!   виджет не подсказывает; причина недоступности — как раз то, что нужно
//!   показать). Рамку подсказки egui берёт из `Visuals`, а их рамка
//!   всплывающих слоёв — из того же скина (`theme::popup_frame_from_skin`).
//!
//! Штатные `Popup::new(..).style(menu_style)` и `on_hover_text` в `vect-ui`
//! запрещены тестом (`theme/guard.rs`): всё всплывающее — отсюда.

use egui::{Id, Pos2, Response, Ui};
use egui_hint::{Hint, HintExt};

/// Ширина меню (наименьшая): одна у всех контекстных меню и списков.
pub(crate) const MENU_WIDTH: f32 = 220.0;

/// Ширина подменю «Копировать как» (имена форматов длиннее пунктов).
pub(crate) const SUBMENU_WIDTH: f32 = 260.0;

/// Контекстное меню у точки `pos` экрана. `open` — команда открытия
/// (`Some(SetOpenCommand::Bool(true))` в кадре события), `close` — когда
/// закрывать (`CloseOnClick` — пункт выбран; `CloseOnClickOutside` — в меню
/// есть подменю или поля). `None` — меню закрыто.
pub(crate) fn menu_at<R>(
    ui: &Ui,
    id: Id,
    pos: Pos2,
    open: Option<egui::SetOpenCommand>,
    close: egui::PopupCloseBehavior,
    content: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let skin = crate::theme::overlay_skin();
    let owned = skin.clone();
    egui::Popup::new(id, ui.ctx().clone(), egui::PopupAnchor::Position(pos), ui.layer_id())
        .kind(egui::PopupKind::Menu)
        .layout(egui::Layout::top_down_justified(egui::Align::Min))
        .frame(skin.frame())
        .style(move |s: &mut egui::Style| owned.apply_menu(s))
        .open_memory(open)
        .close_behavior(close)
        .show(|ui| {
            ui.set_min_width(MENU_WIDTH);
            content(ui)
        })
        .map(|r| r.inner)
}

/// Выпадающее меню под `resp` (клик открывает и закрывает, как у
/// `egui::Popup::menu`); `close` — когда ещё закрывать.
pub(crate) fn menu_below<R>(
    resp: &Response,
    width: f32,
    close: egui::PopupCloseBehavior,
    content: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let skin = crate::theme::overlay_skin();
    let owned = skin.clone();
    egui::Popup::menu(resp)
        .frame(skin.frame())
        .style(move |s: &mut egui::Style| owned.apply_menu(s))
        .close_behavior(close)
        .show(|ui| {
            ui.set_min_width(width);
            content(ui)
        })
        .map(|r| r.inner)
}

/// Подсказка на виджете в скине оверлеев.
pub(crate) trait Tip: Sized {
    /// Подсказка-текст.
    fn tip(self, text: impl Into<String>) -> Self {
        self.hint(&Hint::new().text(text))
    }

    /// Подсказка-данные (`Hint`: заголовок, строки, приглушённые, клавиши).
    fn hint(self, hint: &Hint) -> Self;

    /// Подсказка только у выключенного виджета — почему он недоступен.
    fn tip_disabled(self, text: impl Into<String>) -> Self;
}

impl Tip for Response {
    fn hint(self, hint: &Hint) -> Self {
        let skin = crate::theme::overlay_skin();
        if self.enabled() {
            HintExt::hint(&self, skin, hint);
            self
        } else {
            self.on_disabled_hover_ui(|ui| {
                ui.set_max_width(egui_mods_core::overlay::OverlayMetrics::default().hint_max_width);
                skin.apply(ui.style_mut());
                hint.show(ui, skin);
            })
        }
    }

    fn tip_disabled(self, text: impl Into<String>) -> Self {
        if self.enabled() { self } else { self.tip(text) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_test_rig::{Rig, ev};

    /// Rig со шрифтами и стилем программы.
    fn rig() -> Rig {
        let rig = Rig::new([400.0, 300.0]);
        vect_theme::install_fonts(rig.ctx());
        crate::theme::install(rig.ctx(), &vect_theme::NXT_DARK);
        rig
    }

    /// Подсказка появляется после задержки наведения — и у выключенного
    /// виджета тоже (там она объясняет, почему он недоступен); ответ виджета
    /// подсказка не съедает.
    #[test]
    fn a_tip_shows_on_hover_after_the_delay_also_on_a_disabled_widget() {
        for enabled in [true, false] {
            let rig = rig();
            let rect = std::cell::Cell::new(egui::Rect::NOTHING);
            let mut ui_fn = |ui: &mut Ui| {
                let r = ui.add_enabled(enabled, egui::Button::new("button")).tip("the tip");
                assert_eq!(r.enabled(), enabled);
                rect.set(r.rect);
            };
            rig.frame(vec![], &mut ui_fn);
            let hover = vec![egui::Event::PointerMoved(rect.get().center())];
            rig.frame_dt(0.1, hover, &mut ui_fn);
            let mut seen = false;
            for _ in 0..8 {
                seen |= rig.frame_dt(0.1, vec![], &mut ui_fn).has_text("the tip");
            }
            assert!(seen, "enabled = {enabled}: the tip after the hover delay");
        }
    }

    /// Меню у точки открывается командой, без неё остаётся открытым и
    /// закрывается кликом снаружи — тот же контракт, что у прежних шести
    /// копий.
    #[test]
    fn a_menu_at_a_point_opens_on_command_and_closes_on_a_click_outside() {
        let rig = rig();
        let id = Id::unique("vect_test_menu");
        let mut open = Some(egui::SetOpenCommand::Bool(true));
        let mut shown = Vec::new();
        let steps =
            [vec![], vec![], ev::click(Pos2::new(390.0, 290.0), egui::Modifiers::NONE), vec![]];
        for events in steps {
            rig.frame(events, |ui| {
                let close = egui::PopupCloseBehavior::CloseOnClick;
                let r = menu_at(ui, id, Pos2::new(10.0, 10.0), open.take(), close, |ui| {
                    ui.label("menu item");
                });
                shown.push(r.is_some());
            });
        }
        assert_eq!(shown, [true, true, true, false]);
    }
}
