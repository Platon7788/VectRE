//! Меню имени (LST-1): копировать показанное имя, искажённое и полный
//! демангл — правый клик по строке Функций.

use egui::Ui;
use vect_db::{NameDisplay, NameForms};

use crate::i18n::{Key, Locale};

/// Открытое меню: строка (адрес функции) и где открыто.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct NameMenu {
    pub addr: u64,
    pub pos: egui::Pos2,
    /// Первый кадр: попап открывается командой, дальше живёт сам.
    pub fresh: bool,
}

impl NameMenu {
    pub(crate) fn at(addr: u64, pos: egui::Pos2) -> Self {
        Self { addr, pos, fresh: true }
    }
}

/// Пункты меню для имени: `(подпись, текст в буфер)`. Не искажённое имя —
/// один пункт: других форм у него нет.
#[must_use]
pub(crate) fn copy_items(
    raw: &str,
    forms: Option<&NameForms>,
    mode: NameDisplay,
    loc: Locale,
) -> Vec<(&'static str, String)> {
    let shown = forms.map_or(raw, |f| f.shown(raw, mode));
    let mut items = vec![(loc.t(Key::NameCopyShown), shown.to_owned())];
    if let Some(f) = forms {
        if mode != NameDisplay::Mangled {
            items.push((loc.t(Key::NameCopyMangled), raw.to_owned()));
        }
        if mode != NameDisplay::Full {
            items.push((loc.t(Key::NameCopyDemangled), f.full.clone()));
        }
    }
    items
}

/// Показать меню; `false` — закрыто (кликом мимо или выбором пункта).
/// `export` — таблица, которую пункт «Экспорт…» (UI-6) отдаст в файл.
pub(crate) fn show(
    ui: &Ui,
    menu: &mut NameMenu,
    items: &[(&'static str, String)],
    export: Option<(crate::i18n::Locale, crate::export::Target)>,
) -> bool {
    let set = std::mem::take(&mut menu.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let mut copy = None;
    let mut exported = false;
    let shown = egui::Popup::new(
        egui::Id::unique(("vect_name_menu", menu.addr)),
        ui.ctx().clone(),
        egui::PopupAnchor::Position(menu.pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::containers::menu::menu_style)
    .open_memory(set)
    .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
    .show(|ui| {
        ui.set_min_width(220.0);
        for (label, text) in items {
            if ui.button(*label).clicked() {
                copy = Some(text.clone());
            }
        }
        if let Some((loc, target)) = export {
            ui.separator();
            exported = crate::export::ui::menu_item(ui, loc, target);
        }
    });
    let picked = copy.is_some() || exported;
    if let Some(text) = copy {
        ui.ctx().copy_text(text);
    }
    shown.is_some() && !picked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mangled_name_offers_every_other_form_to_copy() {
        let raw = "??0ATriggers@@IAE@XZ";
        let forms = vect_db::name_forms(raw).unwrap();
        let items = copy_items(raw, Some(&forms), NameDisplay::Short, Locale::En);
        let texts: Vec<&str> = items.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(
            texts,
            ["ATriggers::ATriggers(void)", raw, "protected: __thiscall ATriggers::ATriggers(void)",]
        );
        let mangled = copy_items(raw, Some(&forms), NameDisplay::Mangled, Locale::En);
        assert_eq!(mangled.len(), 2, "the shown name is the mangled one");
        assert_eq!(mangled[0].1, raw);
        let plain = copy_items("sub_401000", None, NameDisplay::Short, Locale::En);
        assert_eq!(plain, [(Locale::En.t(Key::NameCopyShown), "sub_401000".to_owned())]);
    }
}
