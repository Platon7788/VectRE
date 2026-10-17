//! UI-3 (UIB-1): контекстное меню hex. `egui-hex` отдаёт только событие
//! `context(HexTarget, Pos2)` — меню рисует хост (как меню Строк и имён):
//! попап egui в стиле темы.
//!
//! Пункты: копировать выделение (или байт под курсором) в формате крейта
//! (`HexState::request_copy` — тот же путь, что Ctrl+C: предел
//! `copy_limit`, дырки дампа — `??` или отказ, события те же), копировать
//! адрес, перейти к адресу (окно `Ctrl+G` крейта), перейти по указателю,
//! показать в листинге, «где этот адрес» (функция + смещение, секция).
//! Названия форматов — тексты крейта на языке интерфейса (`HexLabels`).

use egui::Ui;
use egui_hex::{CopyFormat, HexLabels, HexSource, HexTarget};

use crate::i18n::{Key, Locale};

/// Открытое меню: адрес под указателем (`None` — заголовок, пустое место).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct HexMenu {
    pub addr: Option<u64>,
    pub pos: egui::Pos2,
    pub fresh: bool,
}

impl HexMenu {
    #[must_use]
    pub(crate) fn at(target: HexTarget, pos: egui::Pos2) -> Self {
        let addr = match target {
            HexTarget::Byte { addr, .. } | HexTarget::Address(addr) | HexTarget::Overview(addr) => {
                Some(addr)
            }
            HexTarget::Header | HexTarget::Empty => None,
        };
        Self { addr, pos, fresh: true }
    }
}

/// Выбранный пункт.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HexMenuAction {
    CopyAs(CopyFormat),
    CopyAddr(u64),
    Goto,
    Follow(u64),
    Listing(u64),
    Where(u64),
}

/// Показать меню. `menu` сбрасывается, когда попап закрыт или выбран пункт.
pub(crate) fn show(
    ui: &Ui,
    menu: &mut Option<HexMenu>,
    loc: Locale,
    texts: &HexLabels,
) -> Option<HexMenuAction> {
    let m = menu.as_mut()?;
    let set = std::mem::take(&mut m.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (addr, pos) = (m.addr, m.pos);
    let mut action = None;
    let shown = egui::Popup::new(
        egui::Id::unique("vect_hex_menu"),
        ui.ctx().clone(),
        egui::PopupAnchor::Position(pos),
        ui.layer_id(),
    )
    .kind(egui::PopupKind::Menu)
    .layout(egui::Layout::top_down_justified(egui::Align::Min))
    .style(egui::containers::menu::menu_style)
    .open_memory(set)
    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
    .show(|ui| {
        ui.set_min_width(220.0);
        let item = |ui: &mut Ui, key: Key, shortcut: &str| {
            ui.add(egui::Button::new(loc.t(key)).shortcut_text(shortcut)).clicked()
        };
        ui.menu_button(loc.t(Key::HexMenuCopyAs), |ui| {
            ui.set_min_width(180.0);
            for f in CopyFormat::ALL {
                if ui.button(f.label_in(texts)).clicked() {
                    action = Some(HexMenuAction::CopyAs(f));
                }
            }
        });
        if let Some(a) = addr
            && item(ui, Key::HexMenuCopyAddr, "")
        {
            action = Some(HexMenuAction::CopyAddr(a));
        }
        ui.separator();
        if item(ui, Key::HexMenuGoto, "Ctrl+G") {
            action = Some(HexMenuAction::Goto);
        }
        if let Some(a) = addr {
            if item(ui, Key::HexMenuFollow, "") {
                action = Some(HexMenuAction::Follow(a));
            }
            if item(ui, Key::HexMenuListing, "") {
                action = Some(HexMenuAction::Listing(a));
            }
            if item(ui, Key::HexMenuWhere, "") {
                action = Some(HexMenuAction::Where(a));
            }
        }
    });
    if shown.is_none() || action.is_some() {
        *menu = None;
    }
    action
}

/// Указатель (little-endian, `size` байт) по адресу `addr`, если он сам
/// внутри байт источника.
#[must_use]
pub(crate) fn pointer_at(src: &dyn HexSource, addr: u64, size: usize) -> Option<u64> {
    let off = addr.checked_sub(src.base())?;
    let mut buf = [0u8; 8];
    let size = size.min(8);
    if src.read(off, &mut buf[..size]) < size {
        return None;
    }
    let value = u64::from_le_bytes(buf);
    let end = src.base().saturating_add(src.len());
    (src.base()..end).contains(&value).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_hex::BytesSource;

    #[test]
    fn a_pointer_is_followed_only_into_the_image() {
        let mut bytes = vec![0u8; 16];
        bytes[..4].copy_from_slice(&0x1008_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x9999_u32.to_le_bytes());
        let src = BytesSource::new(bytes, 0x1000);
        assert_eq!(pointer_at(&src, 0x1000, 4), Some(0x1008));
        assert_eq!(pointer_at(&src, 0x1004, 4), None, "points outside the image");
        assert_eq!(pointer_at(&src, 0x0FFF, 4), None, "address before the image");
    }
}
