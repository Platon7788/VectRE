//! UI-3 (UIB-1): контекстное меню hex. `egui-hex` отдаёт только событие
//! `context(HexTarget, Pos2)` — меню рисует хост (как меню Строк и имён):
//! попап egui в стиле темы.
//!
//! Пункты: копировать выделение (или байт под курсором) в формате крейта
//! (`format_bytes`, тот же предел `copy_limit` и то же уведомление об
//! обрезке), копировать адрес, перейти к адресу (окно `Ctrl+G` крейта),
//! перейти по указателю, показать в листинге, «где этот адрес»
//! (функция + смещение, секция).

use egui::Ui;
use egui_hex::{CopyFormat, HexConfig, HexSource, HexState, HexTarget, format_bytes};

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

fn format_key(f: CopyFormat) -> Key {
    match f {
        CopyFormat::HexSpaced => Key::HexFmtHexSpaced,
        CopyFormat::HexCompact => Key::HexFmtHexCompact,
        CopyFormat::CArray => Key::HexFmtCArray,
        CopyFormat::RustArray => Key::HexFmtRustArray,
        CopyFormat::PythonBytes => Key::HexFmtPythonBytes,
        CopyFormat::Base64 => Key::HexFmtBase64,
        CopyFormat::Text => Key::HexFmtText,
        CopyFormat::HexDump => Key::HexFmtHexDump,
    }
}

/// Показать меню. `menu` сбрасывается, когда попап закрыт или выбран пункт.
pub(crate) fn show(ui: &Ui, menu: &mut Option<HexMenu>, loc: Locale) -> Option<HexMenuAction> {
    let m = menu.as_mut()?;
    let set = std::mem::take(&mut m.fresh).then_some(egui::SetOpenCommand::Bool(true));
    let (addr, pos) = (m.addr, m.pos);
    let mut action = None;
    let shown = egui::Popup::new(
        egui::Id::new("vect_hex_menu"),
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
                if ui.button(loc.t(format_key(f))).clicked() {
                    action = Some(HexMenuAction::CopyAs(f));
                }
            }
        });
        if let Some(a) = addr {
            if item(ui, Key::HexMenuCopyAddr, "") {
                action = Some(HexMenuAction::CopyAddr(a));
            }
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

/// Текст выделения (или байта под курсором) в формате `fmt`; `true` —
/// выделение больше `copy_limit`, взято начало.
#[must_use]
pub(crate) fn copy_text(
    src: &dyn HexSource,
    state: &HexState,
    cfg: &HexConfig,
    fmt: CopyFormat,
) -> Option<(String, bool)> {
    let len = src.len();
    if len == 0 {
        return None;
    }
    let range = state
        .selection_offsets()
        .unwrap_or_else(|| state.cursor_offset()..state.cursor_offset().saturating_add(1));
    let hi = range.end.min(len);
    let lo = range.start;
    if hi <= lo {
        return None;
    }
    let limit = cfg.copy_limit.max(1);
    let truncated = hi - lo > limit;
    let hi = if truncated { lo + limit } else { hi };
    let n = usize::try_from(hi - lo).ok()?;
    let mut buf = vec![0u8; n];
    state.read_patched(src, lo, &mut buf);
    let text = format_bytes(
        &buf,
        fmt,
        cfg.uppercase,
        cfg.text_encoding,
        src.base().saturating_add(lo),
        16,
    );
    Some((text, truncated))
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
    fn copy_takes_the_selection_or_the_cursor_byte_and_reports_truncation() {
        let src = BytesSource::new(vec![0x4D, 0x5A, 0x90, 0x00], 0x400);
        let mut state = HexState::new();
        let mut cfg = HexConfig::default();
        assert_eq!(
            copy_text(&src, &state, &cfg, CopyFormat::CArray),
            Some(("{ 0x4D }".to_owned(), false)),
            "no selection — the byte under the cursor"
        );
        state.select_offsets(0..4);
        assert_eq!(
            copy_text(&src, &state, &cfg, CopyFormat::CArray),
            Some(("{ 0x4D, 0x5A, 0x90, 0x00 }".to_owned(), false))
        );
        cfg.copy_limit = 2;
        assert_eq!(
            copy_text(&src, &state, &cfg, CopyFormat::HexSpaced),
            Some(("4D 5A".to_owned(), true)),
            "over the limit — the head, and the caller is told"
        );
    }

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
