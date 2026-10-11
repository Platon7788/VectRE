//! UI-3 (UIB-1): что делает приложение с событиями hex и графа сверх
//! перехода: отказы — в [`crate::notice`], правый клик — меню
//! ([`crate::hex_menu`]) и его пункты. Меню графа живёт в
//! [`crate::graph::menu`]: ему хватает графа, состояния и контекста.

use egui::Ui;
use egui_hex::{HexConfig, HexEvents};

use super::App;
use crate::hex_menu::{self, HexMenu, HexMenuAction};
use crate::i18n::Key;
use crate::notice::{self, Notice, Surface};

impl App {
    /// После кадра hex: отказы, переход по указателю (`Enter` на
    /// указателе, кнопка инспектора), меню правого клика.
    pub(super) fn after_hex(&mut self, ui: &Ui, image_id: u64, ev: &HexEvents, cfg: &HexConfig) {
        notice::hex_events(ui.ctx(), ev, cfg.copy_limit);
        if let Some((target, pos)) = ev.context {
            self.tables.entry(image_id).or_default().hex.menu = Some(HexMenu::at(target, pos));
        }
        if let Some(addr) = ev.follow {
            self.hex_and_listing_to(image_id, addr);
        }
        let loc = self.locale();
        let action = {
            let pane = &mut self.tables.entry(image_id).or_default().hex;
            hex_menu::show(ui, &mut pane.menu, loc)
        };
        if let Some(action) = action {
            self.hex_menu_action(ui.ctx(), image_id, action, cfg);
        }
    }

    fn hex_menu_action(
        &mut self,
        ctx: &egui::Context,
        image_id: u64,
        action: HexMenuAction,
        cfg: &HexConfig,
    ) {
        let bits = self.va_bits();
        match action {
            HexMenuAction::CopyAs(fmt) => {
                let pane = &self.tables.entry(image_id).or_default().hex;
                let Some(src) = pane.source.as_ref() else {
                    return;
                };
                match hex_menu::copy_text(src, &pane.state, cfg, fmt) {
                    Some((text, truncated)) => {
                        ctx.copy_text(text);
                        if truncated {
                            notice::post(ctx, Notice::HexCopyTruncated { limit: cfg.copy_limit });
                        }
                    }
                    None => notice::post(
                        ctx,
                        Notice::Refused {
                            surface: Surface::Hex,
                            why: Key::NoticeNoSelection,
                            detail: String::new(),
                        },
                    ),
                }
            }
            HexMenuAction::CopyAddr(addr) => ctx.copy_text(crate::shell::format_va(addr, bits)),
            HexMenuAction::Goto => {
                self.tables.entry(image_id).or_default().hex.state.request_goto()
            }
            HexMenuAction::Follow(addr) => {
                let ptr = if bits == 32 { 4 } else { 8 };
                let value = self.tables.get(&image_id).and_then(|t| {
                    t.hex.source.as_ref().and_then(|s| hex_menu::pointer_at(s, addr, ptr))
                });
                match value {
                    Some(v) => self.hex_and_listing_to(image_id, v),
                    None => notice::post(
                        ctx,
                        Notice::Refused {
                            surface: Surface::Hex,
                            why: Key::NoticeNoPointer,
                            detail: crate::shell::format_va(addr, bits),
                        },
                    ),
                }
            }
            HexMenuAction::Listing(addr) => {
                self.view.select_listing(addr);
                self.listing_goto(addr);
            }
            HexMenuAction::Where(addr) => {
                let detail = self.where_is(image_id, addr);
                notice::post(
                    ctx,
                    Notice::Done { surface: Surface::Hex, what: Key::NoticeWhereIs, detail },
                );
            }
        }
    }

    /// Курсор hex и листинг — на `addr` (переход по указателю).
    fn hex_and_listing_to(&mut self, image_id: u64, addr: u64) {
        let pane = &mut self.tables.entry(image_id).or_default().hex;
        if let Some(off) =
            pane.source.as_ref().and_then(|s| addr.checked_sub(egui_hex::HexSource::base(s)))
        {
            pane.state.goto_offset(off);
        }
        self.view.select_listing(addr);
        self.listing_goto(addr);
    }

    /// «Где этот адрес»: `адрес: функция+смещение · секция`.
    pub(crate) fn where_is(&self, image_id: u64, addr: u64) -> String {
        let loc = self.locale();
        let bits = self.va_bits();
        let func = match self.view.row_containing(image_id, addr) {
            Some(row) => {
                let name = row.shown(self.view.name_display());
                let name =
                    if name.is_empty() { format!("sub_{:X}", row.addr) } else { name.to_owned() };
                match addr - row.addr {
                    0 => name,
                    off => format!("{name}+0x{off:X}"),
                }
            }
            None => loc.t(Key::NoticeWhereNoFunction).to_owned(),
        };
        let section = self
            .slot_images
            .get(&image_id)
            .and_then(|img| {
                img.listing_sections().into_iter().find(|s| s.contains(addr)).map(|s| s.name)
            })
            .unwrap_or_else(|| loc.t(Key::NoticeWhereNoSection).to_owned());
        format!("{}: {func} · {section}", crate::shell::format_va(addr, bits))
    }
}
