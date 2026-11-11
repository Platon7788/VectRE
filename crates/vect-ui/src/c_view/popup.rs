//! Хуки редактора панели C (подсказка у имени, контекстное меню) и
//! всплывающий список перекрёстков (`X`).

use code_editor::{ContextTarget, EditorHooks, Hint, SymbolId};
use egui::{Pos2, RichText, Ui};

use super::layers::CTarget;
use super::model::CModel;
use crate::i18n::{Key, Locale};
use crate::listing_source::{NameTips, XrefCache};
use crate::view::FunctionRow;

/// Пункт контекстного меню, выбранный в кадре.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pick {
    /// Переход по символу (`range` — его байты в документе).
    Follow(CTarget, std::ops::Range<usize>),
    Rename(u64),
    Xrefs(u64, Pos2),
    /// Комментарий инструкции строки (0-based).
    Comment(usize),
    ToggleAddresses,
}

/// Хуки на кадр: что знает панель о символах и строках.
pub(super) struct Hooks<'a> {
    pub targets: &'a [CTarget],
    pub model: &'a CModel,
    pub functions: &'a [FunctionRow],
    pub names: NameTips,
    pub show_addr: bool,
    pub picked: Option<Pick>,
}

impl Hooks<'_> {
    fn target(&self, id: SymbolId) -> Option<CTarget> {
        usize::try_from(id.0).ok().and_then(|i| self.targets.get(i)).copied()
    }

    fn is_function(&self, addr: u64) -> bool {
        self.functions.binary_search_by_key(&addr, |r| r.addr).is_ok()
    }
}

impl EditorHooks for Hooks<'_> {
    fn symbol_hint(
        &mut self,
        symbol: SymbolId,
        _range: std::ops::Range<usize>,
        out: &mut Hint,
    ) -> bool {
        match self.target(symbol) {
            Some(CTarget::Addr(a)) => self.names.function_hint(self.functions, a, out),
            Some(CTarget::Import(Some(iat))) => {
                out.text(self.names.loc.t(Key::CImportTip).replace("{addr}", &format!("{iat:#x}")));
                true
            }
            _ => false,
        }
    }

    fn context_menu(&mut self, ui: &mut Ui, target: &ContextTarget) {
        let loc = self.names.loc;
        let symbol = target.symbol.clone().and_then(|(id, r)| Some((self.target(id)?, r)));
        let line = target.line;
        let line_addr = line.and_then(|l| self.model.line_addr(l));
        if let Some((t, range)) = &symbol
            && ui.button(loc.t(Key::CFollow)).clicked()
        {
            self.picked = Some(Pick::Follow(*t, range.clone()));
        }
        if let Some((CTarget::Addr(a), _)) = &symbol {
            let a = *a;
            if ui.add_enabled(self.is_function(a), egui::Button::new(loc.t(Key::CRename))).clicked()
            {
                self.picked = Some(Pick::Rename(a));
            }
        }
        let xref_addr = match &symbol {
            Some((CTarget::Addr(a), _)) => Some(*a),
            _ => line_addr,
        };
        if let Some(a) = xref_addr
            && ui.button(loc.t(Key::CXrefs)).clicked()
        {
            self.picked = Some(Pick::Xrefs(a, target.pos));
        }
        if let Some(l) = line.filter(|&l| self.model.can_comment(l))
            && ui.button(loc.t(Key::CComment)).clicked()
        {
            self.picked = Some(Pick::Comment(l));
        }
        ui.separator();
        let mark = if self.show_addr { "\u{2713} " } else { "" };
        if ui.button(format!("{mark}{}", loc.t(Key::CShowAddresses))).clicked() {
            self.picked = Some(Pick::ToggleAddresses);
        }
    }
}

/// Открытый список перекрёстков адреса.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct XrefsPopup {
    pub addr: u64,
    pub pos: Pos2,
    /// Кадр открытия: команда открыть всплывающий слой.
    pub opening: bool,
    /// Отказ воркера (до повторного `X`).
    pub error: Option<String>,
}

/// Высота списка перекрёстков: дальше — прокрутка.
const XREFS_MAX_HEIGHT: f32 = 320.0;

/// Нарисовать список перекрёстков; `Some(addr)` — выбран переход,
/// `popup = None` — список закрыт.
pub(super) fn xrefs(
    ui: &Ui,
    id: egui::Id,
    popup: &mut Option<XrefsPopup>,
    xrefs: &XrefCache,
    loc: Locale,
) -> Option<u64> {
    let p = popup.as_mut()?;
    let open = std::mem::take(&mut p.opening).then_some(egui::SetOpenCommand::Bool(true));
    let mut go = None;
    let shown = crate::overlay::menu_at(
        ui,
        id,
        p.pos,
        open,
        egui::PopupCloseBehavior::CloseOnClick,
        |ui| {
            ui.label(
                RichText::new(format!("{} {:#x}", loc.t(Key::XrefsHeader), p.addr))
                    .color(crate::theme::muted()),
            );
            match xrefs.get(&p.addr) {
                Some(x) if x.to.is_empty() && x.from.is_empty() => {
                    ui.label(RichText::new(loc.t(Key::StateEmpty)).color(crate::theme::muted()));
                }
                Some(x) => {
                    egui::ScrollArea::vertical().max_height(XREFS_MAX_HEIGHT).show(ui, |ui| {
                        for (arrow, list) in [("\u{2190}", &x.to), ("\u{2192}", &x.from)] {
                            for r in list {
                                let text = format!("{arrow} {} {}", r.kind.short(), r.label);
                                if ui.button(RichText::new(text).monospace()).clicked() {
                                    go = Some(r.addr);
                                }
                            }
                        }
                    });
                }
                None => match &p.error {
                    Some(err) => {
                        ui.label(RichText::new(err).color(crate::theme::danger()));
                    }
                    None => {
                        ui.label(
                            RichText::new(loc.t(Key::StateComputing)).color(crate::theme::muted()),
                        );
                    }
                },
            }
        },
    );
    if shown.is_none() || go.is_some() {
        *popup = None;
    }
    go
}
