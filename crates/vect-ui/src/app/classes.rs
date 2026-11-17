//! Окно «Классы» вкладки ([`crate::classes_window`]): данные — те же типы
//! модуля, что у окна «Vftable» (один запрос `Job::LoadVtables`), своё —
//! только фильтр и дерево.

use egui::Ui;
use egui_icons::icons::ICON_ACCOUNT_TREE;

use super::App;
use crate::classes_window::ClsFrame;
use crate::i18n::Key;
use crate::windows::{WindowSpec, tool_window};

const CLASSES_WINDOW: WindowSpec =
    WindowSpec::sized([140.0, 100.0], [900.0, 560.0], [480.0, 260.0], [1600.0, 1100.0])
        .collapsible()
        .escape_closes();

impl App {
    pub(super) fn show_classes(&mut self, ui: &mut Ui) {
        if !self.classes_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else { return };
        let analysis_open = self.sample_analysis_open(Some(image_id));
        if analysis_open {
            self.request_vftables(image_id);
        }
        let loc = self.locale();
        let no_module = self.vftables_position(image_id).is_none();
        let bits = self.va_bits();
        let names_version = self.view.names_version(image_id);
        let ctx = ui.ctx().clone();
        let view = &self.view;
        let name_of = |a: u64| view.row_at_addr(image_id, a).map(|r| r.name.clone());
        let fr = ClsFrame { image_id, loc, bits, analysis_open, names_version, name_of: &name_of };
        let tab = self.tables.entry(image_id).or_default();
        let (data, win) = (tab.vftables.data.as_ref(), &mut tab.classes);
        let mut jump = None;
        tool_window(
            super::window_layout::CLASSES,
            loc.t(Key::PaneClasses),
            ICON_ACCOUNT_TREE,
            &mut self.classes_open,
            CLASSES_WINDOW,
            loc,
        )
        .show(&ctx, |ui| {
            if no_module && data.is_none() {
                ui.label(
                    egui::RichText::new(loc.t(Key::VftablesNoModule)).color(crate::theme::muted()),
                );
                return;
            }
            jump = crate::classes_window::pane(ui, &fr, data, win);
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }
}
