//! Окно «Vftable» вкладки: запрос таблиц модуля и показ
//! ([`crate::vftables_window`]).

use egui::Ui;
use egui_icons::icons::ICON_SCHEMA;

use super::App;
use crate::i18n::Key;
use crate::vftables_window::{VftFrame, VtablesData};
use crate::windows::{WindowSpec, tool_window};
use crate::worker::Job;

const VFTABLES_WINDOW: WindowSpec =
    WindowSpec::sized([120.0, 80.0], [860.0, 520.0], [480.0, 260.0], [1600.0, 1100.0])
        .collapsible()
        .escape_closes();

impl App {
    /// Адрес, модуль под которым показывает окно: у PE — база образа, у
    /// дампа — позиция листинга (`None` — позиции нет).
    pub(super) fn vftables_position(&self, image_id: u64) -> Option<u64> {
        if self.is_dump_tab(image_id) {
            return self.listing_position();
        }
        self.view.images().iter().find(|i| i.image_id == image_id).map(|i| i.base)
    }

    /// Спросить таблицы модуля позиции, если окно их ещё не знает.
    pub(super) fn request_vftables(&mut self, image_id: u64) {
        if !self.view.is_slot_open(image_id) {
            return;
        }
        let Some(pos) = self.vftables_position(image_id) else { return };
        let win = &mut self.tables.entry(image_id).or_default().vftables;
        if let Some(addr) = win.wants(pos) {
            win.data = Some(VtablesData::Loading(addr));
            self.send_job(Job::LoadVtables { image_id, addr });
        }
    }

    pub(super) fn show_vftables(&mut self, ui: &mut Ui) {
        if !self.vftables_open {
            return;
        }
        let Some(image_id) = self.view.current_tab() else { return };
        let analysis_open = self.sample_analysis_open(Some(image_id));
        if analysis_open {
            self.request_vftables(image_id);
        }
        let loc = self.locale();
        let no_module = self.vftables_position(image_id).is_none();
        let fr_bits = self.va_bits();
        let names_version = self.view.names_version(image_id);
        let ctx = ui.ctx().clone();
        let view = &self.view;
        let name_of = |a: u64| view.row_at_addr(image_id, a).map(|r| r.name.clone());
        let fr = VftFrame {
            image_id,
            loc,
            bits: fr_bits,
            analysis_open,
            names_version,
            name_of: &name_of,
        };
        let win = &mut self.tables.entry(image_id).or_default().vftables;
        let mut jump = None;
        tool_window(
            super::window_layout::VFTABLES,
            loc.t(Key::PaneVftables),
            ICON_SCHEMA,
            &mut self.vftables_open,
            VFTABLES_WINDOW,
            loc,
        )
        .show(&ctx, |ui| {
            if no_module && win.data.is_none() {
                ui.label(
                    egui::RichText::new(loc.t(Key::VftablesNoModule)).color(crate::theme::muted()),
                );
                return;
            }
            jump = crate::vftables_window::pane(ui, &fr, win);
        });
        if let Some(addr) = jump {
            self.jump_to_va(addr);
        }
    }
}
