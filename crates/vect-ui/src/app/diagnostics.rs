//! Окно «Диагностики» вкладки (LST-4): чип панели инструментов, открытие, показ.

use egui::Ui;

use super::App;
use crate::i18n::Key;
use crate::shell::ChipTone;

impl App {
    /// Чип «Диагностики»: открыть окно текущей вкладки (или поднять уже
    /// открытое). На чипе — число строк; тон — жёлтый, когда есть
    /// warn/error, «включён» — пока окно открыто.
    pub(super) fn diagnostics_chip(&mut self, ui: &mut Ui, enabled: bool) {
        let loc = self.locale();
        let current = self.view.current_tab();
        let open = current.is_some_and(|id| self.diagnostics_window_open(id));
        let counts = current
            .and_then(|id| self.view.diagnostics_of(id))
            .and_then(|r| r.as_ref().ok())
            .map(|g| vect_db::diagnostic_counts(g));
        let label = match counts {
            Some(c) if c.total() > 0 => format!("{} {}", loc.t(Key::PaneDiagnostics), c.total()),
            _ => loc.t(Key::PaneDiagnostics).to_owned(),
        };
        let tip = match counts {
            Some(c) if c.total() > 0 => {
                loc.t(Key::DiagnosticsToolTip).replace("{counts}", &c.text())
            }
            Some(_) => loc.t(Key::DiagnosticsToolTipNone).to_owned(),
            None => loc.t(Key::DiagLoading).to_owned(),
        };
        let tone = if open {
            ChipTone::On
        } else if counts.and_then(|c| c.worst()) > Some(vect_db::DiagLevel::Info) {
            ChipTone::Warning
        } else {
            ChipTone::Plain
        };
        if crate::shell::tool_chip_tone(ui, &label, tone, enabled, &tip).clicked() {
            self.open_diagnostics_window();
        }
    }

    /// Открыть окно диагностик текущей вкладки или поднять открытое.
    /// `false` — вкладки образца нет.
    pub(crate) fn open_diagnostics_window(&mut self) -> bool {
        let Some(image_id) = self.view.current_tab() else {
            return false;
        };
        let win = &mut self.tables.entry(image_id).or_default().diagnostics;
        win.raise = win.open;
        win.open = true;
        true
    }

    /// Окно диагностик вкладки открыто.
    pub(crate) fn diagnostics_window_open(&self, image_id: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.diagnostics.open)
    }

    /// Окно диагностик **текущей** вкладки (как окно строк).
    pub(super) fn show_diagnostics(&mut self, ui: &mut Ui) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !self.diagnostics_window_open(image_id) {
            return;
        }
        let loc = self.locale();
        let name = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map_or_else(String::new, |i| i.name.clone());
        let title = loc.t(Key::DiagnosticsWindowTitle).replace("{name}", &name);
        let ctx = ui.ctx().clone();
        let fr = crate::diagnostics_window::DiagnosticsFrame {
            image_id,
            title: &title,
            loc,
            groups: self.view.diagnostics_of(image_id),
            regions: self.regions.get(&image_id).and_then(|r| r.verdicts.as_ref()),
        };
        let win = &mut self.tables.entry(image_id).or_default().diagnostics;
        crate::diagnostics_window::show(&ctx, &fr, win);
        // MEM-1b: решение об области — в слот и проект.
        if let Some((start, policy)) = win.policy_change.take() {
            self.set_region_policy(image_id, start, policy);
        }
    }
}
