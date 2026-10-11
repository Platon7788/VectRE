//! Окно «Диагностики» вкладки (LST-4): пункт меню «Окна ▾», открытие, показ.

use egui::Ui;

use super::App;
use crate::i18n::Key;

impl App {
    /// Подсказка и тон пункта «Диагностики» меню «Окна ▾» (UI-2; до него —
    /// свой чип): число строк по уровням; `true` — есть warn/error, тогда
    /// чип меню жёлтый, пока окно закрыто.
    pub(super) fn diagnostics_hint(&self) -> (String, bool) {
        let loc = self.locale();
        let counts = self
            .view
            .current_tab()
            .and_then(|id| self.view.diagnostics_of(id))
            .and_then(|r| r.as_ref().ok())
            .map(|g| vect_db::diagnostic_counts(g));
        let tip = match counts {
            Some(c) if c.total() > 0 => {
                loc.t(Key::DiagnosticsToolTip).replace("{counts}", &c.text())
            }
            Some(_) => loc.t(Key::DiagnosticsToolTipNone).to_owned(),
            None => loc.t(Key::DiagLoading).to_owned(),
        };
        (tip, counts.and_then(|c| c.worst()) > Some(vect_db::DiagLevel::Info))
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
