//! Окно «Файл» вкладки (W1): пункт меню «Окна ▾», открытие, задание
//! сводки и её ответ, показ.

use egui::Ui;

use super::App;
use crate::file_window::FileData;
use crate::i18n::Key;
use crate::worker::Job;

impl App {
    /// Открыть окно «Файл» текущей вкладки или поднять открытое. Сводку
    /// просит первое открытие; дальше она в кэше вкладки. `false` —
    /// вкладки образца нет.
    pub(crate) fn open_file_window(&mut self) -> bool {
        let Some(image_id) = self.view.current_tab() else {
            return false;
        };
        let win = &mut self.tables.entry(image_id).or_default().file;
        win.raise = win.open;
        win.open = true;
        if matches!(win.data, FileData::Idle) {
            self.start_triage(image_id);
        }
        true
    }

    /// Окно «Файл» вкладки открыто.
    pub(crate) fn file_window_open(&self, image_id: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.file.open)
    }

    /// Послать задание сводки, если оно не идёт.
    fn start_triage(&mut self, image_id: u64) {
        let win = &mut self.tables.entry(image_id).or_default().file;
        if matches!(win.data, FileData::Computing) {
            return;
        }
        win.data = FileData::Computing;
        self.send_job(Job::Triage { image_id });
    }

    /// Ответ задания сводки (ответ закрытой вкладки отброшен раньше).
    pub(super) fn on_triage(
        &mut self,
        image_id: u64,
        rows: Result<Vec<vect_image::triage::rows::Row>, String>,
    ) {
        if let Err(why) = &rows {
            tracing::info!(image_id, %why, "file triage refused");
        }
        self.tables.entry(image_id).or_default().file.data = FileData::Done(rows);
    }

    /// Окно «Файл» **текущей** вкладки.
    pub(super) fn show_file_window(&mut self, ui: &mut Ui) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !self.file_window_open(image_id) {
            return;
        }
        let loc = self.locale();
        let name = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map_or_else(String::new, |i| i.name.clone());
        let title = loc.t(Key::FileWindowTitle).replace("{name}", &name);
        let fr = crate::file_window::FileFrame { image_id, title: &title, loc };
        let ctx = ui.ctx().clone();
        let win = &mut self.tables.entry(image_id).or_default().file;
        if crate::file_window::show(&ctx, &fr, win) {
            win.data = FileData::Idle;
            self.start_triage(image_id);
        }
    }
}
