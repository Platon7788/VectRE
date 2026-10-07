//! Окно «Строки» вкладки: открытие, данные, xrefs строки.

use egui::Ui;

use super::App;
use crate::i18n::Key;
use crate::listing_doc::ListingDoc;
use crate::view::LoadState;
use crate::worker::Job;

impl App {
    /// STR-UI: чип «Строки» — открыть окно строк текущей вкладки или, если
    /// оно уже открыто, поднять его наверх. Строки образа запрашиваются
    /// сразу (не с первым кадром окна). `false` — вкладки образца нет.
    pub(crate) fn open_strings_window(&mut self) -> bool {
        let Some(image_id) = self.view.current_tab() else {
            return false;
        };
        let win = &mut self.tables.entry(image_id).or_default().strings;
        win.raise = win.open;
        win.open = true;
        self.request_strings_data(image_id);
        true
    }

    /// Окно строк вкладки открыто.
    pub(crate) fn strings_window_open(&self, image_id: u64) -> bool {
        self.tables.get(&image_id).is_some_and(|t| t.strings.open)
    }

    /// Данные окна строк: сами строки (`Job::LoadStrings`, раз на образ,
    /// когда слот открыт) и счёт ссылок на них (`Job::StringXrefs`, раз на
    /// версию функций, когда discovery кончилась).
    fn request_strings_data(&mut self, image_id: u64) {
        if self.view.needs_strings_load(image_id) && self.view.is_slot_open(image_id) {
            self.view.set_strings_loading(image_id);
            self.send_job(Job::LoadStrings { image_id });
        }
        if matches!(self.view.strings_of(image_id), Some(LoadState::Ready(_)))
            && self.view.functions_final(image_id)
        {
            let fver = self.view.functions_version(image_id);
            let have = self.view.string_xrefs_of(image_id).map(|(v, _)| v);
            if have != Some(fver) && self.string_xrefs_requested.insert((image_id, fver)) {
                self.send_job(Job::StringXrefs { image_id, functions_version: fver });
            }
        }
    }

    /// Почему в колонке XREF ещё нет чисел (`None` — есть).
    fn string_xrefs_note(&self, image_id: u64) -> Option<Key> {
        if self.view.string_xrefs_of(image_id).is_some() {
            return None;
        }
        if !self.view.functions_final(image_id) {
            return Some(Key::StringsXrefsWait);
        }
        Some(Key::StringsXrefsPending)
    }

    /// STR-UI: окно строк **текущей** вкладки. Окна других вкладок держат
    /// своё состояние (`ImageTables::strings`) и показываются, когда их
    /// вкладка снова текущая: переход из окна — в листинг этого образа.
    pub(super) fn show_strings(&mut self, ui: &mut Ui) {
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !self.strings_window_open(image_id) {
            return;
        }
        self.request_strings_data(image_id);
        let loc = self.locale();
        let name = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map_or_else(String::new, |i| i.name.clone());
        let title = loc.t(Key::StringsWindowTitle).replace("{name}", &name);
        let note = self.string_xrefs_note(image_id).map(|k| loc.t(k));
        let analysis_open = self.sample_analysis_open(Some(image_id));
        let bits = self.va_bits();
        let ctx = ui.ctx().clone();
        let fr = crate::strings_window::StringsFrame {
            image_id,
            title: &title,
            loc,
            bits,
            analysis_open,
            state: self.view.strings_of(image_id),
            xrefs: self.view.string_xrefs_of(image_id).map(|(_, c)| c),
            xrefs_note: note,
        };
        let win = &mut self.tables.entry(image_id).or_default().strings;
        let action = crate::strings_window::show(&ctx, &fr, win);
        match action {
            Some(crate::strings_window::StringsAction::Listing(addr)) => self.jump_to_va(addr),
            Some(crate::strings_window::StringsAction::Hex(addr, len)) => {
                // RV-H H7: Hex — вид образа: курсор на строке, выделены её байты.
                self.view.select_listing(addr);
                self.listing_goto(addr);
                self.hex_open = true;
                self.tables.entry(image_id).or_default().hex.pending =
                    Some(addr..addr.saturating_add(len.max(1)));
            }
            Some(crate::strings_window::StringsAction::Xrefs(addr)) => {
                self.show_string_xrefs(image_id, addr);
            }
            None => {}
        }
    }

    /// «Показать ссылки» из окна строк: листинг на адрес строки и панель
    /// `X` листинга на нём — та же, что по `X` (ответ воркера ляжет в неё).
    fn show_string_xrefs(&mut self, image_id: u64, addr: u64) {
        self.jump_to_va(addr);
        let (to, from) = self
            .xrefs
            .get(&image_id)
            .and_then(|m| m.get(&addr))
            .map(|x| (x.to.clone(), x.from.clone()))
            .unwrap_or_default();
        let title = match self.view.strings_of(image_id) {
            Some(LoadState::Ready(rows)) => {
                let i = rows.partition_point(|r| r.addr < addr);
                rows.get(i)
                    .filter(|r| r.addr == addr)
                    .map(|r| crate::strings_window::escape_text(&r.text, 40))
                    .unwrap_or_default()
            }
            _ => String::new(),
        };
        // Внешняя панель использует тот же managed lifecycle; Source
        // согласует фактическую версию и готовые секции перед рисованием.
        let version = self.docs.get(&image_id).map_or(0, ListingDoc::version);
        let state = &mut self.tables.entry(image_id).or_default().listing;
        let _ = state.begin_xrefs_request(addr, title, version);
        if let Some(popup) = state.xref_popup.as_mut() {
            popup.to = to;
            popup.from = from;
        }
        self.request_xrefs(image_id, addr);
    }
}
