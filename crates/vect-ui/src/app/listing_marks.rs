//! Маркеры (`M`) и закладки (`Ctrl+B`) листинга переживают закрытие вкладки
//! и проекта: каждая порция `ListingEvents::mark_changed` (массовое
//! действие присылает их по кадрам, в том числе прерванное — `Partial`) и
//! каждое `bookmark_toggled` уходят писателю в файл знаний вкладки (проект
//! или хранилище образца — как комментарии), ключ — RVA. Когда база
//! вкладки известна (проба образца, открытие слота), они читаются и ложатся
//! в `ListingState` вкладки (поверх правок пользователя — нет, повторное
//! чтение безвредно).
//!
//! Слоты закладок (`Ctrl+Alt+цифра`) и удаление из списка закладок
//! (`Ctrl+K`) виджет событием не сообщает — сохраняются только слоты,
//! известные на момент переключения закладки (просьба к egui-listing).

use egui_listing::{ListingEvents, Mark};
use vect_project::{ListingBookmark, ListingMark, ListingMarks};

use super::App;
use crate::i18n::Key;
use crate::view::{rva_of, va_of};
use crate::worker::{Job, ListingMarksOp};

impl App {
    /// База вкладки известна: её маркеры и закладки — из файла знаний,
    /// если он есть.
    pub(crate) fn request_listing_marks(&mut self, image_id: u64) {
        if let Some(project) = self.readable_knowledge_file(image_id) {
            self.send_job(Job::ListingMarks { project, image_id, op: ListingMarksOp::Read });
        }
    }

    /// Маркеры и закладки кадра листинга → файл знаний вкладки.
    pub(crate) fn persist_listing_marks(&mut self, image_id: u64, ev: &ListingEvents) {
        if ev.mark_changed.is_none() && ev.bookmark_toggled.is_none() {
            return;
        }
        let Some(base) = self.view.known_base(image_id) else {
            return;
        };
        let bookmark = ev.bookmark_toggled.map(|(addr, added)| {
            let entry = added
                .then(|| self.tables.get(&image_id)?.listing.bookmarks.get(addr))
                .flatten()
                .map(|e| ListingBookmark { slot: e.slot, label: e.label.to_string() });
            (rva_of(addr, base), entry)
        });
        let Some(project) = self.annotation_target(image_id) else {
            return;
        };
        if let Some(change) = &ev.mark_changed {
            let rvas = change.addresses.iter().map(|&a| rva_of(a, base)).collect();
            let mark = change
                .mark
                .as_ref()
                .map(|m| ListingMark { rgba: m.color.to_array(), label: m.label.to_string() });
            let op = ListingMarksOp::Marks { rvas, mark };
            self.send_job(Job::ListingMarks { project: project.clone(), image_id, op });
        }
        if let Some((rva, bookmark)) = bookmark {
            let op = ListingMarksOp::Bookmark { rva, bookmark };
            self.send_job(Job::ListingMarks { project, image_id, op });
        }
    }

    /// Ответ писателя: прочитанное — в листинг открытой вкладки (поверх не
    /// ложится: правка пользователя, успевшая раньше ответа, сильнее);
    /// ошибка — тост, даже если вкладки уже нет.
    pub(crate) fn on_listing_marks(
        &mut self,
        image_id: u64,
        result: Result<Option<ListingMarks>, String>,
    ) {
        match result {
            Ok(None) => {}
            Ok(Some(stored)) => {
                if !self.tab_open(image_id) {
                    return;
                }
                let Some(base) = self.view.known_base(image_id) else {
                    return;
                };
                let state = &mut self.tables.entry(image_id).or_default().listing;
                restore(state, base, &stored);
            }
            Err(err) => {
                tracing::warn!(image_id, %err, "listing marks not saved or read");
                let text = self.locale().t(Key::ListingMarksFailed).replace("{err}", &err);
                self.toasts.push_warn(text);
            }
        }
    }
}

/// Сохранённое (`rva`) → состояние листинга (VA = база + rva); занятые
/// адреса не трогаются.
fn restore(state: &mut egui_listing::ListingState, base: u64, stored: &ListingMarks) {
    for (&rva, m) in &stored.marks {
        let addr = va_of(rva, base);
        if !state.marks.contains(addr) {
            let color = crate::theme::stored_color(m.rgba);
            state.marks.set(addr, Mark { color, label: m.label.as_str().into() });
        }
    }
    for (&rva, b) in &stored.bookmarks {
        let addr = va_of(rva, base);
        if state.bookmarks.contains(addr) {
            continue;
        }
        match b.slot {
            Some(slot) if state.bookmarks.slot(slot).is_none() => {
                state.bookmarks.set_slot(slot, addr, &b.label);
            }
            _ => {
                state.bookmarks.toggle(addr, &b.label);
            }
        }
    }
}

#[cfg(test)]
mod tests;
