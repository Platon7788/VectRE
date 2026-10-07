//! Черновики прерванных редакторов: сохраняем целиком до явного решения.

use std::collections::VecDeque;
use std::path::PathBuf;

use egui_listing::{EditInterrupted, EditableRole, ListingEvents, SymbolRename};

use super::App;

fn text(locale: crate::i18n::Locale, ru: &'static str, en: &'static str) -> &'static str {
    match locale {
        crate::i18n::Locale::Ru => ru,
        crate::i18n::Locale::En => en,
    }
}

fn reason_text(
    locale: crate::i18n::Locale,
    reason: egui_listing::EditInterruptionReason,
) -> &'static str {
    use egui_listing::EditInterruptionReason::*;
    match reason {
        TargetMissing => text(locale, "Исходная строка исчезла", "Original row is missing"),
        IdentityChanged => {
            text(locale, "Документ или строка изменились", "Document or row changed")
        }
        TextConflict => text(locale, "Исходный текст изменился", "Original text changed"),
        PermissionDenied => {
            text(locale, "Редактирование больше не разрешено", "Editing is no longer allowed")
        }
        AmbiguousTarget => {
            text(locale, "Исходная строка неоднозначна", "Original row is ambiguous")
        }
        Offscreen => text(
            locale,
            "Редактор вышел за видимую область",
            "Editor moved outside the visible area",
        ),
        DataChanged => {
            text(locale, "Данные изменились во время кадра", "Data changed during the frame")
        }
        MissingOrigin => {
            text(locale, "Исходная сессия не найдена", "Original editing session is missing")
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum RecoveryPane {
    Listing,
    C,
}

/// Очередь не имеет вытеснения: новый черновик не уничтожает прежний.
#[derive(Default)]
pub(crate) struct ListingRecovery {
    items: VecDeque<RecoveredDraft>,
}

impl ListingRecovery {
    pub(super) fn len(&self) -> usize {
        self.items.len()
    }
}

struct RecoveredDraft {
    image_id: u64,
    pane: RecoveryPane,
    interrupted: EditInterrupted,
    epoch: Option<u64>,
    project: Option<PathBuf>,
    image: Option<(PathBuf, [u8; 32])>,
}

impl App {
    /// Вызывается до удаления эпохи/метаданных вкладки или подтверждения
    /// выхода. Закрытие не превращается в молчаливый отказ от черновика.
    pub(super) fn preserve_listing_editors(&mut self, image_id: u64) {
        let Some(tables) = self.tables.get_mut(&image_id) else { return };
        // Отмена подтверждения выхода оставляет тот же документ. Забираем
        // только editor, не очищая session marks/bookmarks/курсор/выделение.
        // Widget entry с editing=None очищает приватный origin редактора.
        let drafts = [
            (RecoveryPane::Listing, tables.listing.editing.take()),
            (RecoveryPane::C, tables.c_pane.state.editing.take()),
        ];
        for (pane, draft) in drafts {
            if let Some(draft) = draft {
                let mut events = ListingEvents {
                    edit_interrupted: Some(EditInterrupted {
                        draft,
                        reason: egui_listing::EditInterruptionReason::IdentityChanged,
                    }),
                    ..Default::default()
                };
                self.consume_listing_recovery(image_id, pane, &mut events);
            }
        }
    }

    /// Потребляем событие один раз, до разбора остальных событий кадра.
    pub(crate) fn consume_listing_recovery(
        &mut self,
        image_id: u64,
        pane: RecoveryPane,
        events: &mut ListingEvents,
    ) {
        let Some(interrupted) = events.edit_interrupted.take() else { return };
        self.listing_recovery.items.push_back(RecoveredDraft {
            image_id,
            pane,
            interrupted,
            epoch: self.image_epoch.get(&image_id).copied(),
            project: self.view.project_path().map(PathBuf::from),
            image: self
                .view
                .images()
                .iter()
                .find(|image| image.image_id == image_id)
                .map(|image| (image.path.clone(), image.sha256)),
        });
    }

    fn recovered_target_is_current(&self, item: &RecoveredDraft) -> bool {
        if item.epoch != self.image_epoch.get(&item.image_id).copied()
            || item.project.as_deref() != self.view.project_path()
            || item.image.is_none()
            || item.image
                != self
                    .view
                    .images()
                    .iter()
                    .find(|image| image.image_id == item.image_id)
                    .map(|image| (image.path.clone(), image.sha256))
            || item.interrupted.reason == egui_listing::EditInterruptionReason::PermissionDenied
        {
            return false;
        }
        let draft = &item.interrupted.draft;
        match draft.role {
            EditableRole::Comment => draft.address.is_some_and(|address| {
                self.view.comment(item.image_id, address).unwrap_or_default() == draft.old.as_str()
            }),
            EditableRole::Label => {
                !draft.buffer.trim().is_empty()
                    && draft.symbol.is_some_and(|symbol| {
                        self.view.row_at_addr(item.image_id, symbol.0).is_some_and(|row| {
                            row.shown(self.view.name_display()) == draft.old.as_str()
                        })
                    })
            }
            EditableRole::None => false,
        }
    }

    fn apply_recovered_draft(&mut self) {
        let Some(item) = self.listing_recovery.items.front() else { return };
        if !self.recovered_target_is_current(item) {
            return;
        }
        let image_id = item.image_id;
        // Копия нужна только по явному Apply: original остаётся в очереди
        // до подтверждённого изменения модели, в том числе для scratch.
        let draft = item.interrupted.draft.clone();
        let expected = draft.buffer.trim();
        let accepted = match draft.role {
            EditableRole::Comment => {
                let address = draft.address.unwrap();
                let _ = self.apply_comment(
                    image_id,
                    address,
                    &draft.buffer,
                    false,
                    vect_project::origin::HUMAN,
                );
                // None означает и session-only success, и no-op; проверяем
                // модель вместо неверного толкования optional writer ticket.
                self.view.comment(image_id, address).unwrap_or_default() == expected
            }
            EditableRole::Label => {
                let symbol = draft.symbol.unwrap();
                self.rename_from_listing(
                    image_id,
                    SymbolRename {
                        address: draft.address,
                        symbol,
                        old: draft.old.clone(),
                        new: draft.buffer.clone(),
                    },
                );
                self.view
                    .row_at_addr(image_id, symbol.0)
                    .is_some_and(|row| row.shown(self.view.name_display()) == expected)
            }
            EditableRole::None => false,
        };
        if accepted {
            self.listing_recovery.items.pop_front();
        }
    }

    /// Окно не исчезает по таймеру/смене вкладки; закрытие — отдельное явное
    /// действие. Layout превью ограничен, полный текст доступен через Copy.
    pub(super) fn show_listing_recovery(&mut self, ctx: &egui::Context) {
        let Some(item) = self.listing_recovery.items.front() else { return };
        let allowed = self.recovered_target_is_current(item);
        let locale = self.locale();
        let mut action = None;
        egui::Window::new(text(locale, "Сохранённый черновик", "Recovered draft"))
            .id(egui::Id::new("listing-recovery"))
            .default_width(460.0)
            .resizable(true)
            .show(ctx, |ui| {
                let pane = match item.pane {
                    RecoveryPane::Listing => text(locale, "Листинг", "Listing"),
                    RecoveryPane::C => "C",
                };
                ui.label(format!("{} {} · {pane}", text(locale, "Образ", "Image"), item.image_id));
                ui.label(reason_text(locale, item.interrupted.reason));
                ui.label(format!(
                    "{}: {}",
                    text(locale, "Сохранено черновиков", "Saved drafts"),
                    self.listing_recovery.items.len()
                ));
                let draft = &item.interrupted.draft;
                if let Some(address) = draft.address {
                    ui.label(format!("{}: {address:#x}", text(locale, "Адрес", "Address")));
                }
                let mut chars = draft.buffer.chars();
                let mut preview: String = chars
                    .by_ref()
                    .take(512)
                    .map(|ch| if ch.is_control() { ' ' } else { ch })
                    .collect();
                if chars.next().is_some() {
                    preview.push('…');
                }
                ui.label(preview);
                ui.label(text(
                    locale,
                    "Текст не применён. Копирование сохраняет черновик целиком.",
                    "Text has not been applied. Copy preserves the entire draft.",
                ));
                ui.horizontal(|ui| {
                    if ui.button(text(locale, "Копировать черновик", "Copy draft")).clicked()
                    {
                        action = Some(0);
                    }
                    if ui
                        .add_enabled(allowed, egui::Button::new(text(locale, "Применить", "Apply")))
                        .on_disabled_hover_text(text(
                            locale,
                            "Образ, права или исходный текст изменились; скопируйте черновик.",
                            "Image, permission or original text changed; copy the draft instead.",
                        ))
                        .clicked()
                    {
                        action = Some(1);
                    }
                    if ui.button(text(locale, "Удалить черновик", "Discard draft")).clicked()
                    {
                        action = Some(2);
                    }
                    if self.listing_recovery.items.len() > 1
                        && ui.button(text(locale, "Следующий", "Next")).clicked()
                    {
                        action = Some(3);
                    }
                });
            });
        match action {
            Some(0) => ctx.copy_text(item.interrupted.draft.buffer.clone()),
            Some(1) => {
                self.apply_recovered_draft();
            }
            Some(2) => {
                self.listing_recovery.items.pop_front();
            }
            Some(3) => {
                let item = self.listing_recovery.items.pop_front().unwrap();
                self.listing_recovery.items.push_back(item);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_listing::{EditContext, EditInterruptionReason};
    use egui_test_rig::{Rig, ev};

    fn event(buffer: &str) -> ListingEvents {
        ListingEvents {
            edit_interrupted: Some(EditInterrupted {
                reason: EditInterruptionReason::Offscreen,
                draft: EditContext {
                    line: 7,
                    address: Some(0x1007),
                    role: EditableRole::Comment,
                    symbol: None,
                    token: None,
                    old: "".into(),
                    buffer: buffer.into(),
                    focus_pending: false,
                },
            }),
            ..Default::default()
        }
    }

    #[test]
    fn both_panes_retain_multiple_lossless_drafts_and_only_explicit_copy_publishes_text() {
        let mut app = App::new(|| {});
        app.on_listing_frame(
            1,
            crate::listing_pane::PaneOutput {
                events: event("  строка 😀 e\u{301}  "),
                ..Default::default()
            },
        );
        app.on_c_frame(1, event("second draft"));
        assert_eq!(app.listing_recovery.items.len(), 2);
        assert_eq!(
            app.listing_recovery.items[0].interrupted.draft.buffer,
            "  строка 😀 e\u{301}  "
        );
        assert_eq!(app.listing_recovery.items[1].interrupted.draft.buffer, "second draft");
        let rig = Rig::new([800.0, 600.0]);
        let mut output = rig.frame(vec![], |ui| app.show_listing_recovery(ui.ctx()));
        for _ in 0..3 {
            output = rig.frame(vec![], |ui| app.show_listing_recovery(ui.ctx()));
        }
        assert!(output.copied_text().is_none());
        assert!(output.has_text("Сохранённый черновик"));
        let copy =
            output.text_hits().into_iter().find(|hit| hit.text == "Копировать черновик").unwrap();
        let output = rig
            .frame(ev::click(copy.pos + egui::vec2(8.0, 6.0), egui::Modifiers::NONE), |ui| {
                app.show_listing_recovery(ui.ctx())
            });
        assert_eq!(output.copied_text().as_deref(), Some("  строка 😀 e\u{301}  "));
        assert_eq!(app.listing_recovery.items.len(), 2, "Copy не удаляет единственную копию draft");
        assert!(!app.recovered_target_is_current(&app.listing_recovery.items[0]));
    }

    #[test]
    fn recovery_apply_is_explicit_and_rejects_conflicting_text_or_reopened_image() {
        let mut app = App::new(|| {});
        let id = crate::SCRATCH_IMAGE_ID;
        app.view.add_scratch(crate::view::ImageTab {
            image_id: id,
            name: "recovery.exe".into(),
            path: "recovery.exe".into(),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1000,
            entry: None,
            sha256: [0; 32],
        });
        app.image_epoch.insert(id, 11);
        app.on_c_frame(id, event("recovered note"));
        assert!(app.view.comment(id, 0x1007).is_none(), "нет автоматического применения");
        assert!(app.recovered_target_is_current(&app.listing_recovery.items[0]));
        app.view.set_comment(id, 0x1007, "external edit");
        assert!(!app.recovered_target_is_current(&app.listing_recovery.items[0]));
        app.view.set_comment(id, 0x1007, "");
        app.image_epoch.insert(id, 12);
        assert!(
            !app.recovered_target_is_current(&app.listing_recovery.items[0]),
            "same id не означает same opening"
        );
        app.image_epoch.insert(id, 11);
        app.settings.application.language = crate::i18n::Locale::En;
        let rig = Rig::new([800.0, 600.0]);
        let mut output = rig.frame(vec![], |ui| app.show_listing_recovery(ui.ctx()));
        for _ in 0..3 {
            output = rig.frame(vec![], |ui| app.show_listing_recovery(ui.ctx()));
        }
        assert!(output.has_text("Recovered draft"));
        assert!(output.has_text("Editor moved outside the visible area"));
        let apply = output.text_hits().into_iter().find(|hit| hit.text == "Apply").unwrap();
        rig.frame(ev::click(apply.pos + egui::vec2(8.0, 6.0), egui::Modifiers::NONE), |ui| {
            app.show_listing_recovery(ui.ctx())
        });
        assert_eq!(app.view.comment(id, 0x1007), Some("recovered note"));
        assert!(app.listing_recovery.items.is_empty());
    }

    #[test]
    fn blank_label_apply_keeps_the_lossless_draft() {
        let mut app = App::new(|| {});
        let id = crate::SCRATCH_IMAGE_ID;
        app.view.add_scratch(crate::view::ImageTab {
            image_id: id,
            name: "label.exe".into(),
            path: "label.exe".into(),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1000,
            entry: None,
            sha256: [0; 32],
        });
        app.view.set_functions(
            id,
            vec![crate::view::FunctionRow::folded(0x1000, 0x1000, Some("f"), None)],
            None,
        );
        let mut events = event(" \t  ");
        let draft = &mut events.edit_interrupted.as_mut().unwrap().draft;
        draft.role = EditableRole::Label;
        draft.symbol = Some(egui_listing::SymbolId(0x1000));
        draft.old = "f".into();
        app.on_c_frame(id, events);
        assert!(!app.recovered_target_is_current(&app.listing_recovery.items[0]));
        app.apply_recovered_draft();
        assert_eq!(app.listing_recovery.len(), 1);
        assert_eq!(app.listing_recovery.items[0].interrupted.draft.buffer, " \t  ");
    }

    #[test]
    fn close_preserves_both_editors_before_metadata_is_dropped_and_never_duplicates_drafts() {
        let mut app = App::new(|| {});
        let id = crate::SCRATCH_IMAGE_ID;
        app.view.add_scratch(crate::view::ImageTab {
            image_id: id,
            name: "close.exe".into(),
            path: "close.exe".into(),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1000,
            entry: None,
            sha256: [0; 32],
        });
        app.image_epoch.insert(id, 42);
        let tables = app.tables.entry(id).or_default();
        tables.listing.editing = event("listing 😀").edit_interrupted.map(|event| event.draft);
        tables.c_pane.state.editing = event("C 界").edit_interrupted.map(|event| event.draft);
        app.preserve_listing_editors(id);
        assert_eq!(app.listing_recovery.len(), 2);
        for draft in &app.listing_recovery.items {
            assert_eq!(draft.epoch, Some(42));
            assert!(draft.image.is_some());
            assert_eq!(
                draft.interrupted.reason,
                egui_listing::EditInterruptionReason::IdentityChanged
            );
        }
        assert_eq!(app.listing_recovery.items[0].interrupted.draft.buffer, "listing 😀");
        assert_eq!(app.listing_recovery.items[1].interrupted.draft.buffer, "C 界");
        app.preserve_listing_editors(id);
        assert_eq!(app.listing_recovery.len(), 2);
        app.image_epoch.remove(&id);
        assert!(!app.recovered_target_is_current(&app.listing_recovery.items[0]));
    }

    #[test]
    fn exit_then_actual_cancel_keeps_both_panes_annotations_cursor_and_selection() {
        let mut app = App::new(|| {});
        app.phase = super::super::Phase::Main;
        let id = crate::SCRATCH_IMAGE_ID;
        let tables = app.tables.entry(id).or_default();
        for (index, state) in
            [&mut tables.listing, &mut tables.c_pane.state].into_iter().enumerate()
        {
            let address = 0x1007 + index as u64;
            state.marks.set(
                address,
                egui_listing::Mark { color: egui::Color32::RED, label: "keep marker".into() },
            );
            state.bookmarks.set_slot(3, address, "keep bookmark");
            state.selection.replace_ranges(std::iter::once(7..9));
            state.cursor = Some(egui_listing::Cursor { line: 7, address: Some(address) });
            state.char_sel = Some(egui_listing::CharSelection { line: 7, start: 1, end: 3 });
            state.editing = event("draft 😀").edit_interrupted.map(|event| event.draft);
        }
        assert_eq!(app.request_exit(), super::super::ExitDecision::PendingConfirmation);
        assert_eq!(app.listing_recovery.len(), 2);
        assert_eq!(app.confirm.drafts_pending, 2);
        let rig = Rig::new([900.0, 600.0]);
        let locale = crate::i18n::Locale::Ru;
        let mut choice = None;
        let mut output = rig.frame(vec![], |ui| {
            choice = crate::confirm::show(ui.ctx(), &mut app.confirm, locale);
        });
        for _ in 0..3 {
            output = rig.frame(vec![], |ui| {
                choice = crate::confirm::show(ui.ctx(), &mut app.confirm, locale);
            });
        }
        assert!(app.confirm.open && choice.is_none());
        let cancel = output
            .text_hits()
            .into_iter()
            .find(|hit| hit.text == locale.t(crate::i18n::Key::ConfirmCancel))
            .unwrap();
        rig.frame(ev::click(cancel.pos + egui::vec2(8.0, 6.0), egui::Modifiers::NONE), |ui| {
            choice = crate::confirm::show(ui.ctx(), &mut app.confirm, locale);
        });
        assert!(
            !app.confirm.open && choice.is_none(),
            "реальная Cancel кнопка не подтверждает выход"
        );
        assert!(!app.exit_confirmed);
        let tables = &app.tables[&id];
        for (index, state) in [&tables.listing, &tables.c_pane.state].into_iter().enumerate() {
            let address = 0x1007 + index as u64;
            assert_eq!(state.marks.get(address).unwrap().label.as_str(), "keep marker");
            assert_eq!(state.bookmarks.slot(3), Some(address));
            assert_eq!(state.bookmarks.get(address).unwrap().label.as_str(), "keep bookmark");
            assert_eq!(state.selection.len(), 2);
            assert_eq!(state.cursor_address(), Some(address));
            assert_eq!(state.char_sel.unwrap().normalized(), (1, 3));
            assert!(state.editing.is_none());
        }
        app.preserve_listing_editors(id);
        assert_eq!(app.listing_recovery.len(), 2, "повторная проверка не дублирует draft");
    }
}
