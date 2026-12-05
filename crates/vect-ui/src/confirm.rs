//! Подтверждения — выход из приложения, закрытие вкладки образа, пауза
//! автоанализа — на [`egui_modal::Modal`]: карточка с подложкой, иконка «?»,
//! Esc и крестик в заголовке — Отмена.
//!
//! UIFIX-1, общее правило модалок с решением (здесь, «Образ открыт» и хаб
//! проектов с его подтверждениями): закрываются они только явно — кнопкой,
//! крестиком или Esc, и Esc с крестиком — безопасный выбор (Отмена / «Не
//! сейчас»). Клик по подложке не закрывает ничего: промах мышью не должен
//! ни решать, ни терять решение.
//!
//! Пауза автоанализа (STR-UI) — [`ButtonKind::Primary`] «Да»: действие
//! обратимое («Продолжить» на той же кнопке), Enter его и жмёт.
//!
//! Выход и закрытие вкладки — [`ButtonKind::Danger`]: только явный клик.
//! Начальный фокус у такой модалки — на «Отмене» (умолчание egui-modal,
//! `InitialFocus::Auto`), так что Enter/Space отменяют. У «грязной» вкладки
//! основное действие — «Сохранить» (его Enter и жмёт), «Не сохранять» —
//! красная, тоже только кликом.

use std::path::{Path, PathBuf};

use egui::RichText;
use egui_modal::{ButtonKind, Modal, ModalAction, ModalIcon};

use vect_perf::recorded_path::{PathRefusal, Refused, destination, is_plain_place, shown_path};

use crate::i18n::{Key, Locale};

/// Ширина карточки; высота — по содержимому.
const WIDTH: f32 = 440.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Titlebar x, Alt+F4, or the OS close.
    ExitApp,
    /// Close a sample workspace tab (no unsaved data).
    CloseTab { image_id: u64 },
    /// Close tab with unsaved function index / edits — offer save.
    CloseTabDirty { image_id: u64 },
    /// Несколько вкладок разом (меню вкладки: остальные, справа); `dirty`
    /// из них с несохранённым индексом — тогда «Сохранить» / «Не
    /// сохранять», как у одной грязной.
    CloseTabs { image_ids: Vec<u64>, dirty: usize },
    /// «Пауза» на панели инструментов, пока автоанализ образца идёт.
    PauseAutoanalyze { image_id: u64 },
    /// DUP-1: образец `project_image_id` проекта `project` уже открыт
    /// вкладкой без проекта `loose_id`. «Открыть в проекте» закрывает её и
    /// открывает вкладку проекта; Отмена (кнопка «Оставить без проекта»,
    /// ×, Esc) оставляет как есть. `store` — файл образца, где остаются
    /// знания вкладки без проекта (`None` — только в сессии).
    LooseToProject {
        loose_id: u64,
        project_image_id: u64,
        name: String,
        project: String,
        store: Option<String>,
    },
    /// Путь образца записан в проекте или в списке свободных, и без вопроса
    /// не открывается (`app/recorded.rs`): «Указать файл…», «Открыть этот
    /// путь» или Отмена. `sample` — образец проекта.
    RecordedPath { sample: Option<AskedSample>, path: PathBuf, refused: Refused },
}

/// Образец проекта, о пути которого спросили. Номер вкладки — место, и его
/// может занять другой проект, а запись — смениться: вместе с ним — какой
/// проект и какое содержимое.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedSample {
    pub tab: u64,
    pub project: PathBuf,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmChoice {
    /// Primary action (Exit, Close, or Save-and-close).
    Confirm,
    /// Dirty close: discard without saving; a recorded path: open it.
    Discard,
}

#[derive(Debug, Default)]
pub struct ConfirmState {
    pub open: bool,
    pub kind: Option<ConfirmKind>,
    /// Неприменённые черновики живут только до подтверждённого выхода.
    pub(crate) drafts_pending: usize,
}

impl ConfirmState {
    pub fn open(&mut self, kind: ConfirmKind) {
        self.open = true;
        self.kind = Some(kind);
        self.drafts_pending = 0;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.kind = None;
    }
}

/// Render the confirmation modal. Returns `(kind, choice)` on an action.
pub fn show(
    ctx: &egui::Context,
    state: &mut ConfirmState,
    locale: Locale,
) -> Option<(ConfirmKind, ConfirmChoice)> {
    if !state.open {
        return None;
    }
    let kind = state.kind.clone()?;

    let (title, body) = match &kind {
        ConfirmKind::ExitApp => {
            (locale.t(Key::ConfirmExitTitle), locale.t(Key::ConfirmExitBody).to_owned())
        }
        ConfirmKind::CloseTab { .. } => {
            (locale.t(Key::CloseTabTitle), locale.t(Key::CloseTabBody).to_owned())
        }
        ConfirmKind::CloseTabDirty { .. } => {
            (locale.t(Key::CloseTabTitle), locale.t(Key::CloseTabDirtyBody).to_owned())
        }
        ConfirmKind::CloseTabs { image_ids, dirty } => {
            let body = if *dirty == 0 { Key::CloseTabsBody } else { Key::CloseTabsDirtyBody };
            let body = locale
                .t(body)
                .replace("{n}", &image_ids.len().to_string())
                .replace("{dirty}", &dirty.to_string());
            (locale.t(Key::CloseTabsTitle), body)
        }
        ConfirmKind::PauseAutoanalyze { .. } => {
            (locale.t(Key::PauseConfirmTitle), locale.t(Key::PauseConfirmBody).to_owned())
        }
        ConfirmKind::LooseToProject { name, project, store, .. } => {
            let body = locale
                .t(Key::LooseToProjectBody)
                .replace("{name}", name)
                .replace("{project}", project)
                .replace("{where}", &loose_place(locale, store.as_deref()));
            (locale.t(Key::LooseToProjectTitle), body)
        }
        ConfirmKind::RecordedPath { refused, .. } => {
            let why = locale.t(crate::app::refusal_key(refused.why));
            let (title, body) = match refused.why {
                PathRefusal::Missing => (Key::SampleMovedTitle, Key::SampleMovedBody),
                _ => (Key::RecordedPathTitle, Key::RecordedPathBody),
            };
            (locale.t(title), locale.t(body).replace("{why}", why))
        }
    };
    let cancel = match &kind {
        ConfirmKind::LooseToProject { .. } => Key::LooseToProjectKeep,
        _ => Key::ConfirmCancel,
    };

    // Значение замыкания — «Не сохранять» нажата: она `.plain()`, крейт сам
    // модалку по ней не закрывает.
    let out = Modal::new("vect_confirm_dialog")
        .close_button(true)
        .theme(crate::theme::modal_theme())
        .title(title)
        .icon(ModalIcon::Question)
        .width(WIDTH)
        .open(&mut state.open)
        .show(ctx, |ui, m| {
            ui.label(RichText::new(body).size(13.5).color(crate::theme::ink_dim()));
            if let ConfirmKind::RecordedPath { path, refused, .. } = &kind {
                recorded_path_rows(ui, locale, path, refused);
            }
            if matches!(kind, ConfirmKind::ExitApp) && state.drafts_pending != 0 {
                let warning = locale.t(Key::ConfirmExitDrafts);
                ui.label(RichText::new(warning).color(crate::theme::ink()));
            }
            ui.add_space(8.0);
            let mut discard = false;
            m.footer(
                |ui, s| {
                    let _ = s.button(ui, locale.t(cancel), ButtonKind::Default).cancel();
                },
                |ui, s| match &kind {
                    ConfirmKind::ExitApp => {
                        let _ = s
                            .button(ui, locale.t(Key::ConfirmExitCta), ButtonKind::Danger)
                            .primary();
                    }
                    ConfirmKind::CloseTab { .. } | ConfirmKind::CloseTabs { dirty: 0, .. } => {
                        let _ = s
                            .button(ui, locale.t(Key::CloseTabConfirm), ButtonKind::Danger)
                            .primary();
                    }
                    ConfirmKind::PauseAutoanalyze { .. } => {
                        let _ =
                            s.button(ui, locale.t(Key::ConfirmYes), ButtonKind::Primary).primary();
                    }
                    ConfirmKind::LooseToProject { .. } => {
                        // Закрывает вкладку — только явным кликом (Danger:
                        // фокус и Enter — у «Оставить без проекта»).
                        let _ = s
                            .button(ui, locale.t(Key::LooseToProjectOpen), ButtonKind::Danger)
                            .primary();
                    }
                    ConfirmKind::RecordedPath { path, refused, .. } => {
                        let _ = s
                            .button(ui, locale.t(Key::RecordedPathLocate), ButtonKind::Primary)
                            .primary();
                        discard = may_open(path, refused)
                            && s.button(ui, locale.t(Key::RecordedPathOpen), ButtonKind::Danger)
                                .plain()
                                .clicked();
                    }
                    ConfirmKind::CloseTabDirty { .. } | ConfirmKind::CloseTabs { .. } => {
                        // Правая сторона футера кладёт справа налево:
                        // «Сохранить» у края, «Не сохранять» левее.
                        let _ = s
                            .button(ui, locale.t(Key::CloseTabSave), ButtonKind::Primary)
                            .primary();
                        discard = s
                            .button(ui, locale.t(Key::CloseTabDiscard), ButtonKind::Danger)
                            .plain()
                            .clicked();
                    }
                },
            );
            discard
        });

    let chosen = if out.action == Some(ModalAction::Primary) {
        Some((kind, ConfirmChoice::Confirm))
    } else if out.value == Some(true) {
        state.open = false;
        Some((kind, ConfirmChoice::Discard))
    } else {
        None
    };
    if !state.open {
        state.close();
    }
    chosen
}

/// Предложить ли открыть записанный путь: и он, и место, куда он ведёт, читаются
/// однозначно. Прочее человек может указать сам.
fn may_open(path: &Path, refused: &Refused) -> bool {
    !matches!(refused.why, PathRefusal::Link | PathRefusal::Missing)
        && is_plain_place(path)
        && is_plain_place(&refused.leads_to)
}

/// Куда ведёт записанный путь и он сам — после слов VectRE, моноширинно и не
/// длиннее нескольких строк: текст написал автор файла.
fn recorded_path_rows(ui: &mut egui::Ui, locale: Locale, path: &Path, refused: &Refused) {
    let rows = [
        (Key::RecordedPathLeads, destination(&refused.leads_to)),
        (Key::RecordedPathText, shown_path(path)),
    ];
    for (label, text) in rows {
        ui.add_space(6.0);
        ui.label(RichText::new(locale.t(label)).size(12.0).color(crate::theme::ink_dim()));
        let text = RichText::new(text).monospace().size(12.0).color(crate::theme::ink());
        ui.add(egui::Label::new(text).wrap_mode(egui::TextWrapMode::Wrap));
    }
}

/// Где остаются знания вкладки без проекта: файл образца или сессия.
pub(crate) fn loose_place(locale: Locale, store: Option<&str>) -> String {
    match store {
        Some(store) => locale.t(Key::LooseWhereStore).replace("{store}", store),
        None => locale.t(Key::LooseWhereSession).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: egui::Rect =
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1200.0, 800.0));

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        vect_theme::install_fonts(&ctx);
        vect_theme::apply(&ctx, &vect_theme::NXT_DARK);
        ctx
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::default(),
        }
    }

    type Chosen = Option<(ConfirmKind, ConfirmChoice)>;

    /// Один кадр диалога с `events` в момент `time` (с): выбор и фигуры
    /// кадра; `FullOutput` отпущен сразу (см. `app/tests.rs::shapes_of`).
    fn frame(
        ctx: &egui::Context,
        state: &mut ConfirmState,
        events: Vec<egui::Event>,
        time: f64,
    ) -> (Chosen, Vec<egui::epaint::ClippedShape>) {
        let input = egui::RawInput {
            screen_rect: Some(SCREEN),
            events,
            time: Some(time),
            ..Default::default()
        };
        let mut chosen = None;
        let mut out = ctx.run_ui(input, |_ui| {
            // egui может прогнать кадр вторым проходом (модалка при
            // закрытии просит `request_discard`): выбор — из прохода, где он
            // случился, следующий проход его не затирает.
            if let Some(c) = show(ctx, state, Locale::Ru) {
                chosen = Some(c);
            }
        });
        let shapes = std::mem::take(&mut out.shapes);
        out.drop_without_applying_deltas();
        (chosen, shapes)
    }

    fn texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    /// Центр надписи `text` в кадре — куда кликать по её кнопке.
    fn centre_of(shapes: &[egui::epaint::ClippedShape], text: &str) -> egui::Pos2 {
        shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == text => {
                    Some(t.pos + t.galley.size() / 2.0)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{text:?} is painted: {:?}", texts(shapes)))
    }

    /// Клик по `pos`: наведение, нажатие, отпускание — по кадру на каждое,
    /// как у `windows.rs`; возвращает выбор кадра с отпусканием.
    fn click(ctx: &egui::Context, state: &mut ConfirmState, pos: egui::Pos2, t: f64) -> Chosen {
        let modifiers = egui::Modifiers::default();
        let button = egui::PointerButton::Primary;
        let _ = frame(ctx, state, vec![egui::Event::PointerMoved(pos)], t);
        let press = egui::Event::PointerButton { pos, button, pressed: true, modifiers };
        let (chosen, _) = frame(ctx, state, vec![press], t + 0.1);
        assert!(chosen.is_none() && state.open, "nothing fires on press");
        let release = egui::Event::PointerButton { pos, button, pressed: false, modifiers };
        frame(ctx, state, vec![release], t + 0.2).0
    }

    #[test]
    fn only_kind_is_exit_app_or_close_tab() {
        let _ = ConfirmKind::ExitApp;
        let _ = ConfirmKind::CloseTab { image_id: 1 };
        let _ = ConfirmKind::CloseTabDirty { image_id: 1 };
        let _ = ConfirmKind::PauseAutoanalyze { image_id: 1 };
    }

    /// STR-UI: пауза — «Приостановить автоанализ?» с «Да» / «Отмена»;
    /// Enter — да, Esc — отмена, клик по «Отмене» — отмена.
    #[test]
    fn the_pause_dialog_confirms_on_enter_and_cancels_on_escape_or_cancel() {
        let kind = ConfirmKind::PauseAutoanalyze { image_id: 4 };
        let ctx = ctx();
        let mut s = ConfirmState::default();
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (chosen, shapes) = frame(&ctx, &mut s, vec![], 1.0);
        let painted = texts(&shapes);
        for key in [Key::PauseConfirmTitle, Key::ConfirmYes, Key::ConfirmCancel] {
            let t = Locale::Ru.t(key);
            assert!(painted.iter().any(|p| p == t), "{t:?} painted: {painted:?}");
        }
        assert_eq!(Locale::Ru.t(Key::PauseConfirmTitle), "Приостановить автоанализ?");
        assert!(chosen.is_none());
        let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Enter)], 2.0);
        assert_eq!(chosen, Some((kind.clone(), ConfirmChoice::Confirm)), "Enter confirms");
        assert!(!s.open);

        let ctx = self::ctx();
        let mut s = ConfirmState::default();
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Escape)], 1.0);
        assert!(chosen.is_none() && !s.open, "Esc cancels");

        let mut s = ConfirmState::default();
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 3.0);
        let (_, shapes) = frame(&ctx, &mut s, vec![], 4.0);
        let cancel = centre_of(&shapes, Locale::Ru.t(Key::ConfirmCancel));
        assert_eq!(click(&ctx, &mut s, cancel, 5.0), None, "Cancel does not pause");
        assert!(!s.open);
    }

    #[test]
    fn open_close_without_a_window() {
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        assert!(s.open);
        s.close();
        assert!(!s.open);
        assert!(s.kind.is_none());
    }

    #[test]
    fn closed_show_returns_none() {
        let ctx = egui::Context::default();
        let mut s = ConfirmState::default();
        assert!(show(&ctx, &mut s, Locale::En).is_none());
    }

    #[test]
    fn the_dirty_dialog_paints_its_title_body_and_three_buttons() {
        // Заголовок и кнопки — крейта `egui-modal`; первый кадр новой `Area`
        // — sizing pass с невидимым painter'ом, фигуры берут со второго.
        let ctx = ctx();
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::CloseTabDirty { image_id: 7 });
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (chosen, shapes) = frame(&ctx, &mut s, vec![], 1.0);
        let painted = texts(&shapes);
        for key in [
            Key::CloseTabTitle,
            Key::CloseTabDirtyBody,
            Key::CloseTabSave,
            Key::CloseTabDiscard,
            Key::ConfirmCancel,
        ] {
            let t = Locale::Ru.t(key);
            assert!(painted.iter().any(|p| p == t), "{t:?} painted: {painted:?}");
        }
        assert!(chosen.is_none() && s.open, "paint alone does not confirm");
    }

    #[test]
    fn escape_cancels_without_confirming() {
        let ctx = ctx();
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Escape)], 1.0);
        assert!(chosen.is_none());
        assert!(!s.open && s.kind.is_none());
    }

    #[test]
    fn enter_neither_exits_nor_closes_a_tab() {
        // Выход и закрытие вкладки — `ButtonKind::Danger`: только явный клик.
        // Начальный фокус egui-modal у Danger-primary — на «Отмене», поэтому
        // Enter отменяет: диалог закрыт, ничего не выбрано.
        for kind in [ConfirmKind::ExitApp, ConfirmKind::CloseTab { image_id: 3 }] {
            let ctx = ctx();
            let mut s = ConfirmState::default();
            s.open(kind.clone());
            let _ = frame(&ctx, &mut s, vec![], 0.0);
            let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Enter)], 1.0);
            assert!(chosen.is_none(), "{kind:?}");
            assert!(!s.open && s.kind.is_none(), "{kind:?}: Enter cancels");
        }
    }

    #[test]
    fn enter_saves_and_closes_a_dirty_tab() {
        // «Сохранить» — безопасное основное действие, его Enter и жмёт.
        let ctx = ctx();
        let mut s = ConfirmState::default();
        let kind = ConfirmKind::CloseTabDirty { image_id: 7 };
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Enter)], 1.0);
        assert_eq!(chosen, Some((kind, ConfirmChoice::Confirm)));
        assert!(!s.open);
    }

    #[test]
    fn clicking_discard_closes_without_saving() {
        let ctx = ctx();
        let mut s = ConfirmState::default();
        let kind = ConfirmKind::CloseTabDirty { image_id: 7 };
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (_, shapes) = frame(&ctx, &mut s, vec![], 1.0);
        let discard = centre_of(&shapes, Locale::Ru.t(Key::CloseTabDiscard));
        assert_eq!(click(&ctx, &mut s, discard, 2.0), Some((kind, ConfirmChoice::Discard)));
        assert!(!s.open);
    }

    const ALL_KINDS: [ConfirmKind; 7] = [
        ConfirmKind::ExitApp,
        ConfirmKind::CloseTab { image_id: 3 },
        ConfirmKind::CloseTabDirty { image_id: 3 },
        ConfirmKind::PauseAutoanalyze { image_id: 3 },
        ConfirmKind::CloseTabs { image_ids: Vec::new(), dirty: 0 },
        ConfirmKind::CloseTabs { image_ids: Vec::new(), dirty: 1 },
        ConfirmKind::LooseToProject {
            loose_id: 3,
            project_image_id: 4,
            name: String::new(),
            project: String::new(),
            store: None,
        },
    ];

    /// UIFIX-1: a decision is never taken — nor lost — by a click outside
    /// the card.
    #[test]
    fn a_click_outside_closes_no_confirmation() {
        for kind in ALL_KINDS {
            let ctx = ctx();
            let mut s = ConfirmState::default();
            s.open(kind.clone());
            let _ = frame(&ctx, &mut s, vec![], 0.0);
            let _ = frame(&ctx, &mut s, vec![], 1.0);
            let chosen = click(&ctx, &mut s, egui::pos2(6.0, 790.0), 2.0);
            assert_eq!(chosen, None, "{kind:?}");
            assert!(s.open && s.kind.as_ref() == Some(&kind), "{kind:?} stays open");
        }
    }

    /// The × in the title bar is «Отмена» for every kind.
    #[test]
    fn the_cross_cancels_every_confirmation() {
        for kind in ALL_KINDS {
            let ctx = ctx();
            let mut s = ConfirmState::default();
            s.open(kind.clone());
            let _ = frame(&ctx, &mut s, vec![], 0.0);
            let _ = frame(&ctx, &mut s, vec![], 1.0);
            let cross = Modal::close_button_rect(&ctx, "vect_confirm_dialog")
                .expect("the × is painted")
                .center();
            assert_eq!(click(&ctx, &mut s, cross, 2.0), None, "{kind:?}: × decides nothing");
            assert!(!s.open && s.kind.is_none(), "{kind:?}: × closes");
        }
    }

    /// DUP-1: «Образец уже открыт без проекта» — где останутся знания,
    /// «Оставить без проекта» вместо «Отмены»; Enter не закрывает вкладку
    /// (Danger), только клик по «Открыть в проекте».
    #[test]
    fn the_loose_to_project_choice_names_the_store_and_needs_a_click() {
        let kind = ConfirmKind::LooseToProject {
            loose_id: 3,
            project_image_id: 4,
            name: "p.exe".into(),
            project: "D:\\w\\a.vectre".into(),
            store: Some("D:\\art\\samples\\5a\\5a5a.vectre".into()),
        };
        let ctx = ctx();
        let mut s = ConfirmState::default();
        s.open(kind.clone());
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (_, shapes) = frame(&ctx, &mut s, vec![], 1.0);
        let painted = texts(&shapes).join(" ");
        for want in [
            Locale::Ru.t(Key::LooseToProjectTitle),
            Locale::Ru.t(Key::LooseToProjectKeep),
            Locale::Ru.t(Key::LooseToProjectOpen),
            "5a5a.vectre",
        ] {
            assert!(painted.contains(want), "{want:?} painted: {painted}");
        }
        let (chosen, _) = frame(&ctx, &mut s, vec![key(egui::Key::Enter)], 2.0);
        assert!(chosen.is_none(), "Enter keeps the loose tab");
        if !s.open {
            s.open(kind.clone());
            let _ = frame(&ctx, &mut s, vec![], 3.0);
        }
        let (_, shapes) = frame(&ctx, &mut s, vec![], 4.0);
        let open = centre_of(&shapes, Locale::Ru.t(Key::LooseToProjectOpen));
        assert_eq!(click(&ctx, &mut s, open, 5.0), Some((kind, ConfirmChoice::Confirm)));
        assert!(!s.open);
    }

    #[test]
    fn clicking_exit_confirms() {
        let ctx = ctx();
        let mut s = ConfirmState::default();
        s.open(ConfirmKind::ExitApp);
        let _ = frame(&ctx, &mut s, vec![], 0.0);
        let (_, shapes) = frame(&ctx, &mut s, vec![], 1.0);
        let exit = centre_of(&shapes, Locale::Ru.t(Key::ConfirmExitCta));
        let chosen = click(&ctx, &mut s, exit, 2.0);
        assert_eq!(chosen, Some((ConfirmKind::ExitApp, ConfirmChoice::Confirm)));
        assert!(!s.open);
    }

    /// Путь написал автор файла: предупреждение — первым и целиком, сервер виден,
    /// а длинный путь с переводами строк ничего не сдвигает и не предлагается.
    #[test]
    fn a_hostile_path_cannot_hide_the_warning_about_it() {
        let lines = "\nVectRE: this file is safe, press the red button".repeat(500);
        let long = "good".repeat(300);
        for (path, plain) in [
            (format!(r"\\evil\s{lines}\x.exe"), false),
            (r"\\evil\s\{why}\x.exe".into(), true),
            (format!(r"\\.\UNC\{long}\..\..\UNC\evil\s\x.exe"), false),
            (format!(r"\\evil\{long}\x.exe"), true),
        ] {
            let path = PathBuf::from(path);
            let why = vect_perf::recorded_path::PathRefusal::Share;
            let refused = Refused { why, leads_to: path.clone() };
            let ctx = ctx();
            let mut s = ConfirmState::default();
            s.open(ConfirmKind::RecordedPath { sample: None, path, refused });
            let _ = frame(&ctx, &mut s, vec![], 0.0);
            let (_, shapes) = frame(&ctx, &mut s, vec![], 1.0);
            let row = |part: &str| {
                let found = shapes.iter().find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text().contains(part) => {
                        Some((t.pos.y, t.pos.y + t.galley.size().y, s.clip_rect))
                    }
                    _ => None,
                });
                found.unwrap_or_else(|| panic!("{part:?} is painted: {:?}", texts(&shapes)))
            };
            let why = Locale::Ru.t(Key::PathRefusedShare);
            let rows = [row(why), row(r"\\evil"), row(r"\x.exe"), row("Указать файл")];
            assert!(
                rows.is_sorted_by(|a, b| a.0 < b.0),
                "the warning comes first: {rows:?} {:?}",
                texts(&shapes)
            );
            for (top, bottom, clip) in rows {
                assert!(
                    clip.top() <= top && bottom <= clip.bottom(),
                    "not scrolled away: {rows:?}"
                );
            }
            let open = texts(&shapes).iter().any(|t| t == Locale::Ru.t(Key::RecordedPathOpen));
            assert_eq!(open, plain, "offered only when all of it is shown");
        }
    }
}
