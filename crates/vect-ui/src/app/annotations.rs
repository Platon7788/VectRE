//! Правки пользователя: переименование, комментарии, «Сделать функцией», карта имён.

use vect_project::ItemKind;

use super::agent::Edit;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::{RichText, Ui};
use egui_icons::icons::ICON_EDIT;

use super::tool_windows::RENAME_WINDOW;
use super::{App, CommentState, RenameState, Unacked, UnackedSeed};
use crate::i18n::Key;
use crate::listing_doc::ListingDoc;
use crate::theme::muted;
use crate::view::{LoadState, ViewState};
use crate::windows::tool_window;
use crate::worker::Job;

impl App {
    /// Открыть диалог имени для текущей функции. FIX-RN: нет функции —
    /// тост с причиной, не тишина.
    pub(super) fn begin_rename(&mut self) {
        let row = self.view.current_tab().zip(self.view.current_row());
        let Some((image_id, row)) = row else {
            let key = match self.view.current_tab() {
                Some(id) if !self.view.functions_final(id) => Key::RenameWaitFunctions,
                _ => Key::RenameNoFunction,
            };
            self.toasts.push_info(self.locale().t(key));
            return;
        };
        self.rename = Some(RenameState { image_id, rva: row.rva, text: row.name.clone() });
    }

    /// Применить имя из диалога (см. [`Self::apply_rename`]). Пустое имя
    /// снимает своё имя функции (как у агента и в IDA) — имя образа
    /// возвращается; своего имени нет — тост «ничего не изменилось».
    pub(super) fn commit_rename(&mut self) {
        let Some(state) = self.rename.take() else {
            return;
        };
        let name = state.text.trim().to_string();
        if name.is_empty()
            && self.view.overlay_name(state.image_id, state.rva).is_none_or(str::is_empty)
        {
            self.toasts.push_info(self.locale().t(Key::RenameEmptyNoop));
            return;
        }
        self.apply_rename(state.image_id, state.rva, name);
    }

    /// B9b «Make function here» (P в IDA): пометить `addr` как начало
    /// функции. Оптимистично: сразу добавляем FunctionRow в
    /// `view.functions`, чтобы пользователь видел строку в таблице
    /// Функций и мог кликнуть — CFG соберётся через `Function::new(...)`
    /// без ожидания полного re-discovery. Далее в фоне worker пишет
    /// seed в `.vectre` (`Job::MakeFunction`); при неудаче
    /// `Msg::UserFunctionAdded { Err }` откатит строку и покажет toast.
    ///
    /// Отказы (без toast'а действия, только тихо в лог):
    /// - Образ не в проекте (проекта нет или вкладка scratch, RV-H H3) →
    ///   toast `MakeFunctionNoProject` (seed персистится в `.vectre`; без
    ///   проекта — не место сохранять).
    /// - Адрес не в исполняемой секции → toast `MakeFunctionNotCode`.
    /// - Строка с таким `addr` уже есть → тихий debug (P дважды на
    ///   одном месте — no-op).
    pub(crate) fn make_function_here(&mut self, image_id: u64, addr: u64) {
        // SCR-2: вкладка без проекта — seed в её хранилище образца.
        let Some(project) = self.annotation_target(image_id) else {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::MakeFunctionNoProject));
            return;
        };
        // Проверка исполняемости — через кэш sample_sections
        // (`ProbeSample` уже прошёл, если вкладка открыта).
        let executable = self.sample_sections.get(&image_id).is_some_and(|secs| {
            secs.iter().any(|s| s.executable && (s.start..s.end).contains(&addr))
        });
        if !executable {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::MakeFunctionNotCode));
            return;
        }
        let _ =
            self.write_user_function(project, image_id, addr, false, vect_project::origin::HUMAN);
    }

    /// Запись «Сделать функцией» — общий путь пользователя (P) и агента
    /// (MG-4, `make_function`): оптимистичная строка, seed писателю
    /// (`Job::MakeFunction` с номером правки), всё множество seed'ов —
    /// живому слоту. Строка с этим адресом уже есть — пользователю ничего
    /// (P дважды — no-op), агенту (`always`) seed пишется всё равно: у
    /// отдельного сервера `make_function` найденной обходом функции — новый
    /// seed. Возвращает номер правки, если задание ушло писателю, и `rev`
    /// множества seed'ов, ушедшего живому слоту.
    pub(crate) fn write_user_function(
        &mut self,
        project: PathBuf,
        image_id: u64,
        addr: u64,
        always: bool,
        origin: &str,
    ) -> Option<(u64, Option<u64>)> {
        let base = self.view.image_base(image_id)?;
        let rva = crate::view::rva_of(addr, base);
        let row_added = self.view.add_user_function_row(image_id, addr);
        if row_added || always {
            // MCP-1: кто, кольцо изменений, полоса агента.
            self.note_edit(
                Edit {
                    image_id,
                    kind: ItemKind::Seed,
                    rva,
                    addr,
                    old: String::new(),
                    new: String::new(),
                },
                origin,
            );
        }
        if row_added {
            // Новое имя `sub_ADDR`: листинг (и вызовы этого адреса в других
            // чанках) пересобирается; чанк под адресом просится сразу (UI-V-10).
            self.names_changed(image_id);
            self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        } else if !always {
            tracing::debug!(image_id, addr, "make function: row already present");
            return None;
        }
        let ticket = self.next_ticket();
        self.send_job(Job::MakeFunction {
            project,
            image_id,
            rva,
            origin: origin.to_owned(),
            ticket,
        });
        // MG-1: и живому слоту — без переоткрытия образа (барьер записи пула;
        // discovery идёт — seed ждёт её конца).
        self.project_seeds.entry(image_id).or_default().insert(rva);
        self.unacked_seeds.push(UnackedSeed { ticket, image_id, rva, row_added });
        let rev = self.push_seeds(image_id);
        Some((ticket, rev))
    }

    /// Rollback оптимистичного `add_user_function_row` — вызывается из
    /// `Msg::UserFunctionAdded { Err }`.
    pub(super) fn rollback_user_function(&mut self, image_id: u64, rva: u64) {
        let Some(base) = self.view.image_base(image_id) else { return };
        let addr = crate::view::va_of(rva, base);
        if self.view.remove_user_function_row(image_id, addr) {
            self.names_changed(image_id);
            self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        }
    }

    /// Проект, в который пишутся аннотации образа: проект самой вкладки
    /// (MP-1: по слоту её id, не «активный» — открыто может быть несколько;
    /// RV-H H3, находка 8). Вкладка scratch живёт рядом с проектами, но ни в
    /// одном её нет: её имена и комментарии — в её хранилище образца
    /// (SCR-1), `.vectre` проекта о них не знает.
    pub(crate) fn annotation_project(&self, image_id: u64) -> Option<PathBuf> {
        self.view.project_of_tab(image_id).map(Path::to_path_buf)
    }

    /// Новое имя функции — из диалога F2 или `N` в листинге: строка и
    /// overlay; всё, что показывает имена, — заново (версия имён, RV-H H3);
    /// образ проекта — в `.vectre` через воркер, scratch — только в сессии.
    pub(crate) fn apply_rename(&mut self, image_id: u64, rva: u64, name: String) {
        if self.view.row_index(image_id, rva).is_none() {
            // FIX-RN: функции нет в строках — тост с причиной, не тишина.
            let loc = self.locale();
            let text = if self.view.functions_final(image_id) {
                let addr =
                    self.view.image_base(image_id).map_or(rva, |b| crate::view::va_of(rva, b));
                let va = crate::shell::format_va(addr, self.va_bits());
                loc.t(Key::RenameFunctionGone).replace("{addr}", &va)
            } else {
                loc.t(Key::RenameWaitFunctions).to_owned()
            };
            self.toasts.push_info(text);
            return;
        }
        let _ = self.write_rename(image_id, rva, name, vect_project::origin::HUMAN);
    }

    /// FIX-RN: `N` не на начале функции — тост с причиной и путём: список
    /// ещё строится; метка внутри функции — какой; не функция — «Сделать
    /// функцией» (P), затем N.
    pub(crate) fn refuse_listing_rename(&mut self, image_id: u64, addr: u64) {
        let loc = self.locale();
        let bits = self.va_bits();
        let va = crate::shell::format_va(addr, bits);
        let text = if !self.view.functions_final(image_id) {
            loc.t(Key::RenameWaitFunctions).to_owned()
        } else if let Some(f) = self.view.row_containing(image_id, addr) {
            let name = f.shown(self.view.name_display());
            let func = format!("{name} ({})", crate::shell::format_va(f.addr, bits));
            loc.t(Key::RenameInsideFunction).replace("{addr}", &va).replace("{func}", &func)
        } else {
            loc.t(Key::RenameNotFunctionStart).replace("{addr}", &va)
        };
        self.toasts.push_info(text);
    }

    /// Запись имени функции пользователя (F2, `N`): overlay и строка вида,
    /// версия имён, образ проекта —
    /// писателю с номером правки (его и возвращает), scratch — только в
    /// сессии (или в хранилище образца, SCR-1, [`Self::annotation_target`]).
    /// Пустое `name` снимает overlay (агент; у пользователя пустое
    /// имя не доходит). Строки может ещё не быть — overlay ляжет на неё.
    pub(crate) fn write_rename(
        &mut self,
        image_id: u64,
        rva: u64,
        name: String,
        origin: &str,
    ) -> Option<u64> {
        let name = name.trim().to_owned();
        let addr = self.view.image_base(image_id).map_or(rva, |b| crate::view::va_of(rva, b));
        let old = self.shown_function_name(image_id, rva, addr);
        self.set_rename_in_view(image_id, rva, &name);
        let new = self.shown_function_name(image_id, rva, addr);
        self.note_edit(Edit { image_id, kind: ItemKind::Name, rva, addr, old, new }, origin);
        match self.annotation_target(image_id) {
            Some(project) => {
                let ticket = self.next_ticket();
                self.unacked_renames.push(Unacked { ticket, image_id, rva, text: name.clone() });
                let origin = origin.to_owned();
                self.send_job(Job::RenameFunction { project, image_id, rva, name, origin, ticket });
                Some(ticket)
            }
            None => {
                self.view.set_status(Some(crate::view::ViewStatus::RenameSessionOnly));
                None
            }
        }
    }

    pub(in crate::app) fn set_rename_in_view(&mut self, image_id: u64, rva: u64, name: &str) {
        if self.view.set_function_name(image_id, rva, name) {
            self.names_changed(image_id);
        }
    }

    /// Запись комментария из листинга: вид (строка чанка — сразу), образ проекта — писателю с
    /// номером правки (его и возвращает), scratch — только в сессии. Пустой
    /// `text` снимает комментарий. Вид не изменился — писателю ничего, если
    /// не `always` (агент: у отдельного сервера каждая запись — строка
    /// журнала проекта).
    pub(crate) fn apply_comment(
        &mut self,
        image_id: u64,
        addr: u64,
        text: &str,
        always: bool,
        origin: &str,
    ) -> Option<u64> {
        let text = text.trim().to_owned();
        let old = self.view.comment(image_id, addr).unwrap_or_default().to_owned();
        if old != text || always {
            let rva = self.view.image_base(image_id).map_or(addr, |b| crate::view::rva_of(addr, b));
            let new = text.clone();
            self.note_edit(Edit { image_id, kind: ItemKind::Comment, rva, addr, old, new }, origin);
        }
        if !self.set_comment_in_view(image_id, addr, &text) && !always {
            return None;
        }
        // B9a: сохраняем в проект, если образ — его; вкладка без проекта —
        // в хранилище образца (SCR-1), если оно есть. Ключ — из VA и базы.
        let project = self.annotation_target(image_id)?;
        let base = self.view.image_base(image_id)?;
        let rva = crate::view::rva_of(addr, base);
        let ticket = self.next_ticket();
        self.unacked_comments.push(Unacked { ticket, image_id, rva, text: text.clone() });
        let origin = origin.to_owned();
        self.send_job(Job::SetComment { project, image_id, rva, text, origin, ticket });
        Some(ticket)
    }

    pub(in crate::app) fn set_comment_in_view(
        &mut self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> bool {
        if !self.view.set_comment(image_id, addr, text) {
            return false;
        }
        // Мгновенно обновить уже показанный чанк; следующий воркер получит
        // ту же карту комментариев из вида, а не изменённые байты.
        if let Some(doc) = self.docs.get_mut(&image_id) {
            doc.patch_line_comment(addr, text);
        }
        self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
        true
    }

    pub(super) fn show_rename(&mut self, ui: &mut Ui) {
        let loc = self.locale();
        let ctx = ui.ctx().clone();
        if let Some(state) = self.rename.as_mut() {
            match line_prompt(
                &ctx,
                loc,
                loc.t(Key::RenameTitle),
                loc.t(Key::RenameHint),
                &mut state.text,
            ) {
                Prompt::Apply => self.commit_rename(),
                Prompt::Cancel => self.rename = None,
                Prompt::Open => {}
            }
        } else if let Some(state) = self.comment.as_mut() {
            match line_prompt(
                &ctx,
                loc,
                loc.t(Key::CommentTitle),
                loc.t(Key::CommentHint),
                &mut state.text,
            ) {
                Prompt::Apply => self.commit_comment(),
                Prompt::Cancel => self.comment = None,
                Prompt::Open => {}
            }
        }
    }

    /// `N` в панели C: имя функции по адресу входа — диалог имени (`F2`);
    /// не начало функции — тост с причиной ([`Self::refuse_listing_rename`]).
    pub(crate) fn begin_rename_at(&mut self, image_id: u64, addr: u64) {
        match self.view.row_at_addr(image_id, addr) {
            Some(row) => {
                self.comment = None;
                self.rename = Some(RenameState { image_id, rva: row.rva, text: row.name.clone() });
            }
            None => self.refuse_listing_rename(image_id, addr),
        }
    }

    /// Применить комментарий из диалога: тот же путь, что у листинга и
    /// агента ([`Self::apply_comment`]); пустой — снять.
    pub(super) fn commit_comment(&mut self) {
        if let Some(c) = self.comment.take() {
            let _ =
                self.apply_comment(c.image_id, c.addr, &c.text, false, vect_project::origin::HUMAN);
        }
    }

    /// `;` в панели C: диалог комментария инструкции `addr` (текст —
    /// нынешний комментарий). Окно — то же, что у имени: открытое имя
    /// закрывается.
    pub(crate) fn begin_comment(&mut self, image_id: u64, addr: u64) {
        let text = self.view.comment(image_id, addr).unwrap_or_default().to_owned();
        self.rename = None;
        self.comment = Some(CommentState { image_id, addr, text });
    }
}

/// Что сделал пользователь в окне строки за кадр.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompt {
    Open,
    Apply,
    Cancel,
}

/// Окно ввода одной строки (имя функции, комментарий): поле, подсказка,
/// «Применить» / «Отмена», Enter / Esc.
///
/// UIFIX-1: окно — не модалка, его Enter / Esc читаются из общего ввода, и
/// рисуется оно раньше подтверждений. Пока сверху модалка (выход,
/// закрытие вкладки, пауза), её Enter / Esc — её: прежде Esc в
/// подтверждении выхода заодно бросал набранное имя, а Enter — применял
/// его. И фокус окно в это время себе не тянет. Флага открытия нет:
/// крестик окна опускает локальный `open`, и это — отмена.
fn line_prompt(
    ctx: &egui::Context,
    loc: crate::i18n::Locale,
    title: &str,
    hint: &str,
    text: &mut String,
) -> Prompt {
    let blocked = egui_modal::is_blocking(ctx);
    let (enter, esc) = if blocked {
        (false, false)
    } else {
        ctx.input(|i| (i.key_pressed(egui::Key::Enter), i.key_pressed(egui::Key::Escape)))
    };
    let mut apply = false;
    let mut cancel = false;
    let mut open = true;
    tool_window(super::window_layout::RENAME, title, ICON_EDIT, &mut open, RENAME_WINDOW, loc)
        .show(ctx, |ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(text)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            if !blocked && !edit.has_focus() && !edit.lost_focus() {
                edit.request_focus();
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(hint).size(10.5).color(muted()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(loc.t(Key::RenameApply)).clicked() {
                        apply = true;
                    }
                    if ui.button(loc.t(Key::RenameCancel)).clicked() {
                        cancel = true;
                    }
                });
            });
        });
    if apply || enter {
        Prompt::Apply
    } else if cancel || esc || !open {
        Prompt::Cancel
    } else {
        Prompt::Open
    }
}

pub(crate) fn names_va(view: &ViewState, image_id: u64) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    if let Some(LoadState::Ready(rows)) = view.functions_of(image_id) {
        for row in rows {
            out.insert(row.addr, row.name.clone());
        }
    }
    out
}

impl App {
    /// Разделяемый `Arc` для карты VA → имя функции образа — общий
    /// адресат `Job::Snapshot::names`, `Job::Xrefs::names`,
    /// `Job::ListingChunk::names`, `Job::Search::names`. Ленивая сборка
    /// (первое обращение), пересборка при смене версии имён образа
    /// (RV-H H3). Стоимость на job'е — `Arc::clone` (24 байта);
    /// раньше `names_va` строила fresh 28k-entry `BTreeMap` **на каждое
    /// задание** — на прогоне автоанализа это давало 28k × 28k String-
    /// клонов (F1 аудита autoanalyze, 2026-09-22).
    pub(crate) fn names_arc(&mut self, image_id: u64) -> Arc<BTreeMap<u64, String>> {
        let version = self.view.names_version(image_id);
        if let Some((v, arc)) = self.names_arc_cache.get(&image_id)
            && *v == version
        {
            return Arc::clone(arc);
        }
        let arc = Arc::new(names_va(&self.view, image_id));
        self.names_arc_cache.insert(image_id, (version, Arc::clone(&arc)));
        arc
    }

    /// RV-H H3 (17): имена образа сменились (переименование, «Сделать
    /// функцией» и её откат, reload проекта). Снимки, графы, поиск и карта
    /// имён ключуются версией имён сами; здесь — то, что версии не знает:
    /// чанки листинга (заголовки и операнды вызовов любой функции) и
    /// ответы перекрёстков.
    pub(super) fn names_changed(&mut self, image_id: u64) {
        if let Some(doc) = self.docs.get_mut(&image_id) {
            doc.clear_chunks();
        }
        self.doc_requested.retain(|(img, _)| *img != image_id);
        self.xrefs.remove(&image_id);
        self.xrefs_requested.retain(|(img, _), _| *img != image_id);
    }
}

impl App {
    /// LST-1: режим имён из настроек — в вид; сменился — всё, что держит
    /// имена без версии (чанки листинга, ответы перекрёстков), сброшено, а
    /// снимки, граф, C, поиск и таблица Функций пересобираются по версии
    /// имён. Анализ не повторяется.
    pub(crate) fn sync_name_display(&mut self) {
        let names = self.view.set_name_display(self.settings.application.name_display);
        // LST-2: вид листинга — только чанки листинга.
        let look = self.view.set_listing_look(self.settings.application.listing);
        if !names && !look {
            return;
        }
        let ids: Vec<u64> = self.view.images().iter().map(|t| t.image_id).collect();
        for id in ids {
            self.names_changed(id);
        }
    }
}
