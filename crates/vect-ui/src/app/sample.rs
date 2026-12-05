//! Вкладки образцов: предложение анализа, активация, проба, закрытие, забывание.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use egui::{RichText, Ui};
use egui_modal::{ButtonKind, Modal, ModalAction, ModalIcon};
use vect_project::ImageKind;

use super::{App, SAMPLE_OFFER_WIDTH, format_bytes, truncate_middle};
use crate::confirm::ConfirmKind;
use crate::i18n::Key;
use crate::project_hub;
use crate::sample_probe;
use crate::theme::{ink, ink_dim, muted};
use crate::view::{record_of, slot_of};
use crate::worker::Job;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::aa_start;

fn sample_offer_row(ui: &mut Ui, label: &str, value: &str) {
    ui.label(RichText::new(label).size(11.5).color(muted()));
    ui.add(egui::Label::new(RichText::new(value).size(11.5).color(ink())).wrap().selectable(true));
    ui.end_row();
}

impl App {
    /// «Образ открыт» — `egui_modal::Modal` с иконкой Info: факты образа и
    /// футер «Не сейчас» / «Анализировать»; Enter — «Анализировать», Esc и
    /// крестик — «Не сейчас».
    ///
    /// UIFIX-1: клик по подложке карточку **не** закрывает — решение только
    /// явное. Прежде крейт (по умолчанию `close_on_backdrop`) считал случайный
    /// клик мимо карточки за «Позже», а запустить автоанализ потом было
    /// нечем. «Не сейчас» оставляет вкладку открытой и образ отпертым
    /// (функции грузятся, листинг работает); автоанализ — кнопкой
    /// «Запустить автоанализ» на панели инструментов ([`aa_start`]).
    pub(super) fn show_sample_offer(&mut self, ui: &mut Ui, _tokens: &vect_theme::Tokens) {
        let Some(offer) = self.sample_offer.clone() else {
            return;
        };
        let ctx = ui.ctx().clone();
        let locale = self.locale();
        let mut open = true;
        let p = &offer.probe;
        let kind = match p.kind {
            ImageKind::Pe => "PE",
            ImageKind::Minidump => "MDMP",
            ImageKind::Snapshot => "SNAP",
            ImageKind::Region => "RGN",
        };
        let bits = if p.bits == 0 { "?".into() } else { format!("x{}", p.bits) };
        let entry = p.entry.map(|e| format!("{e:#x}")).unwrap_or_else(|| "—".into());
        let entry_rva = p.entry_rva.map(|e| format!("{e:#x}")).unwrap_or_else(|| "—".into());
        let virt = if p.kind != ImageKind::Pe {
            p.captured_bytes.unwrap_or(p.size_of_image)
        } else {
            p.size_of_image
        };
        let fn_n = offer.function_count.map(|n| n.to_string()).unwrap_or_else(|| "…".into());
        let sub = p.subsystem.map(sample_probe::subsystem_label).unwrap_or("—");
        let pdb = p
            .pdb
            .as_ref()
            .map(|x| x.file_name().and_then(|s| s.to_str()).unwrap_or("yes").to_string())
            .unwrap_or_else(|| "—".into());
        let sections = if p.sections.is_empty() {
            "—".into()
        } else {
            p.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")
        };
        let modules = p.module_count.map(|n| n.to_string()).unwrap_or_else(|| "—".into());
        let v = &p.version;

        let path_shown = truncate_middle(&p.path.display().to_string(), 64);
        let ts_shown = match p.timestamp {
            Some(raw) => format!("{} ({raw:#010x})", sample_probe::format_timestamp(raw)),
            None => "—".into(),
        };

        let out = Modal::new("vect_sample_offer_v1")
            .close_button(true)
            .theme(crate::theme::modal_theme())
            .title(locale.t(Key::SampleOfferTitle))
            .icon(ModalIcon::Info)
            .width(SAMPLE_OFFER_WIDTH)
            .open(&mut open)
            .show(&ctx, |ui, m| {
                ui.label(RichText::new(&p.name).size(13.5).strong().color(ink()));
                ui.add_space(6.0);
                egui::ScrollArea::vertical().max_height(250.0).id_salt("sample_offer_scroll").show(
                    ui,
                    |ui| {
                        egui::Grid::new("sample_offer_grid")
                            .num_columns(2)
                            .spacing([14.0, 3.0])
                            .min_col_width(118.0)
                            .striped(false)
                            .show(ui, |ui| {
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFile),
                                    &path_shown,
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelKind), kind);
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelBits), &bits);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelBase),
                                    &format!("{:#x}", p.base),
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelEntry), &entry);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelEntryRva),
                                    &entry_rva,
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFileSize),
                                    &format_bytes(p.file_size),
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelVirtSize),
                                    &format_bytes(virt),
                                );
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelTimestamp),
                                    &ts_shown,
                                );
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelSubsystem), sub);
                                sample_offer_row(ui, locale.t(Key::SampleOfferLabelPdb), &pdb);
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelSections),
                                    &sections,
                                );
                                if p.kind != ImageKind::Pe {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelModules),
                                        &modules,
                                    );
                                }
                                sample_offer_row(
                                    ui,
                                    locale.t(Key::SampleOfferLabelFunctions),
                                    &fn_n,
                                );
                                if let Some(s) = &v.file_version {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerFile), s);
                                }
                                if let Some(s) = &v.product_version {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelVerProduct),
                                        s,
                                    );
                                }
                                if let Some(s) = &v.company {
                                    sample_offer_row(
                                        ui,
                                        locale.t(Key::SampleOfferLabelVerCompany),
                                        s,
                                    );
                                }
                                if let Some(s) = &v.description {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerDesc), s);
                                }
                                if let Some(s) = &v.original_filename {
                                    sample_offer_row(ui, locale.t(Key::SampleOfferLabelVerOrig), s);
                                }
                            });
                    },
                );
                ui.add_space(8.0);
                ui.label(RichText::new(locale.t(Key::SampleOfferBody)).size(12.0).color(ink_dim()));
                ui.add_space(4.0);
                m.footer(
                    |ui, s| {
                        let _ = s
                            .button(ui, locale.t(Key::SampleOfferLater), ButtonKind::Default)
                            .cancel();
                    },
                    |ui, s| {
                        let _ = s
                            .button(ui, locale.t(Key::SampleOfferAuto), ButtonKind::Primary)
                            .primary();
                    },
                );
            });

        if out.action == Some(ModalAction::Primary) {
            self.dismiss_sample_offer(true);
        } else if !open {
            self.dismiss_sample_offer(false);
        }
    }

    pub(super) fn dismiss_sample_offer(&mut self, autoanalyze: bool) {
        let image_id = self.sample_offer.as_ref().map(|o| o.image_id);
        self.sample_offer = None;
        self.hold_functions_load = false;
        if let Some(id) = image_id {
            self.analysis_unlocked.insert(id);
            tracing::info!(image_id = id, autoanalyze, "sample analysis unlocked");
            if autoanalyze {
                self.queue_autoanalyze(id);
            }
        }
    }

    /// Select a sample and, if analysis is still locked, run the light probe + offer.
    pub(super) fn sample_analysis_open(&self, image_id: Option<u64>) -> bool {
        image_id.is_some_and(|id| self.analysis_unlocked.contains(&id))
    }

    /// Ensure `image_id` is a working tab, then activate. UI-C-16: the
    /// sample's record comes from the hub's list read by the project writer
    /// — never a `Project::open` on the UI thread; while that list is still
    /// being read, the choice waits in `pending_open_sample`.
    ///
    /// MP-1: `image_id` is the tab id — the project slot over the record
    /// number ([`crate::view::project_tab_id`]); the record is looked up in
    /// the list of that project, never of whichever project is active.
    pub(super) fn open_project_sample(&mut self, image_id: u64) {
        self.open_project_sample_named(image_id, None);
    }

    /// `named` — файл образца, который назвал человек (или уже открытый тем
    /// же содержимым); какой путь откроется — [`Self::settle_path`].
    pub(super) fn open_project_sample_named(
        &mut self,
        image_id: u64,
        named: Option<super::recorded::NamedFile>,
    ) {
        if !self.view.images().iter().any(|img| img.image_id == image_id) {
            let Some(project) = self.view.project_of_tab(image_id).map(Path::to_path_buf) else {
                tracing::warn!(image_id, "sample of a project that is not open");
                return;
            };
            let record = record_of(image_id);
            match self.project_modal.peek(&project) {
                Some(project_hub::SamplesPeek::Ready(images)) => {
                    match images.iter().find(|img| img.image_id == record).cloned() {
                        Some(mut tab) => {
                            tab.image_id = image_id;
                            // DUP-1: образец уже открыт другой вкладкой — она.
                            if !self.admit_project_tab(&tab) {
                                return;
                            }
                            if !self.settle_path(image_id, &mut tab, named) {
                                return;
                            }
                            self.view.push_image_ex(tab, true);
                        }
                        None => {
                            tracing::warn!(image_id, record, "hub sample missing from .vectre");
                            return;
                        }
                    }
                }
                Some(project_hub::SamplesPeek::Failed(err)) => {
                    self.toasts.push_error(err.clone());
                    return;
                }
                Some(project_hub::SamplesPeek::Loading) => {
                    self.pending_open_sample = Some((image_id, named));
                    return;
                }
                None => {
                    self.pending_open_sample = Some((image_id, named));
                    self.project_modal.set_peek(project.clone(), project_hub::SamplesPeek::Loading);
                    self.send_job(Job::PeekProjectImages { project });
                    return;
                }
            }
        }
        self.activate_sample(image_id);
    }

    pub(super) fn activate_sample(&mut self, image_id: u64) {
        self.activate_sample_with(image_id, None);
    }

    /// `fresh_digest` — SHA-256 the worker just computed for this file (a
    /// re-drop): equal to the tab's, it proves the content, and the UI thread
    /// does not read and hash the file a second time.
    pub(super) fn activate_sample_with(&mut self, image_id: u64, fresh_digest: Option<[u8; 32]>) {
        if !self.view.select_tab(image_id) {
            return;
        }
        let proven = fresh_digest.is_some_and(|digest| {
            self.view.images().iter().any(|i| i.image_id == image_id && i.sha256 == digest)
        });
        if proven {
            self.checksum_warning = None;
        } else {
            self.verify_sample_checksum(image_id);
        }
        if self.analysis_unlocked.contains(&image_id) {
            return;
        }
        if self.sample_offer.as_ref().map(|o| o.image_id) == Some(image_id) {
            return;
        }
        let Some(img) = self.view.images().iter().find(|i| i.image_id == image_id) else {
            return;
        };
        let path = img.path.clone();
        tracing::info!(image_id, path = %path.display(), "activating sample — probe before analysis");
        self.kick_sample_probe(image_id, path);
    }

    /// D2-B1 (аудит 2026-09-23): раньше `std::fs::read` + `Sha256` бежали
    /// на UI-потоке — на 300 MB clmods.dll это сотни мс — секунды заморозки
    /// при каждом `activate_sample`. Теперь I/O + digest на воркере
    /// (`Job::VerifySampleChecksum`), ответ приходит через
    /// `Msg::ChecksumVerified` без блокировки кадра.
    fn verify_sample_checksum(&mut self, image_id: u64) {
        let Some(img) = self.view.images().iter().find(|i| i.image_id == image_id).cloned() else {
            return;
        };
        if !img.has_stored_hash() {
            return;
        }
        self.send_job(Job::VerifySampleChecksum {
            image_id,
            path: img.path.clone(),
            expected: img.sha256,
            name: img.name.clone(),
            expected_short: img.short_sha(),
        });
    }

    pub(super) fn kick_sample_probe(&mut self, image_id: u64, path: std::path::PathBuf) {
        self.hold_functions_load = true;
        self.pending_autoanalyze.remove(&image_id);
        self.sample_offer = None;
        self.analysis.begin(
            crate::analysis::AnalysisTask::Open,
            crate::analysis::AnalysisPhase::Parsing,
            path.display().to_string(),
        );
        self.send_job(Job::ProbeSample { image_id, path });
    }

    pub(super) fn close_sample_tab(&mut self, id: u64) {
        self.preserve_listing_editors(id);
        self.view.remove_image_tab(id);
        self.forget_image(id);
    }

    pub(super) fn image_tabs(&mut self, ui: &mut Ui) {
        use crate::sample_tabs::SampleTabEvent;
        let current = self.view.current_tab();
        // MP-1: проект вкладки — путь в подсказке; метка в заголовке, когда
        // открыто больше одного проекта.
        let tagged = self.view.projects().len() > 1;
        let places: HashMap<u32, (Option<String>, String)> = self
            .view
            .projects()
            .iter()
            .map(|p| {
                let tag = tagged.then(|| crate::project_hub::project_label(&p.path));
                (p.slot, (tag, p.path.display().to_string()))
            })
            .collect();
        // 1) Sync: полоса = `view.images` + активная = `current_tab`. Busy
        //    считаем только для фоновых вкладок — у текущей прогресс
        //    показывает навигатор, а не точка-статус.
        let busy_by_iid: HashMap<u64, (usize, usize)> = self
            .view
            .images()
            .iter()
            .filter(|img| current != Some(img.image_id))
            .filter_map(|img| self.aa_progress(img.image_id).map(|p| (img.image_id, p)))
            .collect();
        // D1-F3 (2026-09-23): раньше здесь были `view.images().to_vec()` +
        // `analysis_unlocked.clone()` — «поля разные, но компилятор не
        // разберётся». Разберётся: `sample_tabs`, `view`, `analysis_unlocked`
        // — независимые поля `App`, метод-вызов `self.sample_tabs.sync(...)`
        // берёт `&mut self.sample_tabs`, а `self.view.images()` /
        // `&self.analysis_unlocked` в аргументах — disjoint borrows, NLL их
        // пропускает. На 5–10 вкладок клоны копеечные, но `Vec<ImageTab>` +
        // `HashSet<u64>` без нужды дёргать аллокатор каждый кадр — расход,
        // от которого легко избавиться.
        // UIA-3: точка `Dirty` — у того же, от чего зелёная «Сохранить».
        let unsaved: HashSet<u64> = self
            .view
            .images()
            .iter()
            .map(|img| img.image_id)
            .filter(|&id| self.has_unsaved(id))
            .collect();
        self.sample_tabs.set_locale(self.locale());
        self.sample_tabs.sync(
            self.view.images(),
            current,
            |iid| {
                let (tag, tip) = places.get(&slot_of(iid)?)?;
                Some(crate::sample_tabs::TabPlace { tag: tag.as_deref(), tip })
            },
            &self.analysis_unlocked,
            |iid| busy_by_iid.get(&iid).copied(),
            |iid| unsaved.contains(&iid),
        );
        // MCP-1: бейдж агентов на вкладках (предложения, изменения, зов).
        for img in self.view.images() {
            let id = img.image_id;
            let n = self.agent.lane.badge(id);
            let lines = if n > 0 {
                let names = |addr: u64| {
                    self.view.row_containing(id, addr).map_or_else(
                        || format!("{addr:#x}"),
                        |r| r.shown(self.view.name_display()).to_owned(),
                    )
                };
                let mut l = vec![self.locale().t(Key::AgentBadgeTip).to_owned()];
                l.extend(self.agent.lane.badge_lines(id, names));
                l
            } else {
                Vec::new()
            };
            self.sample_tabs.set_agents(id, n, &lines);
        }
        // 2) Отрисовка. Пустая полоса заменяется подсказкой «перетащи PE» —
        //    как до A13.
        crate::shell::chrome_row(ui, |ui| {
            if self.sample_tabs.is_empty() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.label(
                        RichText::new(self.locale().t(Key::TabsEmptyHint))
                            .size(11.0)
                            .color(muted()),
                    );
                });
                return;
            }
            let locale = self.locale();
            for event in self.sample_tabs.render(ui, locale) {
                match event {
                    SampleTabEvent::Activate(iid) => {
                        // MCP-1: переход человека — следование снято; зов
                        // агента к этой вкладке услышан.
                        self.human_navigated();
                        self.agent.lane.called.remove(&iid);
                        self.activate_sample(iid);
                    }
                    SampleTabEvent::CloseRequested(iid) => self.request_close_tabs(vec![iid]),
                    SampleTabEvent::CloseMany(ids) => self.request_close_tabs(ids),
                    SampleTabEvent::CopyPath(iid) => {
                        if let Some(img) = self.view.images().iter().find(|i| i.image_id == iid) {
                            ui.ctx().copy_text(img.path.display().to_string());
                        }
                    }
                    SampleTabEvent::RegionAnswer(iid) => self.ask_region_again(iid),
                    SampleTabEvent::ModuleFiles(iid) => self.reopen_with_module_files(iid),
                    SampleTabEvent::Reordered(order) => {
                        self.view.reorder_images(&order);
                    }
                }
            }
        });
    }

    /// Закрыть вкладки `ids` — через подтверждение: одна вкладка —
    /// `CloseTab` / `CloseTabDirty`, несколько (меню вкладки) — одно
    /// `CloseTabs` на всех, с «Сохранить», если у кого-то индекс грязный.
    pub(super) fn request_close_tabs(&mut self, ids: Vec<u64>) {
        let dirty = ids.iter().filter(|id| self.dirty_tabs.contains(id)).count();
        let kind = match ids.as_slice() {
            [] => return,
            [id] if dirty > 0 => ConfirmKind::CloseTabDirty { image_id: *id },
            [id] => ConfirmKind::CloseTab { image_id: *id },
            _ => ConfirmKind::CloseTabs { image_ids: ids, dirty },
        };
        self.confirm.open(kind);
    }

    /// The image still has a tab: worker replies for it are worth keeping.
    pub(super) fn tab_open(&self, image_id: u64) -> bool {
        self.view.images().iter().any(|img| img.image_id == image_id)
    }

    /// UI-V-1 / UI-X-2 (аудит 2026-09-23): одна процедура забывания образа
    /// на стороне App — закрытие вкладки, удаление образа из проекта, смена
    /// и закрытие проекта идут через неё. Воркер отпускает слот этой эпохи
    /// и выпалывает её задания; всё, что App держит по образу, уходит;
    /// эпоха забывается — ответы, что ещё в пути, будут отброшены, а
    /// вкладка с тем же id позже получит новую. Вид (`ViewState`) чистится
    /// своими `remove_image_tab` / `forget_image` у вызывающего: смена
    /// проекта снимает вкладки целиком.
    ///
    /// Новое поле «на образ» в `App` обязано чиститься здесь.
    pub(super) fn forget_image(&mut self, image_id: u64) {
        self.preserve_listing_editors(image_id);
        self.finish_perf_session(image_id, vect_perf::Outcome::TabClosed);
        self.forget_agent_tab(image_id);
        self.search_state.forget(image_id);
        if let Some(epoch) = self.image_epoch.remove(&image_id) {
            self.worker.send_tagged(epoch, Job::CloseImage { image_id });
        } else if self.analysis_unlocked.contains(&image_id) {
            self.worker.send(Job::CloseImage { image_id });
        }
        self.autoanalyze.remove(&image_id);
        self.autoanalyze_inflight.retain(|(img, _)| *img != image_id);
        self.warm.remove(&image_id);
        self.warm_held.remove(&image_id);
        self.regions.remove(&image_id);
        self.image_analysis.remove(&image_id);
        self.pending_autoanalyze.remove(&image_id);
        self.analysis_unlocked.remove(&image_id);
        self.sample_sections.remove(&image_id);
        self.dump_meta.remove(&image_id);
        self.index_facts.remove(&image_id);
        self.index_sources.remove(&image_id);
        self.verified_files.remove(&image_id);
        self.docs.remove(&image_id);
        self.doc_requested.retain(|(img, _)| *img != image_id);
        self.chunk_failures.retain(|(img, _), _| *img != image_id);
        self.xrefs.remove(&image_id);
        self.slot_images.remove(&image_id);
        self.emulation.forget_image(image_id);
        self.xrefs_requested.retain(|(img, _), _| *img != image_id);
        self.string_xrefs_requested.retain(|(img, _)| *img != image_id);
        self.dirty_tabs.remove(&image_id);
        self.tables.remove(&image_id);
        // Окна строк, диагностик и куч этой вкладки — с её состоянием окон (место,
        // размер): вкладки больше нет, в `ctx.data` им незачем жить.
        self.forgotten_windows.push(image_id);
        self.names_arc_cache.remove(&image_id);
        self.index_incomplete.remove(&image_id);
        self.save_now_pending.remove(&image_id);
        // RV-H H3 (20): стражи неподтверждённых правок — не здесь: они про
        // проект, не про вкладку (см. `unacked_renames`).
        // `image_open_gen` не удаляется: счётчик только растёт, иначе
        // ответ прошлого открытия совпал бы с новым `open_gen`.
        self.sample_tabs.close(image_id);
        if self.sample_offer.as_ref().map(|o| o.image_id) == Some(image_id) {
            self.sample_offer = None;
            self.hold_functions_load = false;
        }
        if self.rename.as_ref().is_some_and(|r| r.image_id == image_id) {
            self.rename = None;
        }
        if self.comment.as_ref().is_some_and(|c| c.image_id == image_id) {
            self.comment = None;
        }
    }

    /// MP-1: close one open project — its tabs and everything App holds
    /// about its images go, other projects and loose tabs keep their runs.
    /// Every image id of its slot App knows anything about is forgotten
    /// through [`Self::forget_image`] — including tabs that were never
    /// unlocked (UI-X-2). A dirty function index of the project is persisted
    /// first, while the view still knows the project: the discovery result
    /// is not thrown away with the tab. Its watcher, unacknowledged edits,
    /// seeds and owners go with it.
    pub(super) fn close_project(&mut self, path: &Path) {
        let Some(slot) = self.view.project_slot(path) else {
            return;
        };
        let mine = |id: u64| slot_of(id) == Some(slot);
        // MG-4: запись агента в образ уходящего проекта — «the project
        // changed in the GUI», а не «closed».
        self.note_project_change(slot);
        let mut ids: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        ids.extend(self.view.images().iter().map(|img| img.image_id));
        ids.extend(self.image_epoch.keys().copied());
        ids.extend(self.analysis_unlocked.iter().copied());
        ids.extend(self.autoanalyze.keys().copied());
        ids.extend(self.autoanalyze_inflight.iter().map(|&(id, _)| id));
        ids.extend(self.image_analysis.keys().copied());
        ids.extend(self.pending_autoanalyze.iter().copied());
        ids.extend(self.sample_sections.keys().copied());
        ids.extend(self.dump_meta.keys().copied());
        ids.extend(self.index_facts.keys().copied());
        ids.extend(self.index_sources.keys().copied());
        ids.extend(self.verified_files.keys().copied());
        ids.extend(self.docs.keys().copied());
        ids.extend(self.doc_requested.iter().map(|&(id, _)| id));
        ids.extend(self.chunk_failures.keys().map(|&(id, _)| id));
        ids.extend(self.xrefs.keys().copied());
        ids.extend(self.xrefs_requested.keys().map(|&(id, _)| id));
        ids.extend(self.string_xrefs_requested.iter().map(|&(id, _)| id));
        ids.extend(self.dirty_tabs.iter().copied());
        ids.extend(self.tables.keys().copied());
        ids.extend(self.names_arc_cache.keys().copied());
        ids.retain(|id| mine(*id));
        let dirty: Vec<u64> = self.dirty_tabs.iter().copied().filter(|id| mine(*id)).collect();
        for image_id in dirty {
            let _ = self.persist_function_index(image_id);
        }
        for image_id in ids {
            self.forget_image(image_id);
        }
        // Правки этого проекта к другим не относятся; их ответы придут с
        // номерами, которых здесь уже нет. Как и его Ctrl+R: ответ
        // отбрасывается как чужой, флаг бы остался (RV-H H3, 36).
        self.unacked_renames.retain(|u| !mine(u.image_id));
        self.unacked_comments.retain(|u| !mine(u.image_id));
        self.project_seeds.retain(|&id, _| !mine(id));
        self.unacked_seeds.retain(|u| !mine(u.image_id));
        self.agent.owners.retain(|&(id, _, _), _| !mine(id));
        self.agent.owners_since_read.retain(|&(id, _, _), _| !mine(id));
        if self.manual_reload.as_deref().is_some_and(|p| project_hub::same_path(p, path)) {
            self.manual_reload = None;
        }
        self.pending_open_sample.take_if(|(id, _)| mine(*id));
        self.project_watchers.retain(|p, _| !project_hub::same_path(p, path));
        let _ = self.view.close_project(path);
        self.invalidate_search();
    }
}
