//! Ответы рабочего потока: приём, разбор `Msg`, ответы писателя.

use std::sync::Arc;

use super::{App, SampleOffer};
use crate::i18n::Key;
use crate::project_hub;
use crate::worker::{Job, Msg, SeedsOutcome};

impl App {
    pub(super) fn poll_worker(&mut self) {
        // Drain once per frame and coalesce Progress (keep the latest per task).
        // Snapshots are not coalesced: a light and a full result for the same
        // rva may share a batch, and the full one must never lose to the light.
        let mut batch = Vec::new();
        while let Some((epoch, msg)) = self.worker.try_recv_tagged() {
            // UI-V-1: ответ вкладки, которой уже нет, или прежней вкладки с
            // тем же id (другой проект, повторное открытие) — не наш.
            if self.is_stale_reply(epoch, &msg) {
                if let Msg::Functions { image_id, .. } = &msg {
                    // Слот той эпохи мог остаться у воркера — отпустить его.
                    self.worker.send_tagged(epoch, Job::CloseImage { image_id: *image_id });
                }
                tracing::debug!(epoch, "worker reply of a forgotten tab epoch dropped");
                continue;
            }
            batch.push((epoch, msg));
        }
        if batch.is_empty() {
            return;
        }
        use std::collections::HashMap;
        let mut progress: HashMap<crate::analysis::AnalysisTask, usize> = HashMap::new();
        for (i, (_, msg)) in batch.iter().enumerate() {
            if let Msg::Progress { task, .. } = msg {
                progress.insert(*task, i);
            }
        }
        let mut skip = std::collections::HashSet::new();
        for (i, (_, msg)) in batch.iter().enumerate() {
            if let Msg::Progress { task, .. } = msg
                && progress.get(task).copied() != Some(i)
            {
                skip.insert(i);
            }
        }
        for (i, (epoch, msg)) in batch.into_iter().enumerate() {
            if skip.contains(&i) {
                continue;
            }
            self.handle_tagged(epoch, msg);
        }
    }

    pub(super) fn handle_msg(&mut self, msg: Msg) {
        // UI-C-10: итог записи в проект нужен и после закрытия вкладки —
        // «не сохранено» не должно теряться вместе с ней.
        let msg = match self.handle_write_result(msg) {
            Some(msg) => msg,
            None => return,
        };
        // Ответы для закрытой вкладки: ни строк, ни снимков, ни полосы. Список
        // функций значит, что воркер только что открыл образ, — закрыть и его;
        // проба — снять задержку загрузки, которую ставила эта вкладка.
        if let Some(image_id) = msg_image(&msg)
            && !self.tab_open(image_id)
        {
            match msg {
                Msg::Functions { .. } => self.worker.send_tagged(
                    self.image_epoch.get(&image_id).copied().unwrap_or(0),
                    Job::CloseImage { image_id },
                ),
                Msg::SampleProbed { .. } => self.hold_functions_load = false,
                _ => {}
            }
            tracing::debug!(image_id, "late worker reply for a closed tab dropped");
            return;
        }
        match msg {
            Msg::Progress { task, phase, frac, detail } => {
                let state = self.analysis_for(task);
                if state.current.is_some() {
                    state.update_phase(phase, frac, detail);
                } else {
                    state.begin(task, phase, detail);
                }
            }
            Msg::OpenedProject { path, images, overlay, comments, user_functions } => {
                self.analysis.finish();
                // MP-1: открытые проекты остаются открытыми, их вкладки — тоже.
                self.opened_project(path, images, overlay, comments, user_functions);
            }
            Msg::ProjectOverlayReloaded { path, overlay, comments, user_functions } => {
                // A peer writer (typically an MCP tool in another process)
                // touched the project's names / comments: apply them to the
                // rows, listing and comments of that project's open tabs.
                self.project_reloaded(&path, overlay, comments, user_functions);
            }
            Msg::ProjectOwners { path, owners } => self.project_owners_loaded(&path, owners),
            Msg::OriginUndone { ticket, result } => self.agent_origin_undone(ticket, result),
            Msg::ProjectOverlayFailed { path, err } => {
                // UI-C-22: reload закрытого проекта (watcher успел выстрелить
                // до закрытия) — не про открытые.
                if self.view.project_slot(&path).is_none() {
                    tracing::debug!(path = %path.display(), %err, "stale overlay reload failure");
                    return;
                }
                // RV-H H3 (36): просьба пользователя отвечена — ошибкой; иначе
                // флаг дожил бы до следующего reload от watcher'а и тот
                // сказал бы «перечитано» ни с того ни с сего.
                if self.manual_reload.as_deref().is_some_and(|p| project_hub::same_path(p, &path)) {
                    self.manual_reload = None;
                }
                let loc = self.locale();
                self.toasts.push_error(format!("{}: {err}", loc.t(Key::ReloadFailed)));
            }
            Msg::ProjectImages { path, result } => {
                let peek = match result {
                    Ok(images) => project_hub::SamplesPeek::Ready(images),
                    Err(err) => project_hub::SamplesPeek::Failed(err),
                };
                self.project_modal.set_peek(path.clone(), peek);
                // MP-1: выбор ждал список именно этого проекта.
                if let Some((id, named)) = self.pending_open_sample.take_if(|(id, _)| {
                    let project = self.view.project_of_tab(*id);
                    project.is_some_and(|p| project_hub::same_path(p, &path))
                }) {
                    self.open_project_sample_named(id, named);
                }
            }
            Msg::ProjectFileDone { op, result, released } => {
                self.on_project_file_done(op, result, released);
            }
            Msg::WorkerPanicked { err } => {
                self.toasts.push_error(err);
            }
            Msg::SeedsUnreadable { image_id, err } => {
                self.index_incomplete.insert(image_id);
                let loc = self.locale();
                self.toasts.push_warn(loc.t(Key::SeedsUnreadable).replace("{err}", &err));
            }
            Msg::OpenedScratch { image } => {
                // DUP-1: образец уже открыт — его вкладка (`one_tab`).
                let _ = self.opened_scratch(image, false);
            }
            // Ответ шага хаба, пришедший без его метки (шаг уже снят): каждый
            // файл — как отдельный ответ.
            Msg::AddedImages { parts } => {
                for (_, part) in parts {
                    self.handle_msg(part);
                }
            }
            Msg::AddedImage { image, existed, project } => {
                self.analysis.finish();
                self.error = None;
                // SCR-2: новая запись — с сохранённым анализом образца.
                self.on_added_image(project, &image, existed);
                if existed {
                    // DUP-1: образец с тем же хешем уже записан в проекте —
                    // вторая запись не заводится.
                    let loc = self.locale();
                    self.toasts.push_info(
                        loc.t(Key::SampleAlreadyInProject)
                            .replace("{name}", &image.name)
                            .replace("{id}", &image.image_id.to_string()),
                    );
                }
                tracing::info!(
                    image_id = image.image_id,
                    name = %image.name,
                    "sample registered in .vectre only (no workspace tab)"
                );
                // Hub peeks the catalog; do not open a working tab.
                self.project_modal.forget_peeks();
            }
            Msg::ImageRelocated { result } => self.sample_relocated(result),
            Msg::RemovedImage { image_id } => {
                // Удаление шлёт только хаб (ответ с его меткой —
                // `on_hub_reply`); без метки неизвестно, чей это номер
                // записи (MP-1), — вкладок не трогаем.
                self.analysis.finish();
                self.error = None;
                tracing::warn!(image_id, "untagged image removal reply — tabs kept");
                self.project_modal.forget_peeks();
            }
            Msg::MovedImage { from, image_id, to, new_id } => {
                self.analysis.finish();
                self.error = None;
                tracing::info!(
                    image_id,
                    new_id,
                    from = %from.display(),
                    to = %to.display(),
                    "sample moved with its annotations"
                );
                self.after_move(&from, image_id, &to);
            }
            Msg::RegionAsk { path, project, file_sha256, why } => {
                tracing::info!(path = %path.display(), %why, "raw region: base and bitness asked");
                self.on_region_ask(path, project, file_sha256);
            }
            Msg::OpenFailed { err } => {
                self.analysis.finish();
                tracing::error!(%err, "open failed");
                self.toasts.push_error(err);
                self.error = None;
                self.invalidate_search();
            }
            Msg::SampleProbed { image_id, probe } => {
                self.analysis.finish();
                match probe {
                    Ok(probe) => {
                        tracing::info!(
                            image_id,
                            kind = ?probe.kind,
                            "sample probe ok — offering analyze/later"
                        );
                        self.sample_sections.insert(image_id, probe.sections.clone());
                        // Разрядность и базу вкладка знает уже отсюда — VA в
                        // таблицах не меняют ширину, когда придёт список функций.
                        self.view.set_image_meta(image_id, probe.bits, probe.base);
                        // База известна: маркеры и закладки листинга — уже
                        // отсюда (анализ может и не начаться).
                        self.request_listing_marks(image_id);
                        self.sample_offer =
                            Some(SampleOffer { image_id, probe, function_count: None });
                    }
                    Err(err) => {
                        tracing::error!(image_id, error = %err, "sample probe failed");
                        // Still unlock so the user can dismiss via error path / select again.
                        self.toasts.push_error(format!("sample probe: {err}"));
                        self.hold_functions_load = false;
                    }
                }
            }
            Msg::Opened { image_id, bits, base, entry, dump_meta, facts, source, image, key } => {
                match &image {
                    Some(image) => self.slot_images.insert(image_id, Arc::clone(image)),
                    None => self.slot_images.remove(&image_id),
                };
                // MG-3: образ слота и ключ `imgN` — вкладка видна агенту.
                self.note_agent_slot(image_id, image, key);
                // RV-H H4 (16): слот открыт заново — «image is not loaded» и
                // прочие отказы прошлого слота повторяются сразу.
                self.chunk_failures.retain(|(img, _), _| *img != image_id);
                self.index_facts.insert(image_id, facts);
                match source {
                    Some(source) => self.index_sources.insert(image_id, source),
                    None => self.index_sources.remove(&image_id),
                };
                // D3: слот воркера открыт — линейная развёртка листинга уже
                // может строить чанки. Discovery ещё считается; финальный
                // `Msg::Functions` очистит документ и попросит чанки заново
                // с заголовками.
                //
                // B9a: `set_image_meta` внутри сам разгрузит
                // `pending_comments` для этого image_id (RVA → VA через
                // свежую `base`); App отдельной логики не держит.
                self.view.set_image_meta(image_id, bits, base);
                self.view.set_image_entry(image_id, entry);
                self.view.mark_slot_open(image_id);
                // Маркеры и закладки листинга — из файла знаний (база есть).
                self.request_listing_marks(image_id);
                // Имена данных для `Ctrl+G` листинга — у воркера, по слоту.
                self.send_job(Job::DataNames { image_id });
                // LST-4: диагностики группами — чип и окно «Диагностики».
                self.send_job(Job::Diagnostics { image_id });
                if let Some(meta) = dump_meta {
                    self.dump_meta.insert(image_id, *meta);
                }
                // D2-B3: новый физический прогон — все light-снимки прошлого
                // (in-flight из закрытой сессии того же файла) больше
                // неактуальны. Бампаем счётчик; ответы с прежним
                // `open_gen` отбросятся в Msg::Snapshot handler.
                *self.image_open_gen.entry(image_id).or_insert(0) += 1;
                // MG-1: seed'ы, записанные между чтением `.vectre` воркером и
                // этим ответом (внешний писатель), не потерять: слот сверит
                // множество App со своим после discovery (одинаковое — ничего).
                self.push_seeds(image_id);
            }
            Msg::FunctionsPartial { image_id, mut rows, .. } => {
                // Live fill while discovery is still naming functions. The image
                // is not in the worker's `opened` yet: no snapshots until `Functions`.
                self.view.reconcile_function_overlays(image_id, &mut rows);
                self.view.extend_functions_partial(image_id, rows);
                self.xrefs.remove(&image_id);
                self.xrefs_requested.retain(|(img, _), _| *img != image_id);
            }
            Msg::Functions { image_id, bits, base, entry, mut rows } => {
                self.image_state_mut(image_id).finish();
                self.view.set_image_meta(image_id, bits, base);
                // D4-D2: entry уходит внутрь `set_functions` — тот пишет её
                // на ImageTab (single source of truth). Отдельного `insert`
                // в App больше нет.
                let n = rows.len();
                self.view.reconcile_function_overlays(image_id, &mut rows);
                self.view.set_functions(image_id, rows, entry);
                self.xrefs.remove(&image_id);
                self.xrefs_requested.retain(|(img, _), _| *img != image_id);
                // D3: чанки, собранные линейной развёрткой, пересобираем с
                // заголовками функций — документ забывает старые, следующий
                // кадр перезапросит видимые.
                if let Some(doc) = self.docs.get_mut(&image_id) {
                    doc.clear_chunks();
                }
                self.doc_requested.retain(|(img, _)| *img != image_id);
                // STR-2: имена `Ctrl+G` — и строк по ссылке (их видит только
                // анализ).
                self.send_job(Job::DataNames { image_id });
                if let Some(offer) = self.sample_offer.as_mut()
                    && offer.image_id == image_id
                {
                    offer.function_count = Some(n);
                }
                // UI-C-10: грязная до подтверждения записи — и при автосохранении.
                if self.knowledge_file(image_id).is_some() {
                    self.dirty_tabs.insert(image_id);
                }
                if self.settings.application.autosave_functions_after_discover {
                    let _ = self.persist_function_index(image_id);
                }
                if self.pending_autoanalyze.remove(&image_id) {
                    self.enqueue_autoanalyze(image_id);
                }
            }
            Msg::Perf { image_id, report } => {
                self.note_agent_report(image_id, &report);
                // Воркер уже опубликовал отчёт; здесь — итог вкладки.
                if let Some(session) = self.perf_sessions.get_mut(&image_id) {
                    session.add_peak(report.peak_private);
                    if report.outcome == vect_perf::Outcome::Completed {
                        match &report.detail {
                            vect_perf::Detail::Open(_) => session.stats.open = Some(report.wall),
                            vect_perf::Detail::Discovery(d) => {
                                session.stats.discovery = Some(report.wall);
                                session.stats.functions = Some(d.functions);
                            }
                            _ => {}
                        }
                    }
                }
            }
            Msg::KnowledgeDone { op, result } => self.on_knowledge_done(op, result),
            Msg::KnowledgeKept { project, deleted, kept } => {
                self.on_knowledge_kept(&project, deleted, &kept);
            }
            Msg::FunctionIndexSaved { .. }
            | Msg::Renamed { .. }
            | Msg::CommentSet { .. }
            | Msg::ListingMarks { .. }
            | Msg::SampleStore { .. }
            | Msg::UserFunctionAdded { .. } => {
                // Разобраны в `handle_write_result`.
            }
            Msg::ImageClosed { image_id } => {
                tracing::debug!(image_id, "worker released the image");
                // Память: карта имён образа, которого у воркера больше нет.
                self.names_arc_cache.remove(&image_id);
            }
            Msg::Snapshot { image_id, rva, snap, open_gen } => {
                // D2-B3: отбрасываем ответы прошлой сессии того же файла.
                // `image_id` = SHA-256, close+reopen дают тот же id, но
                // in-flight снимки первой сессии всё ещё возвращались и
                // затирали кэш свежего прогона (плюс бампили `done` не
                // на своём queue). Проверка стоит до `set_snapshot`.
                let current = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
                if open_gen != current {
                    tracing::debug!(
                        image_id,
                        rva,
                        open_gen,
                        current,
                        "stale snapshot from prior open dropped"
                    );
                    // UI-V-9: флаг «ждём full» этого слота принадлежал
                    // отброшенному ответу — иначе функция навсегда
                    // осталась бы на light-снимке.
                    if !snap.light {
                        self.view.clear_full_upgrade_pending(image_id, rva);
                        self.view.clear_snapshot_if_loading(image_id, rva);
                    }
                    return;
                }
                // A finished snapshot is valid for its (image_id, rva) whoever asked
                // for it; dropping it by generation only threw away work (b507de0).
                let light = snap.light;
                self.view.set_snapshot(image_id, rva, snap);
                if light {
                    // Autoanalyze map fill.
                    self.autoanalyze_job_returned(image_id, rva, false);
                } else {
                    // Interactive full snapshot: it does not drive the strip.
                    self.kick_autoanalyze();
                    self.autoanalyze_settle(image_id);
                }
            }
            // Находки — своему образу, не только текущей вкладке; чужой `seq`
            // (отменённый или устаревший поиск) не принимается.
            Msg::Search { image_id, seq, hits } => {
                self.finish_if_search(image_id);
                self.search_state.finish(image_id, seq, Ok(hits));
            }
            Msg::SearchFailed { image_id, seq, err } => {
                self.finish_if_search(image_id);
                self.search_state.finish(image_id, seq, Err(err));
            }
            Msg::Superseded { image_id, rva } => {
                // The job behind this slot is gone; forget the slot so the next
                // visit asks again (F7 in docs/superpowers/plans/2026-09-18-stage-cleanup.md).
                self.view.clear_snapshot_if_loading(image_id, rva);
                self.view.clear_full_upgrade_pending(image_id, rva);
                self.autoanalyze_job_returned(image_id, rva, false);
            }
            Msg::Failed { image_id, rva, err } => {
                match rva {
                    Some(rva) => {
                        self.view.set_snapshot_failed(image_id, rva, err);
                        // A failure is finished work for the map too.
                        self.autoanalyze_job_returned(image_id, rva, true);
                    }
                    None => {
                        self.view.set_functions_failed(image_id, err);
                        // Заказанный автоанализ ждал этот список — ждать
                        // больше нечего (кнопка панели скажет почему).
                        self.pending_autoanalyze.remove(&image_id);
                        self.image_state_mut(image_id).finish();
                        self.kick_autoanalyze();
                        self.autoanalyze_settle(image_id);
                    }
                }
            }
            Msg::Catalog { image_id, imports, exports, types } => {
                self.view.set_catalog(image_id, imports, exports, types);
            }
            Msg::CatalogFailed { image_id, err } => {
                self.view.set_catalog_failed(image_id, err);
            }
            Msg::Strings { image_id, rows } => {
                self.view.set_strings(image_id, rows);
            }
            Msg::DataNames { image_id, names } => {
                self.view.set_data_names(image_id, names);
            }
            Msg::Diagnostics { image_id, groups } => {
                self.view.set_diagnostics(image_id, groups);
            }
            Msg::Vtables { image_id, addr, answer } => {
                if let Some(t) = self.tables.get_mut(&image_id) {
                    t.vftables.answer(addr, answer);
                }
            }
            Msg::StringsFailed { image_id, err } => {
                self.view.set_strings_failed(image_id, err);
            }
            Msg::StringXrefs { image_id, functions_version, counts, rows } => {
                if let Some(counts) = counts {
                    self.string_xrefs_requested.remove(&(image_id, functions_version));
                    // Счёт прежней версии функций устарел: следующий кадр
                    // окна попросит новый.
                    if functions_version == self.view.functions_version(image_id) {
                        self.view.set_string_xrefs(image_id, functions_version, counts, rows);
                    }
                }
            }
            Msg::ListingChunk { image_id, key, lines, arrows, tips, generation } => {
                self.on_listing_chunk(image_id, key, generation, lines, arrows);
                self.on_chunk_tips(image_id, key, generation, tips);
            }
            Msg::Heaps { image_id, walk } => self.on_heaps(image_id, walk),
            Msg::Triage { image_id, rows } => self.on_triage(image_id, rows),
            Msg::HeapCensus { image_id, census } => self.on_heap_census(image_id, census),
            Msg::HeapObject { image_id, addr, object } => {
                self.on_heap_object(image_id, addr, object);
            }
            Msg::DataMapReady { image_id, base, groups } => {
                self.on_data_map_ready(image_id, base, groups);
            }
            Msg::SignaturesWarmed { image_id, warmed, next, done, total } => {
                self.on_signatures_warmed(image_id, &warmed, next, done, total);
            }
            // MEM-1b: чанки первого показа (без сигнатур и перекрёстков) —
            // пересобрать полными; как смена имён, но анализ не повторяется.
            // MEM-1b: сторож памяти остановил задание — почему, тостом.
            Msg::MemoryRefusal { text } => {
                tracing::warn!("{text}");
                self.toasts.push_warn(text);
            }
            Msg::ImageFacts { image_id, ready } => {
                if ready {
                    self.names_changed(image_id);
                    self.request_regions(image_id);
                }
            }
            Msg::Regions { image_id, regions } => self.on_regions(image_id, regions),
            Msg::RegionPolicySet { image_id, result } => {
                self.on_region_policy_set(image_id, result);
            }

            Msg::SeedsApplied { image_id, rev, outcome } => {
                // MG-4: `make_function` агента ждёт своего seed'а во входе слота.
                self.agent_seeds_applied(image_id, rev, &outcome);
                match outcome {
                    SeedsOutcome::Failed(err) => {
                        tracing::warn!(image_id, %err, "user function seeds not applied to the live image");
                    }
                    outcome => tracing::debug!(image_id, rev, ?outcome, "live seeds"),
                }
            }
            Msg::FunctionsDelta { image_id, added, removed } => {
                // MG-1: функции живого слота после записи seed'ов — строки,
                // карта имён, листинг (заголовки новых функций).
                if self.view.apply_functions_delta(image_id, added, &removed) {
                    self.names_changed(image_id);
                }
            }
            Msg::ListingChunkFailed { image_id, key, generation, err } => {
                self.on_listing_chunk_failed(image_id, key, generation, &err);
            }
            Msg::Xrefs { image_id, addr, to, from, names_version, request_id } => {
                self.on_xrefs(image_id, addr, to, from, names_version, request_id);
            }
            Msg::XrefsFailed { image_id, addr, names_version, request_id, err } => {
                self.on_xrefs_failed(image_id, addr, names_version, request_id, err);
            }
            Msg::ChecksumVerified { image_id, warning, verified } => {
                match verified {
                    Some(file) => self.verified_files.insert(image_id, file),
                    None => self.verified_files.remove(&image_id),
                };
                // D2-B1: ответ на асинхронный `Job::VerifySampleChecksum`.
                // Сообщение уже собрано на воркере (mismatch / IO-ошибка),
                // здесь только показываем toast и держим текст.
                match warning {
                    Some(msg) => {
                        tracing::warn!(image_id, "{msg}");
                        self.toasts.push_warn(msg.clone());
                        self.checksum_warning = Some(msg);
                    }
                    None => {
                        self.checksum_warning = None;
                    }
                }
            }
        }
    }

    /// Итоги записей в `.vectre`: тост на ошибке — даже если вкладки уже нет
    /// (UI-C-10); `FunctionIndexSaved` снимает «грязность» только на `Ok`.
    /// Возвращает сообщение, если его ещё надо разобрать обычным путём.
    fn handle_write_result(&mut self, msg: Msg) -> Option<Msg> {
        let loc = self.locale();
        match msg {
            Msg::FunctionIndexSaved { image_id, result } => {
                let explicit = self.save_now_pending.remove(&image_id);
                match result {
                    Ok(()) => {
                        tracing::debug!(image_id, "function index persist ack");
                        self.dirty_tabs.remove(&image_id);
                        if explicit {
                            // FIX-RN: что записано и куда.
                            let n = match self.view.functions_of(image_id) {
                                Some(crate::view::LoadState::Ready(rows)) => rows.len(),
                                _ => 0,
                            };
                            // SCR-2: вкладка без проекта — в хранилище образца.
                            let key = if self.view.project_of_tab(image_id).is_some() {
                                Key::SaveDoneIndex
                            } else {
                                Key::SaveDoneIndexSample
                            };
                            let text = loc
                                .t(key)
                                .replace("{project}", &self.project_file_name(Some(image_id)))
                                .replace("{name}", &self.tab_file_name(image_id))
                                .replace("{n}", &n.to_string());
                            self.toasts.push_info(text);
                        }
                    }
                    Err(err) => {
                        if self.tab_open(image_id) && self.knowledge_file(image_id).is_some() {
                            self.dirty_tabs.insert(image_id);
                        }
                        self.toasts.push_warn(loc.t(Key::IndexNotSaved).replace("{err}", &err));
                    }
                }
                None
            }
            Msg::Renamed { image_id, rva, result, ticket } => {
                self.unacked_renames.retain(|u| u.ticket != ticket);
                // MG-4: запись агента — ответ ему по подтверждению писателя.
                self.agent_write_acked(ticket, result.clone().map(|()| true));
                // D3-C1/D4-D3: in-memory rename применён, а на диск не
                // записалось — без тоста старое имя вернулось бы молча.
                if let Err(err) = result {
                    tracing::warn!(image_id, rva, %err, "rename not saved to the project");
                    self.toasts.push_warn(loc.t(Key::RenameNotSaved).replace("{err}", &err));
                }
                None
            }
            Msg::SampleStore { image_id, restore, result } => {
                self.on_sample_store(image_id, restore, result);
                None
            }
            Msg::CommentSet { image_id, rva, result, ticket } => {
                self.unacked_comments.retain(|u| u.ticket != ticket);
                self.agent_write_acked(ticket, result.clone().map(|()| true));
                if let Err(err) = result {
                    tracing::warn!(image_id, rva, %err, "comment not saved to the project");
                    self.toasts.push_warn(loc.t(Key::CommentNotSaved).replace("{err}", &err));
                }
                None
            }
            Msg::ListingMarks { image_id, result } => {
                self.on_listing_marks(image_id, result);
                None
            }
            Msg::UserFunctionAdded { image_id, rva, result, ticket } => {
                // MG-1: страж снимается и у закрытой вкладки (ответ до
                // `handle_msg` не дойдёт).
                let guard = self.unacked_seeds.iter().position(|u| u.ticket == ticket);
                let row_added = guard.is_some_and(|i| self.unacked_seeds.remove(i).row_added);
                self.agent_write_acked(ticket, result.clone());
                match &result {
                    Ok(true) => tracing::debug!(image_id, rva, "user function seed persisted"),
                    Ok(false) => {
                        tracing::debug!(image_id, rva, "user function seed already existed")
                    }
                    Err(err) => {
                        tracing::warn!(image_id, rva, %err, "user function seed not saved to the project");
                        self.toasts
                            .push_warn(loc.t(Key::MakeFunctionNotSaved).replace("{err}", err));
                        // Живой слот получил seed заранее — снять и там; строку
                        // открытой вкладки — только если её добавила эта правка
                        // (найденная обходом функция остаётся).
                        if let Some(seeds) = self.project_seeds.get_mut(&image_id) {
                            seeds.remove(&rva);
                        }
                        self.push_seeds(image_id);
                        if row_added && self.tab_open(image_id) {
                            self.rollback_user_function(image_id, rva);
                        }
                    }
                }
                None
            }
            other => Some(other),
        }
    }

    /// Ответ задания эпохи `epoch` не про ту вкладку, что сейчас открыта
    /// под этим id (или вкладки нет): его нельзя применять.
    pub(super) fn is_stale_reply(&self, epoch: u64, msg: &Msg) -> bool {
        epoch != 0
            && msg_image(msg).is_some_and(|id| self.image_epoch.get(&id).copied() != Some(epoch))
    }
}

/// Образ, о котором сообщение воркера, — для сообщений, создающих или
/// меняющих состояние образа. `None` для общих: открытие, добавление /
/// удаление в проекте, закрытие у воркера.
/// Образ, от имени вкладки которого идёт задание пула (и чей ответ надо
/// сверять с эпохой вкладки). Записи в проект и его открытие — не задания
/// вкладки: их ответы (ошибки сохранения) нужны и после её закрытия.
pub(super) fn job_image(job: &Job) -> Option<u64> {
    match job {
        Job::ProbeSample { image_id, .. }
        | Job::LoadFunctions { image_id, .. }
        | Job::Snapshot { image_id, .. }
        | Job::Search { image_id, .. }
        | Job::LoadCatalog { image_id, .. }
        | Job::LoadStrings { image_id }
        | Job::LoadVtables { image_id, .. }
        | Job::StringXrefs { image_id, .. }
        | Job::DataNames { image_id }
        | Job::Diagnostics { image_id }
        | Job::Triage { image_id }
        | Job::DataMap { image_id, .. }
        | Job::Heaps { image_id, .. }
        | Job::HeapCensus { image_id, .. }
        | Job::HeapObject { image_id, .. }
        | Job::WarmSignatures { image_id, .. }
        | Job::ImageFacts { image_id }
        | Job::Regions { image_id }
        | Job::SetRegionPolicy { image_id, .. }
        | Job::ListingChunk { image_id, .. }
        | Job::Xrefs { image_id, .. }
        | Job::ApplySeeds { image_id, .. }
        | Job::RefreshFunctions { image_id }
        | Job::VerifySampleChecksum { image_id, .. }
        | Job::Agent { image_id, .. } => Some(*image_id),
        Job::Open { .. }
        | Job::AddImage { .. }
        | Job::AddImages { .. }
        | Job::RelocateImage { .. }
        | Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::CloseImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::ListingMarks { .. }
        | Job::SampleStore { .. }
        | Job::Knowledge { .. }
        | Job::ReadOwners { .. }
        | Job::UndoOrigin { .. }
        | Job::MakeFunction { .. } => None,
    }
}

fn msg_image(msg: &Msg) -> Option<u64> {
    match msg {
        Msg::Progress { task, .. } => task.image_id(),
        Msg::SampleProbed { image_id, .. }
        | Msg::FunctionsPartial { image_id, .. }
        | Msg::Functions { image_id, .. }
        | Msg::Snapshot { image_id, .. }
        | Msg::Superseded { image_id, .. }
        | Msg::Search { image_id, .. }
        | Msg::SearchFailed { image_id, .. }
        | Msg::Failed { image_id, .. }
        | Msg::FunctionIndexSaved { image_id, .. }
        | Msg::Catalog { image_id, .. }
        | Msg::CatalogFailed { image_id, .. }
        | Msg::Strings { image_id, .. }
        | Msg::StringsFailed { image_id, .. }
        | Msg::Vtables { image_id, .. }
        | Msg::StringXrefs { image_id, .. }
        | Msg::DataNames { image_id, .. }
        | Msg::Diagnostics { image_id, .. }
        | Msg::Triage { image_id, .. }
        | Msg::DataMapReady { image_id, .. }
        | Msg::Heaps { image_id, .. }
        | Msg::HeapCensus { image_id, .. }
        | Msg::HeapObject { image_id, .. }
        | Msg::SignaturesWarmed { image_id, .. }
        | Msg::ImageFacts { image_id, .. }
        | Msg::Regions { image_id, .. }
        | Msg::RegionPolicySet { image_id, .. }
        | Msg::CommentSet { image_id, .. }
        | Msg::ListingMarks { image_id, .. }
        | Msg::SampleStore { image_id, .. }
        | Msg::UserFunctionAdded { image_id, .. }
        | Msg::ListingChunk { image_id, .. }
        | Msg::Renamed { image_id, .. }
        | Msg::ListingChunkFailed { image_id, .. }
        | Msg::ChecksumVerified { image_id, .. }
        | Msg::SeedsUnreadable { image_id, .. }
        | Msg::Perf { image_id, .. }
        | Msg::SeedsApplied { image_id, .. }
        | Msg::FunctionsDelta { image_id, .. }
        | Msg::Xrefs { image_id, .. }
        | Msg::XrefsFailed { image_id, .. } => Some(*image_id),
        Msg::Opened { image_id, .. } => Some(*image_id),
        Msg::OpenedProject { .. }
        | Msg::OpenedScratch { .. }
        | Msg::OpenFailed { .. }
        | Msg::RegionAsk { .. }
        | Msg::AddedImage { .. }
        | Msg::AddedImages { .. }
        | Msg::ImageRelocated { .. }
        | Msg::KnowledgeDone { .. }
        | Msg::KnowledgeKept { .. }
        | Msg::RemovedImage { .. }
        | Msg::MovedImage { .. }
        | Msg::ImageClosed { .. }
        | Msg::ProjectOverlayReloaded { .. }
        | Msg::ProjectOwners { .. }
        | Msg::OriginUndone { .. }
        | Msg::ProjectOverlayFailed { .. }
        | Msg::ProjectImages { .. }
        | Msg::ProjectFileDone { .. }
        | Msg::WorkerPanicked { .. }
        | Msg::MemoryRefusal { .. } => None,
    }
}
