//! Исполнение задания пула: один `match` по `Job`.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use vect_db::strings as strings_of;

use super::chunk::{build_chunk_with_tips, data_names, string_xref_counts};
use super::discovery::{cached_rows, load_functions, stopped_discovery};
use super::dispatch::{emit_progress, is_project_job};
use super::name_views::{View, name_view};
use super::opened::{open_slot_with, slot_for};
use super::project_add::{add_image_to_project, add_images_to_project};
use super::project_jobs::{
    file_image_id, load_user_seeds, open_scratch, relocate_image, try_load_function_index,
};
use super::protocol::{Job, Msg};
use super::slots::Slots;
use super::snapshot::{load_catalog, search_of, snapshot_of, xrefs_of};
use super::{JobInbox, Loaded, Opened, Out, ProjectSink, perf, seeds};
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::sample_probe::SampleProbe;
use crate::view::{FunctionRow, FunctionSnapshot, StrRow};

pub(super) fn handle_job(
    opened: &Slots,
    jobs: &JobInbox,
    project: &ProjectSink,
    job: Job,
    msgs: &Out,
    wake: &impl Fn(),
) -> Msg {
    if is_project_job(&job) {
        return project.run_sync(job, msgs);
    }
    match job {
        Job::Open { path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.1),
                path.display().to_string(),
            );
            match open_scratch(&path) {
                Ok(image) => Msg::OpenedScratch { image },
                Err(refusal) => refusal.into_msg(path, None),
            }
        }
        Job::AddImage { project: project_path, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.2),
                path.display().to_string(),
            );
            match add_image_to_project(project, &project_path, &path) {
                Ok((image, existed)) => Msg::AddedImage { image, existed, project: project_path },
                Err(refusal) => refusal.into_msg(path, Some(project_path)),
            }
        }
        Job::AddImages { project: project_path, paths } => {
            let progress = |done: usize, total: usize| {
                let _ = emit_progress(
                    msgs,
                    &wake,
                    AnalysisTask::Open,
                    AnalysisPhase::Reading,
                    Some(done as f32 / total.max(1) as f32),
                    format!("{done} / {total}"),
                );
            };
            let added = add_images_to_project(project, &project_path, &paths, &progress);
            let parts = paths
                .into_iter()
                .zip(added)
                .map(|(path, added)| {
                    let msg = match added {
                        Ok((image, existed)) => {
                            Msg::AddedImage { image, existed, project: project_path.clone() }
                        }
                        Err(refusal) => refusal.into_msg(path.clone(), Some(project_path.clone())),
                    };
                    (path, msg)
                })
                .collect();
            Msg::AddedImages { parts }
        }
        Job::RelocateImage { project: file, image_id, path } => {
            Msg::ImageRelocated { result: relocate_image(project, &file, image_id, &path) }
        }
        Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SampleStore { .. }
        | Job::Knowledge { .. }
        | Job::SetComment { .. }
        | Job::ListingMarks { .. }
        | Job::ReadOwners { .. }
        | Job::UndoOrigin { .. }
        | Job::MakeFunction { .. } => project.run_sync(job, msgs),
        Job::CloseImage { image_id } => {
            // Drop outside the lock: the database may be large. С эпохой —
            // только слот этой или более ранней эпохи: вкладка с тем же id,
            // открытая заново, держит свой (UI-V-1).
            opened.remove(image_id, msgs.epoch, false);
            Msg::ImageClosed { image_id }
        }
        Job::ProbeSample { image_id, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Parsing,
                Some(0.15),
                path.display().to_string(),
            );
            Msg::SampleProbed { image_id, probe: SampleProbe::probe(&path) }
        }
        Job::LoadFunctions {
            image_id,
            path,
            pdb,
            overlay,
            project: project_path,
            sha,
            identity,
        } => {
            let project_io = project;
            let project = project_path;
            let perf = perf::Sink::new(image_id, &path, sha, msgs, jobs, wake);
            let task = AnalysisTask::Functions { image_id };
            let epoch = msgs.epoch;
            // UI-C-14: вкладку закрыли, пока задание шло — дальше не
            // считаем и слот в карту не кладём. Ответ всё равно уйдёт, но
            // UI его отбросит по эпохе.
            let cancelled = || jobs.is_cancelled(epoch);
            let closed_msg =
                || Msg::Failed { image_id, rva: None, err: "image closed while loading".into() };
            if cancelled() {
                return closed_msg();
            }
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
            };
            // B9b: пользовательские seed'ы из `.vectre`, чтобы discovery
            // сразу включила их в `functions_of`. Проекта нет — пустой
            // список. Ошибка чтения таблицы — пусто с warn'ом; не
            // роняем LoadFunctions из-за отсутствующей / битой таблицы.
            //
            // UI-C-12: отказ чтения — не «seed'ов нет»: UI узнаёт об этом
            // и не сохраняет индекс, посчитанный без них.
            let user_seeds: Arc<[u64]> = match project.as_deref() {
                Some(p) => match load_user_seeds(project_io, p, image_id) {
                    Ok(seeds) => seeds,
                    Err(err) => {
                        tracing::warn!(image_id, %err, "user_functions read failed");
                        let _ = msgs.send(Msg::SeedsUnreadable { image_id, err });
                        wake();
                        Arc::from(Vec::<u64>::new())
                    }
                },
                None => Arc::from(Vec::<u64>::new()),
            };
            // MEM-1b: решения пользователя об областях кода — из проекта во
            // вход базы слота; ошибка чтения — без них (авто), с warn'ом.
            let regions = match project.as_deref() {
                Some(p) => project_io
                    .read(p, move |proj| {
                        proj.region_policies_of_image(file_image_id(proj, image_id)?)
                    })
                    .unwrap_or_else(|err| {
                        tracing::warn!(image_id, %err, "region_policy read failed");
                        std::collections::BTreeMap::new()
                    }),
                None => std::collections::BTreeMap::new(),
            };
            // RV-D 16: из чего посчитан список — снимается до чтения образа:
            // файл, пересобранный во время или после анализа, с этим
            // отпечатком уже не совпадёт, и сохранённый индекс устареет.
            let source =
                vect_project::IndexSource::capture(&path, &user_seeds, vect_db::DISCOVERY_ANALYZER)
                    .ok();
            // MG-3: ключ `imgN` агента — здесь, не на UI-потоке.
            let key = vect_project::canonical_path(&path).ok();
            let slot_refused = std::cell::Cell::new(false);
            let on_slot_open = |slot: &Opened, base: u64, entry: Option<u64>| {
                // D3: слот вставляем в карту сразу, до discovery, и тут же
                // шлём `Msg::Opened`. `request_chunks` в UI снимает свои
                // ворота по этому сообщению — линейная развёртка листинга
                // видна через ~1 с после открытия, а не через минуты.
                let bits = slot.bits;
                // Единственный клон DumpMeta за открытие: UI держит его
                // в `App::dump_meta`, воркер после `Msg::Opened` его
                // больше не читает. Для PE-образа возвращается None.
                let dump_meta = slot.img.parsed(&slot.db).dump_meta().cloned().map(Box::new);
                let facts = vect_db::discovery_facts(&slot.db, slot.img);
                let image = Arc::clone(slot.img.parsed(&slot.db));
                let mut slot = slot.clone();
                slot.epoch = epoch;
                if !opened.insert(jobs, image_id, slot) {
                    slot_refused.set(true);
                    return;
                }
                let _ = msgs.send(Msg::Opened {
                    image_id,
                    bits,
                    base,
                    entry,
                    dump_meta,
                    facts,
                    source: source.clone(),
                    image: Some(image),
                    key: key.clone(),
                });
                wake();
            };
            // UI-C-5 (аудит 2026-09-23): только новые строки с прошлой
            // пачки — раньше каждые 64 строки уходил весь накопленный список
            // (O(n²) копий на 50k функций).
            let sent = std::cell::Cell::new(0usize);
            let on_partial = |partial: &[FunctionRow]| {
                let from = sent.get().min(partial.len());
                sent.set(partial.len());
                let _ = msgs.send(Msg::FunctionsPartial {
                    image_id,
                    bits: 0,
                    base: 0,
                    entry: None,
                    rows: partial[from..].to_vec(),
                });
                wake();
            };
            let should_stop = || cancelled() || slot_refused.get();
            // LOG-1: «поиск» из индекса проекта — чтение индекса и строк,
            // открытие слота внутри не считается (у него свой отчёт).
            let mut index_phase = Some(perf.begin(vect_perf::Phase::Discovery));
            let cached = match project.as_ref() {
                Some(project) => try_load_function_index(project_io, project, image_id, &path),
                None => Ok(None),
            };
            // Кэш экономит discovery, но не открытие: без `Opened` у
            // воркера каждый снимок/чанк/поиск отвечал бы «image is not
            // loaded» (8a9bb21). P7.4: индекс годен, только если факты rdex
            // свежеоткрытого образа — те, из которых он посчитан
            // (`discovery_facts`); иначе (обновление rdex при том же файле,
            // индекс до P7.4) — полное обнаружение на том же слоте (образ
            // второй раз не разбирается).
            enum Cached {
                Fresh(vect_project::FunctionIndex, Opened, String),
                Stale(Opened),
                Absent,
            }
            let cached = match cached {
                Ok(Some(cached)) => {
                    if let Some(g) = &mut index_phase {
                        g.pause();
                    }
                    let slot = perf.open(&path, || {
                        open_slot_with(
                            &path,
                            pdb.as_deref(),
                            Arc::clone(&user_seeds),
                            &regions,
                            identity,
                        )
                    });
                    if let Some(g) = &mut index_phase {
                        g.resume();
                    }
                    let slot = match slot {
                        Ok(s) => s,
                        Err(err) => {
                            if let Some(g) = index_phase.take() {
                                g.discard();
                            }
                            return Msg::Failed { image_id, rva: None, err };
                        }
                    };
                    let facts = vect_db::discovery_facts(&slot.db, slot.img);
                    if cached.facts == facts {
                        Cached::Fresh(cached, slot, facts)
                    } else {
                        tracing::info!(
                            image_id,
                            "saved function index is stale (rdex facts changed)"
                        );
                        Cached::Stale(slot)
                    }
                }
                _ => Cached::Absent,
            };
            let (cached, reopened) = match cached {
                Cached::Fresh(index, slot, facts) => (Some((index, slot, facts)), None),
                Cached::Stale(slot) => (None, Some(slot)),
                Cached::Absent => (None, None),
            };
            if cached.is_none()
                && let Some(g) = index_phase.take()
            {
                g.discard();
            }
            let out = if let Some((cached, mut slot, facts)) = cached {
                slot.epoch = epoch;
                // Кэш = список функций уже финальный: клон в карте и
                // локальный клон делят Arc<AtomicBool>; поднимаем один
                // раз до вставки — build_chunk сразу пойдёт по полному
                // пути. Адреса индекса — список UI для разницы живых
                // seed'ов (модуль `seeds`).
                let mut addrs: Vec<u64> = cached.rows.iter().map(|r| r.addr).collect();
                addrs.sort_unstable();
                addrs.dedup();
                seeds::finish_discovery(&slot, &addrs);
                // RV-H H3: из индекса берутся только адреса. Ключ — заново
                // по адресу (индекс прежних сборок держал у функций ниже
                // базы дампа RVA 0), имя — заново из overlay проекта сейчас,
                // экспорта и PDB: имя в индексе — снимок на момент
                // сохранения, а переименование (UI, MCP) индекс не пишет —
                // иначе после перезапуска вернулось бы старое имя.
                let rows = cached_rows(&slot, &cached, &overlay);
                let image = Arc::clone(slot.img.parsed(&slot.db));
                if !opened.insert(jobs, image_id, slot) {
                    if let Some(g) = index_phase.take() {
                        g.finish(perf.stopped(), vect_perf::Detail::Discovery(stopped_discovery()));
                    }
                    return closed_msg();
                }
                let _ = msgs.send(Msg::Opened {
                    image_id,
                    bits: cached.bits,
                    base: cached.base,
                    entry: cached.entry,
                    // Кэш-путь только для PE (у минидампа
                    // `try_load_function_index` возвращает Ok(None)):
                    // DumpMeta прилетит следующим `Msg::Opened`, если
                    // образ на самом деле минидамп, — но кэш
                    // отрабатывает только для .exe/.dll.
                    dump_meta: None,
                    facts,
                    source: source.clone(),
                    image: Some(image),
                    key: key.clone(),
                });
                let _ = emit_progress(
                    msgs,
                    &wake,
                    task,
                    AnalysisPhase::Symbols,
                    Some(1.0),
                    format!("{} cached functions", cached.rows.len()),
                );
                if let Some(g) = index_phase.take() {
                    g.finish(
                        vect_perf::Outcome::Completed,
                        vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
                            functions: rows.len(),
                            cached: true,
                            sources: None,
                        }),
                    );
                }
                Ok(Loaded { rows, bits: cached.bits, base: cached.base, entry: cached.entry })
            } else {
                load_functions(
                    &path,
                    pdb.as_deref(),
                    &overlay,
                    Arc::clone(&user_seeds),
                    &regions,
                    identity,
                    reopened,
                    task,
                    msgs,
                    &perf,
                    &mut report,
                    on_slot_open,
                    on_partial,
                    &should_stop,
                )
            };
            if should_stop() {
                // Слот мог успеть попасть в карту до отмены: снимаем свою
                // эпоху, чужую (более позднюю) не трогаем.
                opened.remove(image_id, epoch, true);
                return closed_msg();
            }
            match out {
                Ok(loaded) => Msg::Functions {
                    image_id,
                    bits: loaded.bits,
                    base: loaded.base,
                    entry: loaded.entry,
                    rows: loaded.rows,
                },
                Err(err) => Msg::Failed { image_id, rva: None, err },
            }
        }

        Job::Snapshot {
            image_id,
            addr,
            rva,
            names,
            display,
            frame_names,
            prev_addr,
            next_addr,
            light,
            background: _,
            generation,
            open_gen,
            names_version,
        } => {
            if !light && generation < jobs.latest_interactive_gen.load(Ordering::Relaxed) {
                return Msg::Superseded { image_id, rva };
            }
            let task = AnalysisTask::Snapshot { image_id };
            // Interactive (full) snapshots must not drive the IDA progress strip -
            // that made the bar restart on every address click after autoanalyze.
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                if light {
                    let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
                }
            };
            // BD-11: автоанализ уступает назревшему вытеснению L2 (`slots`).
            if light {
                opened.yield_to_upkeep(image_id);
            }
            let out = match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => snapshot_of(
                    &slot,
                    addr,
                    prev_addr,
                    next_addr,
                    light,
                    &names,
                    display,
                    frame_names,
                    &mut report,
                ),
                None => Err("image is not loaded".into()),
            };
            match out {
                // RV-H H3 (17): снимок помнит версию имён, с которой
                // напечатан, — UI перезапросит его, когда имена сменятся.
                Ok(snap) => Msg::Snapshot {
                    image_id,
                    rva,
                    snap: FunctionSnapshot { names_version, ..snap },
                    open_gen,
                },
                Err(err) => Msg::Failed { image_id, rva: Some(rva), err },
            }
        }
        Job::LoadCatalog { image_id, path, pdb } => match load_catalog(&path, pdb.as_deref()) {
            Ok(cat) => Msg::Catalog {
                image_id,
                imports: cat.imports,
                exports: cat.exports,
                types: cat.types,
            },
            Err(err) => Msg::CatalogFailed { image_id, err },
        },
        Job::LoadStrings { image_id } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => {
                let rows =
                    str_rows(&slot, strings_of(&slot.db, slot.img).iter().map(|s| (s, false)));
                Msg::Strings { image_id, rows }
            }
            None => Msg::StringsFailed { image_id, err: "image is not loaded".into() },
        },
        Job::LoadVtables { image_id, addr } => {
            let answer = match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => vtables_of(&slot, addr),
                None => Err("image is not loaded".into()),
            };
            Msg::Vtables { image_id, addr, answer }
        }
        Job::StringXrefs { image_id, functions_version } => {
            let found = match slot_for(opened, image_id, msgs.epoch) {
                // Как у `Job::Xrefs` (UI-C-13): до конца discovery
                // `functions_of` занял бы поток пула на минуты.
                Some(slot) if slot.functions_final.load(Ordering::Relaxed) => {
                    // STR-2: после анализа окно — строки и по ссылке.
                    let with_refs = vect_db::strings_with_refs(&slot.db, slot.img);
                    let rows = str_rows(&slot, with_refs.iter().map(|(s, r)| (s, *r)));
                    Some((rows, string_xref_counts(&slot)))
                }
                _ => None,
            };
            let (rows, counts) = found.unzip();
            Msg::StringXrefs { image_id, functions_version, counts, rows }
        }
        Job::ApplySeeds { image_id, rev, seeds } => {
            seeds::apply(opened, jobs, msgs.epoch, image_id, rev, &seeds)
        }
        Job::RefreshFunctions { image_id } => seeds::refresh(opened, jobs, msgs.epoch, image_id),
        Job::DataNames { image_id } => {
            let names = slot_for(opened, image_id, msgs.epoch)
                .map(|slot| data_names(&slot))
                .unwrap_or_default();
            Msg::DataNames { image_id, names: Arc::new(names) }
        }
        // F21: у PE группы несут строки карты данных образа — карта
        // построена, и ответ — `DataMapReady` (чанки пересоберутся с типами).
        Job::Diagnostics { image_id } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => {
                let groups = super::data_maps::diagnostic_groups(&slot);
                let parsed = slot.img.parsed(&slot.db);
                if parsed.is_dump() {
                    Msg::Diagnostics { image_id, groups: Ok(groups) }
                } else {
                    Msg::DataMapReady { image_id, base: parsed.base(), groups: Some(groups) }
                }
            }
            None => Msg::Diagnostics { image_id, groups: Err("image is not loaded".to_owned()) },
        },
        Job::Triage { image_id } => {
            super::triage::triage(slot_for(opened, image_id, msgs.epoch), image_id)
        }
        Job::Heaps { image_id, stop } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => super::heaps::walk(&slot, image_id, &stop),
            None => Msg::Heaps {
                image_id,
                walk: crate::heaps_window::HeapsReply::Failed("image is not loaded".into()),
            },
        },
        Job::HeapCensus { image_id, heaps, stop } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => super::heaps::census(&slot, image_id, &heaps, &stop),
            None => Msg::HeapCensus { image_id, census: Err("image is not loaded".into()) },
        },
        Job::HeapObject { image_id, addr, width, census } => {
            match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => super::heaps::object(&slot, image_id, addr, width, census.as_deref()),
                None => Msg::HeapObject {
                    image_id,
                    addr,
                    object: crate::heaps_window::HeapObject {
                        word: None,
                        answer: crate::heaps_window::ObjectAnswer::NoWord,
                    },
                },
            }
        }
        Job::DataMap { image_id, base } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => super::data_maps::compute(&slot, image_id, base),
            None => Msg::DataMapReady { image_id, base, groups: None },
        },
        Job::Regions { image_id } => Msg::Regions {
            image_id,
            regions: slot_for(opened, image_id, msgs.epoch)
                .map(|slot| super::regions::regions(&slot))
                .ok_or_else(|| "image is not loaded".to_owned()),
        },
        Job::SetRegionPolicy { image_id, start, policy, project: path } => {
            super::regions::set_policy(opened, project, msgs.epoch, image_id, start, policy, path)
        }
        Job::WarmSignatures { image_id, from } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => super::warm::warm_batch(&slot, image_id, from),
            None => Msg::SignaturesWarmed {
                image_id,
                warmed: Vec::new(),
                next: None,
                done: 0,
                total: 0,
            },
        },
        Job::ImageFacts { image_id } => match slot_for(opened, image_id, msgs.epoch) {
            Some(slot) => super::facts::compute(&slot, image_id),
            None => Msg::ImageFacts { image_id, ready: false },
        },
        Job::ListingChunk { image_id, key, names, display, look, comments, generation } => {
            match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => {
                    let (lines, arrows, tips) =
                        build_chunk_with_tips(&slot, key, &names, &comments, display, look);
                    super::data_maps::want(&slot, jobs, msgs.epoch, image_id, key);
                    Msg::ListingChunk { image_id, key, lines, arrows, tips, generation }
                }
                None => Msg::ListingChunkFailed {
                    image_id,
                    key,
                    generation,
                    err: "image is not loaded".into(),
                },
            }
        }
        Job::Xrefs { image_id, addr, names, display, names_version, request_id } => {
            let (to, from) = match slot_for(opened, image_id, msgs.epoch) {
                // UI-C-13: до конца discovery `functions_of` блокировал бы
                // поток пула на минуты — отвечаем сразу пустым.
                Some(slot) if !slot.functions_final.load(Ordering::Relaxed) => {
                    return Msg::XrefsFailed {
                        image_id,
                        addr,
                        names_version,
                        request_id,
                        err: "discovery still running".into(),
                    };
                }
                Some(slot) => {
                    let shown = name_view(&slot, &names, View::Shown, display);
                    xrefs_of(&slot, addr, &shown)
                }
                None => {
                    return Msg::XrefsFailed {
                        image_id,
                        addr,
                        names_version,
                        request_id,
                        err: "image is not loaded".into(),
                    };
                }
            };
            Msg::Xrefs { image_id, addr, to, from, names_version, request_id }
        }
        Job::Search { image_id, seq, mode, query, addr, options, overlay, names } => {
            let task = AnalysisTask::Search { image_id };
            let _ =
                emit_progress(msgs, &wake, task, AnalysisPhase::Search, Some(0.3), query.clone());
            let out = match slot_for(opened, image_id, msgs.epoch) {
                Some(slot) => search_of(&slot, mode, &query, addr, &options, &overlay, &names),
                None => Err("image is not loaded".into()),
            };
            match out {
                Ok(hits) => Msg::Search { image_id, seq, hits },
                Err(err) => Msg::SearchFailed { image_id, seq, err },
            }
        }
        Job::VerifySampleChecksum { image_id, path, expected, name, expected_short } => {
            // D2-B1: I/O + sha256 на воркере, не на UI-потоке. Для 300 MB
            // DLL это сотни мс — секунды, ранее замораживало UI на
            // каждом `activate_sample`.
            // Потоково: многогигабайтный дамп целиком в память не читается.
            let before = vect_project::FileMeta::of(&path).ok();
            let (warning, verified) = match vect_project::hash_file(&path) {
                Ok(now) if now != expected => {
                    let seen_short: String = now[..4].iter().map(|b| format!("{b:02x}")).collect();
                    let warning =
                        format!("семпл изменился: {name} (sha {expected_short} → {seen_short})");
                    (Some(warning), None)
                }
                Ok(_) => {
                    // Файл не менялся, пока считался хеш: отпечаток до —
                    // отпечаток байтов, чей хеш совпал.
                    let after = vect_project::FileMeta::of(&path).ok();
                    (None, before.filter(|b| after.as_ref() == Some(b)))
                }
                Err(e) => (Some(format!("не удалось прочитать семпл {name}: {e}")), None),
            };
            Msg::ChecksumVerified { image_id, warning, verified }
        }
        // MG-3: `run_one` исполняет задания агента своим путём
        // (`run_agent_job`) до этого разбора; сюда задание агента попадает
        // только по ошибке маршрута — агенту «слота нет», в журнал — ошибка.
        Job::Agent { job, .. } => {
            job.slot_gone();
            let err = "an agent job took the pool path of the UI".to_owned();
            tracing::error!("{err}");
            Msg::WorkerPanicked { err }
        }
    }
}

/// Строки окна «Строки» (`StrRow`) из строк образа: секция по адресу и
/// найдена ли строка ссылкой (STR-2).
fn str_rows<'a>(
    slot: &Opened,
    strings: impl Iterator<Item = (&'a vect_db::FoundString, bool)>,
) -> Vec<StrRow> {
    let parsed = slot.img.parsed(&slot.db);
    let seg_of = |addr: u64| {
        parsed
            .sections()
            .iter()
            .find(|s| (s.start..s.end).contains(&addr))
            .map(|s| s.name.clone())
            .unwrap_or_default()
    };
    strings
        .map(|(s, by_ref)| StrRow {
            addr: s.addr,
            segment: seg_of(s.addr),
            len: u64::from(s.bytes),
            kind: s.kind,
            text: s.text.clone(),
            by_ref,
        })
        .collect()
}

/// [`Job::LoadVtables`]: таблицы модуля под `addr` (у PE — образ) — факты
/// rdex `module_types` и что rdex о них сказал.
pub(super) fn vtables_of(
    slot: &Opened,
    addr: u64,
) -> Result<crate::vftables_window::VtablesAnswer, String> {
    let parsed = slot.img.parsed(&slot.db);
    let file = |p: &str| p.rsplit_once(['/', '\\']).map_or(p, |(_, n)| n).to_owned();
    let (base, end, module) = if parsed.is_dump() {
        let m = parsed.module_at(addr).ok_or_else(|| format!("no module at {addr:#x}"))?;
        (m.base, m.base.saturating_add(m.size), file(&m.name))
    } else {
        (parsed.base(), parsed.end(), file(&slot.path))
    };
    let m = vect_db::ModuleBase::new(&slot.db, base);
    let types = vect_db::module_types_answer(&slot.db, slot.img, m);
    let rows = types.types.as_deref().map(vect_db::vtable_rows).unwrap_or_default();
    let classes = types.types.as_deref().map(vect_db::class_rows).unwrap_or_default();
    if types.types.is_none()
        && let Some(why) = types.diagnostics.first()
    {
        return Err(why.clone());
    }
    Ok(crate::vftables_window::VtablesAnswer {
        base,
        end,
        module,
        rows,
        classes,
        diagnostics: types.diagnostics.clone(),
    })
}
