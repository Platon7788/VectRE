//! Запросы рабочему потоку: отправка, эпохи, недостающие данные, каталоги, поиск.

use std::time::Instant;

use super::messages::job_image;
use super::project_io::sidecar_pdb_path;
use super::{App, PerfSession};
use crate::analysis::AnalysisState;
use crate::i18n::Key;
use crate::view::LoadState;
use crate::worker::Job;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::Unacked;

impl App {
    /// Открытие файла / проекта, смена имён: задания в полёте отменены, их
    /// ответы устарели, а тот же запрос уйдёт заново.
    pub(super) fn invalidate_search(&mut self) {
        self.search_state.invalidate();
    }

    pub(super) fn request_missing(&mut self) {
        let ids: Vec<u64> = self.view.images().iter().map(|img| img.image_id).collect();
        for id in ids {
            if self.hold_functions_load {
                break;
            }
            if !self.analysis_unlocked.contains(&id) {
                continue;
            }
            if !self.view.needs_functions_load(id) {
                continue;
            }
            let Some(img) = self.view.images().iter().find(|i| i.image_id == id) else {
                continue;
            };
            let overlay = self.view.overlay_of_image(id);
            let path = img.path.clone();
            let pdb = sidecar_pdb_path(&img.path);
            // MP-1: индекс и seed'ы — из проекта самой вкладки; SCR-2: у
            // вкладки без проекта — из её хранилища образца, если оно есть.
            let project = self.readable_knowledge_file(id);
            let sha = vect_perf::sha_prefix(&img.sha256);
            // CAS-1: тождество образца — ключ эпохи кэша анализа.
            let identity = img.sha256.iter().any(|&b| b != 0).then_some(img.sha256);
            self.perf_sessions.entry(id).or_insert_with(|| PerfSession {
                image: img.name.clone(),
                sha: sha.clone(),
                started: Instant::now(),
                stats: vect_perf::SessionStats::default(),
                peak: None,
            });
            self.view.set_functions_loading(id);
            self.send_job(Job::LoadFunctions {
                image_id: id,
                path,
                pdb,
                overlay,
                project,
                sha,
                identity,
            });
        }
        if let Some((image_id, addr, rva)) = self.view.needs_snapshot() {
            // Keep a displayable (light) listing on screen while the full
            // decompile runs — wiping to Loading made map clicks feel like hangs.
            if self.view.has_displayable_snapshot(image_id, rva) {
                self.view.mark_full_upgrade_pending(image_id, rva);
            } else {
                self.view.set_snapshot_loading(image_id, rva);
            }
            let names = self.names_arc(image_id);
            let (prev_addr, next_addr) = self.view.neighbor_function_addrs();
            self.snapshot_gen = self.snapshot_gen.saturating_add(1);
            let generation = self.snapshot_gen;
            let open_gen = self.image_open_gen.get(&image_id).copied().unwrap_or(0);
            let names_version = self.view.names_version(image_id);
            self.send_job(Job::Snapshot {
                image_id,
                addr,
                rva,
                names,
                display: self.view.name_display(),
                frame_names: self.view.listing_look().frame_names,
                prev_addr,
                next_addr,
                light: false,
                background: false,
                generation,
                open_gen,
                names_version,
            });
        } else {
            self.kick_autoanalyze();
        }
        self.request_search();
        self.request_catalog();
    }

    fn catalog_wanted(&self) -> bool {
        self.imports_open || self.exports_open || self.types_open
    }

    fn request_catalog(&mut self) {
        if !self.catalog_wanted() {
            return;
        }
        let Some(id) = self.view.current_tab() else {
            return;
        };
        if !self.analysis_unlocked.contains(&id) {
            return;
        }
        if !self.view.needs_catalog_load(id) {
            return;
        }
        let Some(img) = self.view.images().iter().find(|i| i.image_id == id) else {
            return;
        };
        let path = img.path.clone();
        let pdb = sidecar_pdb_path(&img.path);
        self.view.set_catalog_loading(id);
        self.send_job(Job::LoadCatalog { image_id: id, path, pdb });
    }

    /// Progress state of one image (functions discovery, autoanalyze, search).
    pub(super) fn image_state_mut(&mut self, image_id: u64) -> &mut AnalysisState {
        self.image_analysis.entry(image_id).or_default()
    }

    /// Where a worker task reports: global for open / probe, per image otherwise.
    pub(super) fn analysis_for(
        &mut self,
        task: crate::analysis::AnalysisTask,
    ) -> &mut AnalysisState {
        match task.image_id() {
            None => &mut self.analysis,
            Some(image_id) => self.image_state_mut(image_id),
        }
    }

    /// Эпоха вкладки `image_id` (см. поле `image_epoch`): выдаётся при
    /// первом обращении и живёт до [`Self::forget_image`].
    pub(super) fn epoch_of(&mut self, image_id: u64) -> u64 {
        if let Some(&epoch) = self.image_epoch.get(&image_id) {
            return epoch;
        }
        self.next_epoch += 1;
        self.image_epoch.insert(image_id, self.next_epoch);
        self.next_epoch
    }

    /// Послать задание воркеру: задание образа — с эпохой его вкладки,
    /// остальное (проект, открытие файла) — без эпохи.
    pub(crate) fn send_job(&mut self, job: Job) {
        let epoch = job_image(&job).map_or(0, |id| self.epoch_of(id));
        self.worker.send_tagged(epoch, job);
    }

    /// Номер следующей правки для писателя (см. [`Unacked::ticket`]).
    pub(crate) fn next_ticket(&mut self) -> u64 {
        self.next_ticket += 1;
        self.next_ticket
    }

    /// Поиск закончился: гасить полосу образа только если она была про поиск.
    pub(super) fn finish_if_search(&mut self, image_id: u64) {
        if matches!(
            self.image_analysis.get(&image_id).and_then(|s| s.current.as_ref()).map(|c| c.task),
            Some(crate::analysis::AnalysisTask::Search { .. })
        ) {
            self.image_state_mut(image_id).finish();
        }
    }

    /// Поиск по полям окна для текущей вкладки, если его ключ (режим,
    /// строка, функция, флаги) сменился: выбор другой функции при `insn` или
    /// «только в текущей функции» ищет заново сам.
    pub(super) fn request_search(&mut self) {
        self.run_search(false);
    }

    /// `force` — «Искать» / Enter: повторить и тот же запрос. Прежний поиск
    /// образа отменяется ([`crate::search_window::SearchState::plan`]).
    pub(super) fn run_search(&mut self, force: bool) {
        use crate::search_window::Plan;
        let Some(image_id) = self.view.current_tab() else {
            return;
        };
        if !matches!(self.view.functions_of(image_id), Some(LoadState::Ready(_))) {
            return;
        }
        let current = self.view.current_row().map(|r| r.addr);
        let names = self.view.names_version(image_id);
        match self.search_state.plan(image_id, current, names, force) {
            Plan::Keep | Plan::Cleared => {}
            Plan::NoFunction => {
                let msg = self.locale().t(Key::SearchNoFunction);
                if let Some(entry) = self.search_state.images.get_mut(&image_id) {
                    entry.state = Some(LoadState::Failed(msg.to_owned()));
                }
            }
            Plan::Send { seq, key, options } => {
                let overlay = self.view.overlay_of_image(image_id);
                let names = self.names_arc(image_id);
                self.send_job(Job::Search {
                    image_id,
                    seq,
                    mode: key.mode,
                    query: key.query,
                    addr: key.addr,
                    options,
                    overlay,
                    names,
                });
            }
        }
    }
}
