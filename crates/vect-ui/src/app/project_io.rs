//! Сохранение и перезагрузка проекта, наблюдатель, индекс функций, настройки.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use vect_project::{FunctionIndex, FunctionIndexRow};

use super::{App, SETTINGS_SAVE_DEBOUNCE};
use crate::i18n::Key;
use crate::listing_doc::ListingDoc;
use crate::settings;
use crate::view::{LoadState, is_scratch, slot_of};
use crate::worker::Job;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use crate::worker::Msg;

/// FIX-RN: почему индекс функций вкладки не уходит писателю.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexBlock {
    /// Проект не открыт.
    NoProject,
    /// Вкладка без проекта рядом с открытым проектом.
    Scratch,
    /// Список функций ещё строится.
    NotReady,
    /// Seed'ы пользователя не прочитаны из проекта.
    SeedsUnread,
    /// Нет отпечатка анализа этой сессии (факты, штамп).
    NoAnalysis,
}

impl App {
    /// UI-C-17 (аудит 2026-09-23): настройки меняются потоком (ползунок,
    /// ввод пути) — запись на диск отложена на [`SETTINGS_SAVE_DEBOUNCE`]
    /// после последней правки, а не на каждый кадр. Выход пишет сразу.
    pub(super) fn save_settings(&mut self) {
        self.settings_dirty_at.get_or_insert_with(Instant::now);
    }

    /// Записать настройки, если правка отлежалась (или `force`).
    pub(super) fn flush_settings(&mut self, force: bool) {
        let Some(at) = self.settings_dirty_at else {
            return;
        };
        if !force && at.elapsed() < SETTINGS_SAVE_DEBOUNCE {
            return;
        }
        self.settings_dirty_at = None;
        if !self.persist_settings {
            return;
        }
        if let Err(e) = settings::store::save(&self.settings) {
            tracing::warn!("failed to save VectRE.app: {e}");
        }
        if !cfg!(test) {
            // APPDIR: хранилища в прежнем каталоге сами не переезжают —
            // сказать, если они там есть.
            let old = vect_perf::locations::samples_dir().map(|l| l.path);
            match self.settings.publish_shared_locations() {
                Ok(()) => {
                    if let Some(old) = old {
                        let new = self.settings.resolved_samples_dir();
                        self.warn_stores_left_behind(&old, &new);
                    }
                }
                Err(e) => tracing::warn!("failed to save locations.txt: {e}"),
            }
        }
    }

    /// Explicit "Save now" — write the current tab's function index to the
    /// open project. Comments and renames already persist through the
    /// journal as the operator makes them; this call is for the function
    /// index, which normally lands only when an autoanalyze pass finishes.
    /// FIX-RN: every outcome is a toast with its reason — no tab, no
    /// project, a tab outside the project, the list still loading, seeds
    /// unread, no analysis stamp — and success says what was written
    /// (`Msg::FunctionIndexSaved`). This is the button an operator hits when
    /// they are worried something did not save.
    pub(super) fn save_now(&mut self) {
        let loc = self.locale();
        let Some(id) = self.view.current_tab() else {
            self.toasts.push_info(loc.t(Key::SaveNoTab));
            return;
        };
        // UI-C-10: «сохранено» — по ответу писателя, не по нажатию.
        match self.function_index_job(id) {
            Ok(job) => {
                self.send_job(job);
                self.save_now_pending.insert(id);
            }
            Err(block) => {
                let name = self.tab_file_name(id);
                let text = match block {
                    IndexBlock::NoProject => loc.t(Key::SaveNoProject).to_owned(),
                    IndexBlock::Scratch => loc
                        .t(Key::SaveScratchTab)
                        .replace("{name}", &name)
                        .replace("{project}", &self.project_file_name(None)),
                    IndexBlock::NotReady => loc.t(Key::SaveNotReady).to_owned(),
                    IndexBlock::SeedsUnread => {
                        loc.t(Key::IndexNotSaved).replace("{err}", loc.t(Key::SaveBlockedSeeds))
                    }
                    IndexBlock::NoAnalysis => loc.t(Key::SaveNoAnalysis).replace("{name}", &name),
                };
                self.toasts.push_warn(text);
            }
        }
    }

    /// Имя файла образа вкладки (для текстов тостов).
    pub(super) fn tab_file_name(&self, image_id: u64) -> String {
        self.view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .and_then(|i| i.path.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Имя файла проекта вкладки `image_id` (`None` — активного) для
    /// текстов тостов.
    pub(super) fn project_file_name(&self, image_id: Option<u64>) -> String {
        let project = match image_id {
            Some(id) => self.view.project_of_tab(id),
            None => self.view.active_project(),
        };
        project
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Trigger a background reload of the project overlay (names +
    /// comments). Cheap: two redb reads on the worker thread; the UI
    /// applies the result in [`Msg::ProjectOverlayReloaded`] without
    /// touching open tabs or snapshots.
    pub(super) fn reload_project_overlay(&mut self) {
        let loc = self.locale();
        let Some(path) = self.view.active_project().map(Path::to_path_buf) else {
            self.toasts.push_warn(loc.t(Key::ReloadNoProject));
            return;
        };
        self.manual_reload = Some(path.clone());
        self.send_job(Job::ReloadProjectOverlay { project: path });
    }

    /// Live-watcher `.vectre` файла: заводит `ProjectWatcher` и
    /// подключает его debounced-callback к воркеру. Callback шлёт
    /// `Job::ReloadProjectOverlay` из notify-потока — тем же путём,
    /// что и Ctrl+R / кнопка «reload»; UI-thread не трогается.
    ///
    /// Отказ `notify::start` (WSL без inotify, права fs, «не тот»
    /// backend) — молчаливый: записи в `project_watchers` не будет,
    /// user всё ещё может нажать Ctrl+R. Ошибка идёт в `tracing::warn!`
    /// — не toast: watcher — фонa, а не действие пользователя.
    pub(super) fn spawn_project_watcher(&mut self, path: PathBuf) {
        let sender = self.worker.sender();
        let watch_path = path.clone();
        // Клонируем path в замыкание — при каждом debounced-callback
        // отправляем свежую копию (Job::ReloadProjectOverlay владеет
        // PathBuf). `move ||` держит sender + path Arc-подобно
        // (WorkerSender это Clone-обёртка над Arc<JobInbox>).
        //
        // UI-C-9: событие о файле, который ровно такой, каким его оставил
        // наш писатель, — эхо собственной записи: перечитывать нечего.
        let on_change = move || {
            if sender.is_own_echo(&watch_path) {
                tracing::debug!(path = %watch_path.display(), "own write echo — no reload");
                return;
            }
            sender.send(Job::ReloadProjectOverlay { project: watch_path.clone() });
        };
        match crate::watcher::ProjectWatcher::start(path.clone(), on_change) {
            Ok(w) => {
                tracing::debug!(path = %path.display(), "project file watcher armed");
                self.project_watchers.insert(path, w);
            }
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    %err,
                    "project file watcher unavailable — Ctrl+R reload still works"
                );
            }
        }
    }

    /// Поставить индекс функций образа в очередь писателя проекта.
    /// `false` — сохранять нечего или нельзя (причина —
    /// [`Self::function_index_job`]). UI-C-10: вкладка остаётся «грязной»
    /// до `Ok` писателя; ошибка оставляет её грязной и тостится.
    pub(super) fn persist_function_index(&mut self, image_id: u64) -> bool {
        match self.function_index_job(image_id) {
            Ok(job) => {
                self.send_job(job);
                true
            }
            Err(IndexBlock::SeedsUnread) => {
                tracing::warn!(image_id, "function index not saved: user seeds were not read");
                false
            }
            Err(_) => false,
        }
    }

    /// Задание писателю с индексом функций образа или почему его нет.
    fn function_index_job(&self, image_id: u64) -> Result<Job, IndexBlock> {
        if is_scratch(image_id) {
            return Err(if self.view.projects().is_empty() {
                IndexBlock::NoProject
            } else {
                IndexBlock::Scratch
            });
        }
        // MP-1: индекс — в проект самой вкладки.
        let project =
            self.view.project_of_tab(image_id).ok_or(IndexBlock::NoProject)?.to_path_buf();
        if self.index_incomplete.contains(&image_id) {
            return Err(IndexBlock::SeedsUnread);
        }
        if !self.view.functions_final(image_id) {
            return Err(IndexBlock::NotReady);
        }
        let Some(LoadState::Ready(rows)) = self.view.functions_of(image_id) else {
            return Err(IndexBlock::NotReady);
        };
        let img = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .ok_or(IndexBlock::NotReady)?;
        let entry = self.view.entry_of(image_id);
        // P7.4: без отпечатка фактов (слот не открывался в этой сессии)
        // индекс не сохраняем — прочитать его всё равно было бы нечем сверить.
        let facts = self
            .index_facts
            .get(&image_id)
            .filter(|f| !f.is_empty())
            .cloned()
            .ok_or(IndexBlock::NoAnalysis)?;
        // RV-D 16: штамп — с момента анализа; без него индекс не сохраняем
        // (сохранённый с отпечатком «сейчас» мог бы описывать другой файл).
        let mut source =
            self.index_sources.get(&image_id).cloned().ok_or(IndexBlock::NoAnalysis)?;
        // Хеш образа сверен с записью проекта при том же размере/mtime, что
        // и при анализе: байты анализа — те, что в записи.
        if self.verified_files.get(&image_id) == Some(&source.file()) {
            source = source.with_content(img.sha256);
        }
        let index = FunctionIndex {
            facts,
            bits: img.bits,
            base: img.base,
            entry,
            rows: rows
                .iter()
                .map(|r| FunctionIndexRow { rva: r.rva, addr: r.addr, name: r.name.clone() })
                .collect(),
        };
        Ok(Job::PersistFunctionIndex { project, image_id, index, source })
    }

    pub(super) fn maybe_autosave_after_autoanalyze(&mut self, image_id: u64) {
        let Some(state) = self.autoanalyze.get_mut(&image_id) else {
            return;
        };
        if !state.autosave || !state.queue.is_empty() {
            return;
        }
        state.autosave = false;
        if self.settings.application.autosave_functions_after_autoanalyze {
            let _ = self.persist_function_index(image_id);
        }
    }

    /// MG-1 (спек MG §6.4): seed'ы «Сделать функцией», перечитанные с диска
    /// после внешнего писателя. Свои неподтверждённые накладываются сверху
    /// (reload мог прочитать файл до их записи). У образа, чьё множество
    /// сменилось: новые seed'ы открытой вкладки — строками сразу
    /// (`add_user_function_row`, как у «Сделать функцией»), всё множество —
    /// живому слоту (`Job::ApplySeeds`); снятые seed'ы снимает разница
    /// списка (`Msg::FunctionsDelta`), а не App: функция снятого seed'а
    /// может остаться найденной обходом (её вызывает другая).
    ///
    /// MP-1: снимок — одного проекта (слот `slot`, ключи — id его вкладок):
    /// seed'ы других проектов он не трогает.
    pub(super) fn apply_seeds_reload(
        &mut self,
        slot: u32,
        user_functions: BTreeMap<u64, Vec<u64>>,
    ) {
        let mine = |id: u64| slot_of(id) == Some(slot);
        let mut disk = seeds_by_image(user_functions);
        disk.retain(|&id, _| mine(id));
        for u in self.unacked_seeds.iter().filter(|u| mine(u.image_id)) {
            disk.entry(u.image_id).or_default().insert(u.rva);
        }
        let mut images: BTreeSet<u64> = disk.keys().copied().collect();
        images.extend(self.project_seeds.keys().copied().filter(|&id| mine(id)));
        for image_id in images {
            let now = disk.remove(&image_id).unwrap_or_default();
            let before = self.project_seeds.get(&image_id).cloned().unwrap_or_default();
            if now == before {
                continue;
            }
            let added: Vec<u64> = now.difference(&before).copied().collect();
            if now.is_empty() {
                self.project_seeds.remove(&image_id);
            } else {
                self.project_seeds.insert(image_id, now);
            }
            if !self.tab_open(image_id) {
                continue;
            }
            if let Some(base) = self.view.image_base(image_id) {
                for rva in added {
                    let addr = crate::view::va_of(rva, base);
                    if self.view.add_user_function_row(image_id, addr) {
                        self.names_changed(image_id);
                        self.refresh_chunk(image_id, ListingDoc::chunk_key(addr));
                    }
                }
            }
            self.push_seeds(image_id);
        }
    }

    /// MG-1: всё множество seed'ов образа проекта ([`Self::project_seeds`])
    /// — живому слоту его вкладки (`Job::ApplySeeds`, барьер записи пула).
    /// Scratch-вкладка и закрытая — ничего: у первой seed'ов нет, вторая
    /// прочитает их из `.vectre` при открытии.
    pub(super) fn push_seeds(&mut self, image_id: u64) -> Option<u64> {
        if self.annotation_project(image_id).is_none() || !self.tab_open(image_id) {
            return None;
        }
        let seeds: Arc<[u64]> = self
            .project_seeds
            .get(&image_id)
            .map_or_else(|| Arc::from(Vec::new()), |s| s.iter().copied().collect());
        self.seed_rev += 1;
        let rev = self.seed_rev;
        self.send_job(Job::ApplySeeds { image_id, rev, seeds });
        Some(rev)
    }

    /// UI-V-2 / UI-C-9 (аудит 2026-09-23): применить overlay и комментарии,
    /// перечитанные с диска (внешний писатель — MCP). Имена — в строки
    /// Функций, комментарии открытых вкладок — сразу по VA; правки
    /// пользователя, ещё не подтверждённые писателем, накладываются сверху.
    /// У изменившихся образов листинг, перекрёстки, граф и кэш имён
    /// пересобираются, full-снимки их функций запрашиваются заново. Тост —
    /// только если что-то изменилось (или reload просил пользователь).
    ///
    /// MP-1: снимок — проекта `path` (ключи — id вкладок его слота); имена и
    /// комментарии других проектов не трогаются.
    pub(super) fn apply_project_reload(
        &mut self,
        path: &Path,
        mut overlay: BTreeMap<(u64, u64), String>,
        mut comments: BTreeMap<(u64, u64), String>,
    ) {
        let Some(slot) = self.view.project_slot(path) else {
            return;
        };
        let mine = |id: u64| slot_of(id) == Some(slot);
        // F27: неподтверждённое снятие имени — «overlay нет», не overlay `""`
        // (строка показала бы пустое имя до следующего reload).
        for u in self.unacked_renames.iter().filter(|u| mine(u.image_id)) {
            if u.text.trim().is_empty() {
                overlay.remove(&(u.image_id, u.rva));
            } else {
                overlay.insert((u.image_id, u.rva), u.text.clone());
            }
        }
        for u in self.unacked_comments.iter().filter(|u| mine(u.image_id)) {
            if u.text.trim().is_empty() {
                comments.remove(&(u.image_id, u.rva));
            } else {
                comments.insert((u.image_id, u.rva), u.text.clone());
            }
        }
        let mut changed = self.view.replace_overlay(slot, overlay);
        changed.extend(self.view.replace_comments(slot, comments));
        // RV-H H3 (17): только изменившиеся образы. Прежде reload
        // (любой — watcher на каждую запись MCP) поднимал версии строк всех
        // вкладок и перезапускал все поиски: таблицы Функций
        // пересортировывались, а с версией имён ещё и текущий C
        // перепечатывался бы без причины. Снимки, поиск и граф сами
        // ключуются версией имён, которую подняли `replace_*`.
        for &image_id in &changed {
            self.names_changed(image_id);
        }
        let manual =
            self.manual_reload.as_deref().is_some_and(|p| crate::project_hub::same_path(p, path));
        if manual {
            self.manual_reload = None;
        }
        if !changed.is_empty() || manual {
            let loc = self.locale();
            self.toasts.push_info(loc.t(Key::ReloadDone));
        }
    }
}

/// Seed'ы проекта (`image_id → ключи`, как их отдаёт `Project::user_functions`)
/// множествами — сравнение reload'а и множество живого слота (MG-1).
pub(super) fn seeds_by_image(
    user_functions: BTreeMap<u64, Vec<u64>>,
) -> BTreeMap<u64, BTreeSet<u64>> {
    user_functions
        .into_iter()
        .filter(|(_, rvas)| !rvas.is_empty())
        .map(|(id, rvas)| (id, rvas.into_iter().collect()))
        .collect()
}

pub(super) fn sidecar_pdb_path(image: &Path) -> Option<PathBuf> {
    let pdb = image.with_extension("pdb");
    pdb.is_file().then_some(pdb)
}
