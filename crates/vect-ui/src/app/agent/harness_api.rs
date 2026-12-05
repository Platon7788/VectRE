//! Доступ без окна для `crate::harness`: ход `App` и пробы состояния.

use std::path::PathBuf;
use std::sync::Arc;

use vect_mcp::{AgentCmd, AgentReply, TabRef};

use super::App;
use crate::mcp_host::{Envelope, HostStatus};
use crate::settings::model::WritePolicy;
use crate::view::LoadState;
use crate::worker::Job;

/// Ход App без окна для [`crate::harness`]: те же шаги, что у свёрнутого
/// окна (`tick_background`), плюс «пользователь согласился на анализ».
#[cfg(any(test, feature = "test-harness"))]
impl App {
    pub(crate) fn harness_prepare(&mut self) {
        self.phase = super::Phase::Main;
        // Настройки хоста — сразу, как первый кадр окна.
        self.agent_tick();
    }

    /// `accept_offers` — «пользователь» соглашается на анализ каждой вкладки
    /// сам; без него вкладка ждёт решения (слота нет).
    pub(crate) fn harness_tick(&mut self, accept_offers: bool) {
        self.tick_background();
        if accept_offers && self.sample_offer.is_some() {
            self.dismiss_sample_offer(false);
        }
        // Ожидания открытий агента, созревшие этим тиком, — сразу.
        self.agent_tick();
    }

    /// Пользователь бросил файл в окно.
    pub(crate) fn harness_open(&mut self, path: PathBuf) {
        self.handle_dropped_path(path);
    }

    /// Вкладка файла `key` (канонический путь или путь вкладки).
    pub(crate) fn harness_tab(&self, key: &std::path::Path) -> Option<crate::harness::TabProbe> {
        let id =
            self.agent.tabs.iter().find(|(_, t)| t.key == key).map(|(&id, _)| id).or_else(
                || self.view.images().iter().find(|i| i.path == key).map(|i| i.image_id),
            )?;
        Some(crate::harness::TabProbe {
            image_id: id,
            slot: self.agent.tabs.contains_key(&id),
            ready: self.view.functions_final(id),
        })
    }

    /// MP-3: вкладка файла `key` в проекте `project` (`None` — без
    /// проекта): один файл бывает вкладкой нескольких проектов.
    pub(crate) fn harness_tab_in(
        &self,
        project: Option<&std::path::Path>,
        key: &std::path::Path,
    ) -> Option<crate::harness::TabProbe> {
        let mine = |id: u64| self.view.project_of_tab(id) == project;
        let id = self
            .agent
            .tabs
            .iter()
            .find(|(id, t)| t.key == key && mine(**id))
            .map(|(&id, _)| id)
            .or_else(|| {
                self.view
                    .images()
                    .iter()
                    .find(|i| i.path == key && mine(i.image_id))
                    .map(|i| i.image_id)
            })?;
        Some(crate::harness::TabProbe {
            image_id: id,
            slot: self.agent.tabs.contains_key(&id),
            ready: self.view.functions_final(id),
        })
    }

    /// Пользователь закрыл вкладку.
    pub(crate) fn harness_close(&mut self, image_id: u64) {
        self.close_sample_tab(image_id);
    }

    /// MP-1: проект открыт.
    pub(crate) fn harness_project_open(&self, project: &std::path::Path) -> bool {
        self.view.project_slot(project).is_some()
    }

    /// MP-1: пользователь закрыл проект в хабе.
    pub(crate) fn harness_close_project(&mut self, project: &std::path::Path) {
        self.close_project(project);
    }

    /// Пользователь открыл проект и в хабе — образ `sample` вкладкой.
    pub(crate) fn harness_open_project(&mut self, project: PathBuf, sample: u64) {
        self.pending_hub_sample = Some((project.clone(), sample));
        self.queue_open(project);
    }

    pub(crate) fn harness_open_project_sample(&mut self, image_id: u64) {
        self.open_project_sample(image_id);
    }

    /// Вкладки файла: сколько их в полосе (путь вкладки или канонический).
    pub(crate) fn harness_tab_count(&self, key: &std::path::Path) -> usize {
        self.view
            .images()
            .iter()
            .filter(|i| {
                i.path == key
                    || self.agent.tabs.get(&i.image_id).is_some_and(|t| t.key == key)
                    || vect_project::canonical_path(&i.path).is_ok_and(|c| c == key)
            })
            .count()
    }

    /// Имя строки Функций по VA (`None` — строки нет).
    pub(crate) fn harness_row_name(&self, image_id: u64, addr: u64) -> Option<String> {
        match self.view.functions_of(image_id)? {
            LoadState::Ready(rows) => rows.iter().find(|r| r.addr == addr).map(|r| r.name.clone()),
            _ => None,
        }
    }

    pub(crate) fn harness_names_version(&self, image_id: u64) -> u64 {
        self.view.names_version(image_id)
    }

    /// Overlay вкладки, опубликованный агенту (ключ — annotation key).
    pub(crate) fn harness_published_overlay(
        &self,
        image_id: u64,
    ) -> Option<std::collections::BTreeMap<u64, String>> {
        let h = self.agent.hosting.as_ref()?;
        h.bridge.ctx.overlay(image_id).map(|o| (*o).clone())
    }

    pub(crate) fn harness_comment(&self, image_id: u64, addr: u64) -> Option<String> {
        self.view.comment(image_id, addr).map(str::to_owned)
    }

    /// Пользователь переименовал функцию `addr` (F2).
    pub(crate) fn harness_user_rename(&mut self, image_id: u64, addr: u64, name: String) {
        let Some(base) = self.view.image_base(image_id) else { return };
        self.apply_rename(image_id, crate::view::rva_of(addr, base), name);
        // Как конец кадра окна.
        self.publish_agent_frame();
    }

    pub(crate) fn harness_has_unsaved(&self, image_id: u64) -> bool {
        self.has_unsaved(image_id)
    }

    /// Настройки → MCP: «Пауза записей агента».
    pub(crate) fn harness_agent_writes(&mut self, policy: WritePolicy) {
        self.settings.mcp.agent_writes = policy;
    }

    /// Инструменты записей, прошедших шлюз, по порядку.
    pub(crate) fn harness_gate_log(&self) -> Vec<&'static str> {
        self.agent.gate_log.clone()
    }

    /// Ctrl+R: перечитать overlay проекта с диска.
    pub(crate) fn harness_reload_project(&mut self) {
        if let Some(project) = self.view.active_project().map(PathBuf::from) {
            self.send_job(Job::ReloadProjectOverlay { project });
        }
    }

    /// Вкладка, как её адресует агент.
    pub(crate) fn harness_tab_ref(&self, image_id: u64) -> Option<TabRef> {
        let epoch = *self.image_epoch.get(&image_id)?;
        Some(TabRef { gui_id: image_id, epoch })
    }

    /// Команда агента мимо HTTP (как принятая UI-потоком).
    pub(crate) fn harness_inject(
        &mut self,
        cmd: AgentCmd,
    ) -> tokio::sync::oneshot::Receiver<AgentReply> {
        let (env, rx) = Envelope::for_test(cmd);
        self.agent_command(env);
        rx
    }

    /// Записи агента, ждущие подтверждения писателя.
    pub(crate) fn harness_pending_writes(&self) -> usize {
        self.agent.writes.len()
    }

    /// MG-6: записи журнала вызовов MCP, старые первыми.
    pub(crate) fn harness_mcp_journal(&self) -> Vec<Arc<vect_mcp::journal::CallRecord>> {
        self.agent.journal.snapshot().1
    }

    pub(crate) fn harness_select_tab(&mut self, image_id: u64) {
        self.activate_sample(image_id);
    }

    pub(crate) fn harness_current_tab(&self) -> Option<u64> {
        self.view.current_tab()
    }

    /// MG-5: тексты тостов на экране.
    pub(crate) fn harness_toasts(&mut self) -> Vec<String> {
        self.toasts.texts()
    }

    /// MG-5: флаг «внимание пользователя» — забрать, как хост окна.
    pub(crate) fn harness_take_attention(&mut self) -> bool {
        self.take_attention_request()
    }

    /// MG-5: пользователь щёлкнул строку листинга текущей вкладки.
    pub(crate) fn harness_click_listing(&mut self, addr: u64) {
        self.view.select_listing(addr);
        // MCP-1: свой клик человека снимает следование за агентом.
        self.human_navigated();
        self.publish_agent_frame();
    }

    /// MG-8: пользователь выбрал функцию `addr` вкладки `image_id` в
    /// Функциях — вкладка текущая, следующий тик просит полный снимок
    /// (листинг, C, граф, перекрёстки), как кадр окна. `false` — нет строки.
    pub(crate) fn harness_click_function(&mut self, image_id: u64, addr: u64) -> bool {
        let Some(base) = self.view.image_base(image_id) else { return false };
        self.activate_sample(image_id);
        self.view.select_function(crate::view::rva_of(addr, base))
    }

    /// MG-8: полный снимок функции пришёл (`Some(true)`) или отказал
    /// (`Some(false)`); `None` — ещё нет (или только light).
    pub(crate) fn harness_full_snapshot(&self, image_id: u64, addr: u64) -> Option<bool> {
        let base = self.view.image_base(image_id)?;
        match self.view.snapshot_of(image_id, crate::view::rva_of(addr, base))? {
            LoadState::Ready(s) if !s.light => Some(true),
            LoadState::Failed(_) => Some(false),
            _ => None,
        }
    }

    /// MCP-1: вид пользователя.
    pub(crate) fn harness_view_probe(&self) -> crate::harness::ViewProbe {
        let tab = self.view.current_tab();
        let t = tab.and_then(|id| self.tables.get(&id));
        crate::harness::ViewProbe {
            tab,
            function: self.view.current_row().map(|r| r.addr),
            pending_goto: t.and_then(|t| t.pending_goto),
            selection: self.view.highlighted_listing_addrs().to_vec(),
            scroll_milli: t.map_or(0, |t| (t.listing.scroll_row * 1000.0) as i64),
        }
    }

    pub(crate) fn harness_suggestions(&self) -> Vec<(String, u64, u64)> {
        self.agent.lane.suggestions.iter().map(|s| (s.origin.clone(), s.image_id, s.addr)).collect()
    }

    pub(crate) fn harness_follow(&mut self, origin: &str, yes: bool) {
        self.agent.lane.set_follow(origin, yes);
        self.publish_agent_frame();
    }

    pub(crate) fn harness_agent_badge(&self, image_id: u64) -> usize {
        self.agent.lane.badge(image_id)
    }

    pub(crate) fn harness_scroll_listing(&mut self, line: f64) {
        if let Some(id) = self.view.current_tab() {
            self.tables.entry(id).or_default().listing.scroll_row = line;
        }
    }

    /// MG-5: подсветка агента вкладки.
    pub(crate) fn harness_agent_highlight(&self, image_id: u64) -> Vec<u64> {
        self.view.agent_highlight(image_id).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }

    /// MG-5: намерение перехода листинга вкладки (исполнит кадр листинга).
    pub(crate) fn harness_pending_goto(&self, image_id: u64) -> Option<u64> {
        self.tables.get(&image_id)?.pending_goto
    }

    /// Окно строк вкладки: открыто ли, сколько строк, фильтр.
    pub(crate) fn harness_strings(&self, image_id: u64) -> Option<crate::harness::StringsProbe> {
        let win = &self.tables.get(&image_id)?.strings;
        let rows = match self.view.strings_of(image_id) {
            Some(crate::view::LoadState::Ready(rows)) => Some(rows.len()),
            _ => None,
        };
        Some(crate::harness::StringsProbe { open: win.open, rows, filter: win.filter.text.clone() })
    }

    pub(crate) fn harness_diagnostics(
        &self,
        image_id: u64,
    ) -> Option<crate::harness::DiagnosticsProbe> {
        self.view.current_tab()?;
        let open = self.tables.get(&image_id).is_some_and(|t| t.diagnostics.open);
        let groups = self.view.diagnostics_of(image_id).map(|r| match r {
            Ok(g) => Ok(g.iter().map(vect_db::DiagGroup::summary).collect()),
            Err(e) => Err(e.clone()),
        });
        Some(crate::harness::DiagnosticsProbe { open, groups })
    }

    pub(crate) fn harness_strings_filter(&mut self, image_id: u64, text: String) {
        self.tables.entry(image_id).or_default().strings.filter.text = text;
    }

    pub(crate) fn harness_settings(&mut self, f: impl FnOnce(&mut crate::settings::Settings)) {
        f(&mut self.settings);
        self.agent_tick();
    }

    pub(crate) fn harness_restart(&mut self) {
        self.agent.request_restart();
        self.agent_tick();
    }

    pub(crate) fn harness_host(&self) -> HostStatus {
        self.agent.status()
    }

    pub(crate) fn harness_token(&self) -> Option<String> {
        let m = &self.settings.mcp;
        (!m.gui_no_token && !m.gui_token.is_empty()).then(|| m.gui_token.clone())
    }
}
