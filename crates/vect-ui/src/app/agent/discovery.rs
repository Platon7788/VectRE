//! Файл обнаружения GUI (MCP-1, `vect_mcp::discovery`) и события кольца о
//! вкладках и анализе.
//!
//! GUI пишет `gui-host.json`, пока работает: при старте — «хост выключен»,
//! при запуске хоста — порт и ключ моста, при остановке — снова
//! «выключен»; на выходе удаляет. Второе окно (`--new-instance`) запись
//! первого не трогает: запись живого другого процесса — его.

use std::path::PathBuf;

use vect_mcp::changes::ChangeKind;
use vect_mcp::discovery::{self, GuiHost};
use vect_project::origin::HUMAN;

use super::App;
use crate::mcp_host::HostStatus;

impl App {
    /// Окно GUI запущено (не харнесс): файл обнаружения и файл ключей
    /// агентов — в каталоге приложения пользователя; запись «хост
    /// выключен» сразу.
    pub(crate) fn announce_gui(&mut self) {
        self.announce_gui_in(
            vect_mcp::discovery::default_path(),
            vect_mcp::credentials::default_path(),
        );
    }

    /// То же с явными путями (харнесс — свой каталог).
    pub(crate) fn announce_gui_in(
        &mut self,
        discovery: Option<PathBuf>,
        credentials: Option<PathBuf>,
    ) {
        self.agent.discovery = discovery;
        self.agent.credentials = credentials;
        self.agent.announced = None;
        let status = self.agent.status();
        self.announce_host(&status);
    }

    /// Состояние хоста → файл обнаружения (только при смене).
    pub(super) fn announce_host(&mut self, status: &HostStatus) {
        let Some(path) = self.agent.discovery.clone() else { return };
        let port = match status {
            HostStatus::Running { addr } => Some(addr.port()),
            _ => None,
        };
        if self.agent.announced == Some(port) {
            return;
        }
        // Запись другого живого GUI (первое окно) — не наша.
        if let Some(other) = discovery::read_live(&path)
            && other.pid != std::process::id()
        {
            self.agent.announced = Some(port);
            return;
        }
        let build = vect_perf::build_info();
        let version = format!("{} ({})", build.version, build.commit);
        let host = port.zip(self.agent.bridge_key.clone());
        match discovery::write(&path, &GuiHost::this_process(&version, host)) {
            Ok(()) => self.agent.announced = Some(port),
            Err(e) => {
                tracing::warn!(path = %path.display(), %e, "gui-host.json not written");
                self.agent.announced = Some(port);
            }
        }
    }

    /// Слот вкладки открыт — событие кольца «вкладка открыта».
    pub(super) fn note_tab_opened(&mut self, image_id: u64) {
        let key = self.agent_key_of(image_id);
        self.agent.changes.push(ChangeKind::TabOpen, key, None, None, None, HUMAN);
    }

    /// Анализ вкладки дошёл до конца (список функций окончательный) —
    /// событие кольца, раз на вкладку.
    pub(super) fn note_analysis_done(&mut self) {
        let done: Vec<u64> = self
            .agent
            .tabs
            .keys()
            .copied()
            .filter(|id| !self.agent.analysed.contains(id) && self.view.functions_final(*id))
            .collect();
        for id in done {
            self.agent.analysed.insert(id);
            let key = self.agent_key_of(id);
            let n = match self.view.functions_of(id) {
                Some(crate::view::LoadState::Ready(rows)) => rows.len(),
                _ => 0,
            };
            let text = format!("{n} functions");
            self.agent.changes.push(ChangeKind::Analysis, key, None, None, Some(text), HUMAN);
        }
    }
}
