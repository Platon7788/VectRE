//! Команды вида агента: переход, подсветка, фокус, сообщение.

use std::time::Instant;

use vect_mcp::{
    AgentReply, GuiFunction, HighlightMode, MAX_HIGHLIGHT, MESSAGE_INTERVAL, MessageLevel, TabRef,
};

use super::App;
use crate::i18n::Key;
use crate::mcp_host::Envelope;

impl App {
    /// Ответ команды вида — после публикации контекста этого тика.
    fn view_reply(&mut self, env: Envelope, reply: AgentReply) {
        self.agent.ready.push((env, reply));
    }

    /// `gui_goto` (спек MG §8.2): адрес уже проверен по образу стороной
    /// MCP. Функция — как у Ctrl+G (наибольшее начало не выше адреса), но
    /// только для адреса в исполняемой секции: у данных «функции до них» нет.
    /// Текущая вкладка (или `activate`) — переход сейчас; фоновая — намерение
    /// перехода её листинга, исполнится, когда пользователь её откроет.
    pub(super) fn agent_goto(&mut self, env: Envelope, tab: TabRef, addr: u64, activate: bool) {
        let (id, image) = match self.live_tab(tab) {
            Ok(t) => t,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let in_code = image.sections().iter().any(|s| s.executable && s.contains(addr));
        let row = in_code.then(|| self.view.row_containing(id, addr)).flatten();
        let function = row.map(|r| GuiFunction {
            addr: r.addr,
            name: r.name.clone(),
            display: r.shown(self.view.name_display()).to_owned(),
        });
        let rva = row.map(|r| r.rva);
        if activate && self.view.current_tab() != Some(id) {
            self.activate_sample(id);
        }
        if self.view.current_tab() == Some(id) {
            if let Some(rva) = rva {
                let _ = self.view.select_function(rva);
            }
            self.view.select_listing(addr);
            self.listing_goto(addr);
        } else {
            self.tables.entry(id).or_default().pending_goto = Some(addr);
        }
        self.view_reply(env, AgentReply::Went { function });
    }

    /// `gui_highlight` (спек MG §8.3): подсветка агента вкладки; больше
    /// [`MAX_HIGHLIGHT`] адресов — отказ, подсветка не тронута.
    pub(super) fn agent_highlight(
        &mut self,
        env: Envelope,
        tab: TabRef,
        addrs: &[u64],
        mode: HighlightMode,
    ) {
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let reply = match self.view.set_agent_highlight(id, addrs, mode, MAX_HIGHLIGHT) {
            Ok(count) => AgentReply::Highlighted { count },
            Err(would) => AgentReply::Refused(format!(
                "the tab would have {would} highlighted addresses, at most {MAX_HIGHLIGHT}: \
                 replace or clear first"
            )),
        };
        self.view_reply(env, reply);
    }

    /// `gui_focus` (спек MG §8.4): вкладка текущая; окно не выводится вперёд
    /// (кража фокуса), а просит внимания — хост окна мигает кнопкой в
    /// панели задач, если окно не в фокусе.
    pub(super) fn agent_focus(&mut self, env: Envelope, tab: TabRef) {
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let changed = self.view.current_tab() != Some(id);
        if changed {
            self.activate_sample(id);
        }
        self.agent.attention = true;
        self.view_reply(env, AgentReply::Done { changed, change: None });
    }

    /// `gui_message` (спек MG §8.5): тост «Агент: …» — простой текст (метка
    /// egui разметку не разбирает, ссылки не активны), текст уже проверен
    /// стороной MCP. Не чаще [`MESSAGE_INTERVAL`] на весь GUI.
    pub(super) fn agent_message(&mut self, env: Envelope, text: &str, level: MessageLevel) {
        let now = Instant::now();
        if let Some(last) = self.agent.last_message
            && let Some(left) = MESSAGE_INTERVAL.checked_sub(now.duration_since(last))
            && !left.is_zero()
        {
            let reply = AgentReply::Refused(format!(
                "rate limited: at most one gui_message per second, retry in {} ms",
                left.as_millis().max(1)
            ));
            return self.view_reply(env, reply);
        }
        self.agent.last_message = Some(now);
        let shown = self.locale().t(Key::McpAgentMessage).replace("{text}", text);
        match level {
            MessageLevel::Info => self.toasts.push_info(shown),
            MessageLevel::Warn => self.toasts.push_warn(shown),
        }
        self.view_reply(env, AgentReply::Done { changed: true, change: None });
    }

    /// Хост окна: `gui_focus` попросил внимания пользователя с прошлого
    /// вызова (флаг снимается).
    pub(crate) fn take_attention_request(&mut self) -> bool {
        std::mem::take(&mut self.agent.attention)
    }
}
