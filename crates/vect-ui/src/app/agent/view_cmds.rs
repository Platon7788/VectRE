//! Команды вида агента: переход, подсветка, фокус, сообщение — под моделью
//! внимания (MCP-1, `lane`): вид человека двигает только следующий агент.

use std::time::Instant;

use vect_mcp::{
    AgentReply, Delivered, GuiFunction, HighlightMode, MAX_HIGHLIGHT, MESSAGE_INTERVAL,
    MessageLevel, TabRef,
};
use vect_project::origin::label;

use super::App;
use super::lane::Suggestion;
use crate::i18n::Key;
use crate::mcp_host::Envelope;

impl App {
    /// Ответ команды вида — после публикации контекста этого тика.
    fn view_reply(&mut self, env: Envelope, reply: AgentReply) {
        self.agent.ready.push((env, reply));
    }

    /// `gui_goto` (спек MG §8.2; MCP-1 — модель внимания): адрес уже
    /// проверен по образу стороной MCP. Функция — как у Ctrl+G (наибольшее
    /// начало не выше адреса), но только для адреса в исполняемой секции.
    /// Пользователь следует за агентом — переход (текущая вкладка или
    /// `activate` — сейчас, фоновая — намерение перехода её листинга);
    /// иначе — предложение: метка, бейдж, тост «Перейти / Следовать».
    pub(super) fn agent_goto(
        &mut self,
        env: Envelope,
        tab: TabRef,
        addr: u64,
        activate: bool,
        origin: &str,
    ) {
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
        let following = self.agent.lane.follows(origin);
        if !following {
            let label =
                function.as_ref().map_or_else(|| format!("{addr:#x}"), |f| f.display.clone());
            let s = Suggestion { origin: origin.to_owned(), image_id: id, addr, label };
            self.agent.lane.suggest(s, Instant::now());
            (self.agent.wake)();
            let reply = AgentReply::Went { function, delivered: Delivered::Suggested, following };
            return self.view_reply(env, reply);
        }
        let rva = row.map(|r| r.rva);
        self.move_view_for_agent(id, addr, rva, activate);
        let reply = AgentReply::Went { function, delivered: Delivered::Moved, following };
        self.view_reply(env, reply);
    }

    /// Перейти по просьбе агента, за которым следуют (или по кнопке
    /// «Перейти» предложения): переход виджета в следующем кадре — не
    /// переход человека (`lane.agent_moved`).
    pub(in crate::app) fn move_view_for_agent(
        &mut self,
        id: u64,
        addr: u64,
        rva: Option<u64>,
        activate: bool,
    ) {
        if activate && self.view.current_tab() != Some(id) {
            self.activate_sample(id);
        }
        self.agent.lane.agent_moved.insert(id);
        if self.view.current_tab() == Some(id) {
            if let Some(rva) = rva {
                let _ = self.view.select_function(rva);
            }
            self.view.select_listing(addr);
            self.tables.entry(id).or_default().pending_goto = Some(addr);
        } else {
            self.tables.entry(id).or_default().pending_goto = Some(addr);
        }
    }

    /// Кнопка «Перейти» предложения: человек сам туда идёт.
    pub(crate) fn accept_suggestion(&mut self, origin: &str, image_id: u64) {
        let Some(s) = self
            .agent
            .lane
            .suggestions
            .iter()
            .find(|s| s.origin == origin && s.image_id == image_id)
            .cloned()
        else {
            return;
        };
        self.agent.lane.drop_suggestion(origin, image_id);
        if self.view.current_tab() != Some(image_id) {
            self.activate_sample(image_id);
        }
        if let Some(rva) = self.view.function_row_for_addr(s.addr).map(|r| r.rva) {
            let _ = self.view.select_function(rva);
        }
        self.view.select_listing(s.addr);
        self.listing_goto(s.addr);
    }

    /// Кнопка «Следовать»: дальше переходы агента двигают вид; и сейчас —
    /// к его предложению.
    pub(crate) fn follow_agent(&mut self, origin: &str, image_id: u64) {
        self.accept_suggestion(origin, image_id);
        self.agent.lane.set_follow(origin, true);
    }

    /// Собственный переход человека: следование снято (человек сильнее).
    pub(crate) fn human_navigated(&mut self) {
        if !self.agent.lane.following.is_empty() {
            self.agent.lane.human_moved();
        }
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

    /// `gui_focus` (спек MG §8.4; MCP-1): бейдж вкладки и просьба внимания
    /// окну (хост окна мигает кнопкой в панели задач, вперёд не выводит);
    /// вкладку делает текущей только у следующего за агентом.
    pub(super) fn agent_focus(&mut self, env: Envelope, tab: TabRef, origin: &str) {
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let following = self.agent.lane.follows(origin);
        let changed = following && self.view.current_tab() != Some(id);
        if changed {
            self.activate_sample(id);
        } else if self.view.current_tab() != Some(id) {
            self.agent.lane.called.insert(id);
        }
        self.agent.attention = true;
        self.view_reply(env, AgentReply::Done { changed, change: None });
    }

    /// `gui_message` (спек MG §8.5): тост «Агент <имя>: …» — простой текст
    /// (метка egui разметку не разбирает, ссылки не активны), текст уже
    /// проверен стороной MCP. Не чаще [`MESSAGE_INTERVAL`] на весь GUI.
    pub(super) fn agent_message(
        &mut self,
        env: Envelope,
        text: &str,
        level: MessageLevel,
        origin: &str,
    ) {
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
        let shown = self
            .locale()
            .t(Key::McpAgentMessage)
            .replace("{agent}", label(origin))
            .replace("{text}", text);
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
