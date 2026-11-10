//! Полоса агента (MCP-1, дизайн 2026-10-05 §4.4, модель внимания A): вид
//! человека — активную вкладку, прокрутку, выделение, фокус — меняет только
//! человек или агент, за которым он явно «следует».
//!
//! - `gui_goto` — **предложение**: метка агента у строки листинга, бейдж
//!   вкладки, тост «Агент X предлагает: … «Перейти» / «Следовать»» (не чаще
//!   [`TOAST_EVERY`] на агента); одно предложение на агента и вкладку —
//!   новое заменяет прежнее. Следует — вид двигается, как прежде.
//! - «Следовать» — переключатель на агента (тост, панель агентов в
//!   статус-строке); любой собственный переход человека (клик, клавиша
//!   навигации, вкладка, Функции) снимает его — человек сильнее.
//! - `gui_focus` — бейдж вкладки и мигание окна; вкладку переключает только
//!   у следующего.
//! - Записи агента ложатся на месте: листинг держит якорь верхней строки
//!   (виджет переносит его через смену версии документа); изменённая строка
//!   мигает [`FLASH`] цветом агента, подсказка строки — кто, когда, что было;
//!   изменения вне видимой области — счётчик на бейдже вкладки.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};

use egui::Color32;

/// Тост одного агента — не чаще этого.
pub(crate) const TOAST_EVERY: Duration = Duration::from_secs(5);
/// Тост живёт столько секунд видимости (срок ведёт `egui-toast`, пауза
/// под курсором).
pub(crate) const TOAST_SECS: f32 = 8.0;
/// Изменённая агентом строка мигает столько.
pub(crate) const FLASH: Duration = Duration::from_millis(1500);
/// Последних изменений на вкладку помнится не больше (подсказки строк).
pub(crate) const RECENT_PER_TAB: usize = 256;

/// Предложение агента.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Suggestion {
    pub(crate) origin: String,
    pub(crate) image_id: u64,
    pub(crate) addr: u64,
    /// Функция адреса (как её видит пользователь) или адрес.
    pub(crate) label: String,
}

/// Тост предложения с кнопками (рисует и снимает по сроку `egui-toast`,
/// [`super::lane_toasts`]).
#[derive(Debug, Clone)]
pub(crate) struct AgentToast {
    pub(crate) suggestion: Suggestion,
    /// Номер показа: новый — срок тоста заново; правка тоста на экране
    /// (предложение сменилось между показами) номер не меняет.
    pub(crate) serial: u64,
}

/// Изменение агента в строке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecentChange {
    pub(crate) origin: String,
    pub(crate) at: Instant,
    pub(crate) wall: SystemTime,
    /// `renamed` / `commented` / `made a function`.
    pub(crate) what: &'static str,
    /// Было (пусто — не было).
    pub(crate) was: String,
}

/// Полоса агента (см. модуль).
#[derive(Debug, Default)]
pub(crate) struct AgentLane {
    /// Агенты, за которыми пользователь следует (`agent:<имя>`).
    pub(crate) following: Vec<String>,
    pub(crate) suggestions: Vec<Suggestion>,
    pub(crate) toasts: Vec<AgentToast>,
    last_toast: HashMap<String, Instant>,
    /// Последний выданный [`AgentToast::serial`].
    toast_serial: u64,
    /// Последние изменения агентов: вкладка → адрес → изменение.
    pub(crate) recent: HashMap<u64, BTreeMap<u64, RecentChange>>,
    /// Версия подсказок; мигание и предложения её не меняют.
    pub(crate) hints_version: u64,
    /// Изменения агентов, которых пользователь ещё не видел: вкладка → адреса.
    pub(crate) unseen: HashMap<u64, HashSet<u64>>,
    /// Вкладки, к которым агент позвал (`gui_focus`), пока пользователь не
    /// открыл их.
    pub(crate) called: HashSet<u64>,
    /// Вкладки, чей листинг двинул агент (за ним следуют): переход виджета
    /// в следующем кадре — не переход человека.
    pub(crate) agent_moved: HashSet<u64>,
    /// Открыта панель агентов (статус-строка).
    pub(crate) panel_open: bool,
    /// UI-4: таблица «Конфликтов» панели.
    pub(crate) conflicts: super::conflicts::ConflictsView,
    /// UI-4: агенты журнала — раз на ревизию журнала, не каждый кадр.
    pub(crate) agents_seen: crate::console_mcp::sessions::AgentsSeen,
}

/// Цвет агента: устойчивый по имени, из восьми различимых (смысловые цвета
/// темы, `vect_theme::Semantic::agents`).
#[must_use]
pub(crate) fn color_of(origin: &str) -> Color32 {
    let agents = &crate::theme::sem().agents;
    let h = origin.bytes().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
    agents[h as usize % agents.len()]
}

impl AgentLane {
    #[must_use]
    pub(crate) fn follows(&self, origin: &str) -> bool {
        self.following.iter().any(|o| o == origin)
    }

    /// Следовать за `origin` или перестать.
    pub(crate) fn set_follow(&mut self, origin: &str, yes: bool) {
        self.following.retain(|o| o != origin);
        if yes {
            self.following.push(origin.to_owned());
        }
    }

    /// Собственный переход человека: следование снимается со всех.
    pub(crate) fn human_moved(&mut self) {
        self.following.clear();
    }

    /// Предложение агента: заменяет его прежнее на этой вкладке; тост — если
    /// с прошлого тоста этого агента прошло [`TOAST_EVERY`].
    pub(crate) fn suggest(&mut self, s: Suggestion, now: Instant) {
        self.suggestions.retain(|o| !(o.origin == s.origin && o.image_id == s.image_id));
        let due =
            self.last_toast.get(&s.origin).is_none_or(|t| now.duration_since(*t) >= TOAST_EVERY);
        if due {
            self.last_toast.insert(s.origin.clone(), now);
            self.toasts.retain(|t| t.suggestion.origin != s.origin);
            self.toast_serial = self.toast_serial.checked_add(1).expect("toast serial exhausted");
            self.toasts.push(AgentToast { suggestion: s.clone(), serial: self.toast_serial });
        } else if let Some(t) = self.toasts.iter_mut().find(|t| t.suggestion.origin == s.origin) {
            // Тост этого агента ещё на экране — он показывает новое.
            t.suggestion = s.clone();
        }
        self.suggestions.push(s);
    }

    /// Снять предложение (принято или вкладка закрыта).
    pub(crate) fn drop_suggestion(&mut self, origin: &str, image_id: u64) {
        self.suggestions.retain(|s| !(s.origin == origin && s.image_id == image_id));
        self.toasts
            .retain(|t| !(t.suggestion.origin == origin && t.suggestion.image_id == image_id));
    }

    /// Тост показа `serial` агента `origin` ушёл с экрана (срок, кнопка):
    /// предложение остаётся (метка, бейдж), тоста нет.
    pub(crate) fn toast_gone(&mut self, origin: &str, serial: u64) {
        self.toasts.retain(|t| !(t.suggestion.origin == origin && t.serial == serial));
    }

    /// Изменение агента в строке `addr` вкладки; `visible` — строка сейчас
    /// на экране у пользователя (иначе — в счёт непросмотренных).
    pub(crate) fn note_change(
        &mut self,
        image_id: u64,
        addr: u64,
        change: RecentChange,
        visible: bool,
    ) {
        self.hints_version =
            self.hints_version.checked_add(1).expect("lane hint version exhausted");
        let tab = self.recent.entry(image_id).or_default();
        tab.insert(addr, change);
        while tab.len() > RECENT_PER_TAB {
            let oldest = tab.iter().min_by_key(|(_, c)| c.at).map(|(a, _)| *a);
            if let Some(a) = oldest {
                tab.remove(&a);
            }
        }
        if !visible {
            self.unseen.entry(image_id).or_default().insert(addr);
        }
    }

    /// Пользователь видит адреса `[lo, hi]` вкладки: их изменения
    /// просмотрены.
    pub(crate) fn seen(&mut self, image_id: u64, lo: u64, hi: u64) {
        if let Some(set) = self.unseen.get_mut(&image_id) {
            set.retain(|a| *a < lo || *a > hi);
            if set.is_empty() {
                self.unseen.remove(&image_id);
            }
        }
    }

    /// Вкладка закрыта: всё её — прочь.
    pub(crate) fn forget_tab(&mut self, image_id: u64) {
        self.suggestions.retain(|s| s.image_id != image_id);
        self.toasts.retain(|t| t.suggestion.image_id != image_id);
        self.recent.remove(&image_id);
        self.hints_version =
            self.hints_version.checked_add(1).expect("lane hint version exhausted");
        self.unseen.remove(&image_id);
        self.called.remove(&image_id);
        self.agent_moved.remove(&image_id);
    }

    /// Число на бейдже вкладки: предложения, непросмотренные изменения и
    /// зов агента.
    #[must_use]
    pub(crate) fn badge(&self, image_id: u64) -> usize {
        self.suggestions.iter().filter(|s| s.image_id == image_id).count()
            + self.unseen.get(&image_id).map_or(0, HashSet::len)
            + usize::from(self.called.contains(&image_id))
    }

    /// Строки подсказки бейджа: что агенты сделали на вкладке.
    #[must_use]
    pub(crate) fn badge_lines(&self, image_id: u64, names: impl Fn(u64) -> String) -> Vec<String> {
        let mut out: Vec<String> = self
            .suggestions
            .iter()
            .filter(|s| s.image_id == image_id)
            .map(|s| format!("{} → {}", vect_project::origin::label(&s.origin), s.label))
            .collect();
        if let Some(unseen) = self.unseen.get(&image_id)
            && let Some(recent) = self.recent.get(&image_id)
        {
            let mut rows: Vec<(&u64, &RecentChange)> =
                recent.iter().filter(|(a, _)| unseen.contains(a)).collect();
            rows.sort_by_key(|(_, c)| std::cmp::Reverse(c.at));
            for (addr, c) in rows.into_iter().take(10) {
                out.push(format!(
                    "{} {} {}",
                    vect_project::origin::label(&c.origin),
                    c.what,
                    names(*addr)
                ));
            }
        }
        out
    }

    /// Мигающие сейчас строки вкладки: адрес → цвет.
    #[must_use]
    pub(crate) fn flashing(&self, image_id: u64, now: Instant) -> BTreeMap<u64, Color32> {
        self.recent
            .get(&image_id)
            .map(|m| {
                m.iter()
                    .filter(|(_, c)| now.duration_since(c.at) < FLASH)
                    .map(|(a, c)| (*a, color_of(&c.origin)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Предложения вкладки: адрес → цвет агента.
    #[must_use]
    pub(crate) fn suggested(&self, image_id: u64) -> BTreeMap<u64, Color32> {
        self.suggestions
            .iter()
            .filter(|s| s.image_id == image_id)
            .map(|s| (s.addr, color_of(&s.origin)))
            .collect()
    }

    /// Мигает ли ещё хоть одна строка — кадр нужен снова.
    #[must_use]
    pub(crate) fn flashing_any(&self, now: Instant) -> bool {
        self.recent.values().any(|m| m.values().any(|c| now.duration_since(c.at) < FLASH))
    }
}

/// Подсказка строки с изменением агента: кто, когда, что было.
#[must_use]
pub(crate) fn change_hint(c: &RecentChange) -> String {
    let when = c
        .wall
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| {
            let local = d.as_secs() % 86_400;
            format!("{:02}:{:02}", local / 3600, local / 60 % 60)
        })
        .unwrap_or_default();
    let mut s = format!("{} by {} at {when} UTC", c.what, vect_project::origin::label(&c.origin));
    if !c.was.is_empty() {
        s.push_str(&format!(", was {}", c.was));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(origin: &str, image_id: u64, addr: u64) -> Suggestion {
        Suggestion { origin: origin.into(), image_id, addr, label: format!("{addr:#x}") }
    }

    #[test]
    fn one_suggestion_per_agent_and_tab_and_toasts_are_rate_limited() {
        let mut lane = AgentLane::default();
        let t0 = Instant::now();
        lane.suggest(s("agent:a", 1, 0x10), t0);
        lane.suggest(s("agent:a", 1, 0x20), t0 + Duration::from_secs(1));
        assert_eq!(lane.suggestions, vec![s("agent:a", 1, 0x20)], "the new one replaces");
        assert_eq!(lane.toasts.len(), 1, "one toast within 5 s");
        assert_eq!(lane.toasts[0].suggestion.addr, 0x20, "the toast shows the newest");
        lane.suggest(s("agent:b", 1, 0x30), t0 + Duration::from_secs(1));
        assert_eq!(lane.badge(1), 2);
        lane.suggest(s("agent:a", 2, 0x40), t0 + Duration::from_secs(6));
        assert_eq!(lane.toasts.iter().filter(|t| t.suggestion.origin == "agent:a").count(), 1);
        lane.drop_suggestion("agent:a", 1);
        assert_eq!(lane.badge(1), 1);
        let b = lane.toasts.iter().find(|t| t.suggestion.origin == "agent:b").unwrap().serial;
        lane.toast_gone("agent:b", b + 1);
        assert_eq!(lane.toasts.len(), 2, "a stale serial leaves the newer toast");
        lane.toast_gone("agent:b", b);
        assert_eq!(lane.toasts.len(), 1, "b's toast left the screen");
        assert_eq!(lane.badge(1), 1, "the suggestion stays");
    }

    #[test]
    fn a_human_move_drops_following_and_seen_lines_leave_the_badge() {
        let mut lane = AgentLane::default();
        lane.set_follow("agent:a", true);
        assert!(lane.follows("agent:a"));
        lane.human_moved();
        assert!(!lane.follows("agent:a"));
        let c = RecentChange {
            origin: "agent:a".into(),
            at: Instant::now(),
            wall: SystemTime::now(),
            what: "renamed",
            was: "sub_10".into(),
        };
        lane.note_change(1, 0x10, c.clone(), false);
        lane.note_change(1, 0x50, c.clone(), true);
        assert_eq!(lane.badge(1), 1, "only the one out of view");
        assert_eq!(lane.flashing(1, Instant::now()).len(), 2);
        lane.seen(1, 0x0, 0x20);
        assert_eq!(lane.badge(1), 0);
        assert!(change_hint(&c).starts_with("renamed by a at "), "{}", change_hint(&c));
    }
}
