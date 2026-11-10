//! Тосты полосы агента (MCP-1, MCP-2) на `egui-toast`: предложения агента
//! («Перейти / Следовать / Скрыть») и просьбы закрыть вкладку («Закрыть /
//! Нет») — своя очередь у правого верхнего угла, стопка без наложений.
//!
//! Что показывать, решает модель (полоса — [`super::lane::AgentLane::toasts`],
//! просьбы — `Mcp2Side::close_requests`); здесь каждый кадр очередь крейта
//! сверяется с ней: новое — в очередь, сменившееся — правка на месте
//! (`Toasts::update`), снятое — `dismiss`. Срок, пауза под курсором,
//! раскладка и перерисовка — крейта; действие — данные кнопки
//! (`Toast::action_with`).

use std::collections::HashMap;

use egui_toast::{Toast, ToastDismissReason, ToastId, ToastKind, ToastLabels, Toasts};

use super::lane_ui::LaneAction;
use crate::i18n::Locale;

/// Тостов полосы на экране сразу — не больше (остальные ждут в очереди).
const MAX_VISIBLE: usize = 6;

/// Чей тост.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum LaneKey {
    /// Предложение агента (одно на агента).
    Suggest(String),
    /// Просьба закрыть вкладку (номер просьбы).
    Close(u64),
}

/// Тост, который модель хочет видеть в этом кадре.
#[derive(Debug, Clone)]
pub(crate) struct Wanted {
    pub(crate) key: LaneKey,
    /// Номер показа: сменился — срок заново.
    pub(crate) serial: u64,
    pub(crate) kind: ToastKind,
    pub(crate) text: String,
    pub(crate) actions: Vec<(String, LaneAction)>,
    /// Без срока (ждёт решения человека).
    pub(crate) sticky: bool,
}

/// Показанный тост: его id и то, с чем он показан.
#[derive(Debug)]
struct Shown {
    id: ToastId,
    serial: u64,
    text: String,
    labels: Vec<String>,
}

/// Что вернул кадр очереди.
#[derive(Debug, Default)]
pub(crate) struct LaneToastEvents {
    /// Нажатая кнопка.
    pub(crate) action: Option<LaneAction>,
    /// Тосты, ушедшие сами или по кнопке: ключ и номер показа.
    pub(crate) gone: Vec<(LaneKey, u64)>,
}

/// Очередь тостов полосы (см. модуль).
#[derive(Debug)]
pub(crate) struct LaneToasts {
    inner: Toasts,
    labels: Option<Locale>,
    shown: HashMap<LaneKey, Shown>,
}

impl Default for LaneToasts {
    fn default() -> Self {
        let inner = Toasts::new()
            .id_salt("vect_agent_toasts")
            .anchor(egui::Align2::RIGHT_TOP)
            .margin(egui::vec2(16.0, 64.0))
            .width(420.0)
            .max_visible(MAX_VISIBLE)
            .default_duration(super::lane::TOAST_SECS)
            .theme(crate::theme::toast_theme());
        Self { inner, labels: None, shown: HashMap::new() }
    }
}

/// Id кнопки по порядку: что делать — её данные.
fn action_id(i: usize) -> u64 {
    u64::try_from(i).expect("toast action index fits u64")
}

impl LaneToasts {
    /// Свести очередь крейта к `wanted` (без кадра).
    pub(crate) fn sync(&mut self, wanted: &[Wanted]) {
        let stale: Vec<LaneKey> =
            self.shown.keys().filter(|k| !wanted.iter().any(|w| &w.key == *k)).cloned().collect();
        for k in stale {
            if let Some(s) = self.shown.remove(&k) {
                self.inner.dismiss(s.id);
            }
        }
        for w in wanted {
            let labels: Vec<String> = w.actions.iter().map(|(l, _)| l.clone()).collect();
            if let Some(s) = self.shown.get_mut(&w.key) {
                if s.serial == w.serial && s.text == w.text && s.labels == labels {
                    continue;
                }
                let restart = s.serial != w.serial;
                let edited = self.inner.update(s.id, |t| {
                    t.set_text(w.text.clone());
                    t.set_kind(w.kind);
                    t.clear_actions();
                    for (i, (label, act)) in w.actions.iter().enumerate() {
                        t.add_action_with(action_id(i), label.clone(), act.clone());
                    }
                    if restart {
                        t.restart_timer();
                    }
                });
                if edited {
                    s.serial = w.serial;
                    s.text.clone_from(&w.text);
                    s.labels = labels;
                    continue;
                }
                self.shown.remove(&w.key);
            }
            let mut toast = Toast::new(w.kind, w.text.clone()).close_button(false);
            if w.sticky {
                toast = toast.sticky();
            }
            for (i, (label, act)) in w.actions.iter().enumerate() {
                toast = toast.action_with(action_id(i), label.clone(), act.clone());
            }
            let id = self.inner.push(toast);
            self.shown.insert(
                w.key.clone(),
                Shown { id, serial: w.serial, text: w.text.clone(), labels },
            );
        }
    }

    /// Нарисовать очередь; ответ — нажатая кнопка и ушедшие тосты.
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) -> LaneToastEvents {
        if self.labels != Some(locale) {
            self.labels = Some(locale);
            let labels = match locale {
                Locale::Ru => ToastLabels::ru(),
                Locale::En => ToastLabels::en(),
            };
            self.inner = std::mem::take(&mut self.inner).labels(labels);
        }
        let ev = self.inner.show(ctx);
        let mut out = LaneToastEvents {
            action: ev
                .action
                .as_ref()
                .and_then(|a| a.payload.as_ref()?.downcast_ref::<LaneAction>().cloned()),
            gone: Vec::new(),
        };
        for (id, reason) in ev.dismissed {
            if reason == ToastDismissReason::Programmatic {
                continue;
            }
            let key = self.shown.iter().find(|(_, s)| s.id == id).map(|(k, _)| k.clone());
            if let Some(k) = key
                && let Some(s) = self.shown.remove(&k)
            {
                out.gone.push((k, s.serial));
            }
        }
        out
    }

    /// Тексты и подписи кнопок очереди (показанные и ждущие) — проверки.
    #[cfg(test)]
    pub(crate) fn queued(&mut self) -> Vec<(String, Vec<String>)> {
        self.inner
            .queued()
            .map(|t| (t.text, t.actions.into_iter().map(|a| a.label).collect()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suggest(origin: &str, serial: u64, text: &str) -> Wanted {
        Wanted {
            key: LaneKey::Suggest(origin.into()),
            serial,
            kind: ToastKind::Info,
            text: text.into(),
            actions: vec![
                ("Go".into(), LaneAction::Go(origin.into(), 1)),
                ("Dismiss".into(), LaneAction::Dismiss(origin.into(), 1)),
            ],
            sticky: false,
        }
    }

    #[test]
    fn the_queue_follows_the_model_one_card_per_key() {
        let mut t = LaneToasts::default();
        let close = Wanted {
            key: LaneKey::Close(7),
            serial: 0,
            kind: ToastKind::Warning,
            text: "close?".into(),
            actions: vec![("Yes".into(), LaneAction::Close(7, true))],
            sticky: true,
        };
        t.sync(&[suggest("agent:a", 1, "a1"), suggest("agent:b", 2, "b1"), close.clone()]);
        assert_eq!(t.queued().len(), 3, "a stack, not overlapping areas");
        t.sync(&[suggest("agent:a", 1, "a2"), suggest("agent:b", 2, "b1"), close.clone()]);
        let q = t.queued();
        assert_eq!(q.len(), 3, "an edit stays in place");
        assert_eq!(q[0], ("a2".into(), vec!["Go".into(), "Dismiss".into()]));
        t.sync(&[close]);
        let q = t.queued();
        assert_eq!(q.len(), 1, "dropped suggestions leave the queue");
        assert_eq!(q[0].1, vec!["Yes".to_owned()]);
    }
}
