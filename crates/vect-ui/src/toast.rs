//! Short-lived toast popups for errors and warnings (5 seconds).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use egui::{Align2, CornerRadius, Frame, Margin, RichText, Sense};
use vect_theme::Semantic;

const TOAST_SECS: u64 = 5;
const MAX_TOASTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    /// Non-error confirmation (e.g. "Project saved") — palette `ok` tint.
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
struct Toast {
    level: ToastLevel,
    text: String,
    until: Instant,
    /// UI-3: ключ группы ([`crate::notice::Notice::group`]) — повтор,
    /// пока тост виден, не плодит тосты, а считает.
    group: Option<u64>,
    /// Сколько раз пришла группа (1 — без счётчика).
    count: u32,
    /// UI-5: кнопка тоста — подпись и действие
    /// ([`crate::notice::Notice::Offer`]).
    action: Option<(String, crate::notice::NoticeAction)>,
}

impl Toast {
    fn shown(&self) -> std::borrow::Cow<'_, str> {
        if self.count > 1 {
            format!("{} (×{})", self.text, self.count).into()
        } else {
            self.text.as_str().into()
        }
    }
}

#[derive(Debug, Default)]
pub struct ToastState {
    items: VecDeque<Toast>,
}

impl ToastState {
    pub fn push_error(&mut self, text: impl Into<String>) {
        let text = text.into();
        tracing::error!(%text, "toast");
        self.push(ToastLevel::Error, text);
    }

    pub fn push_warn(&mut self, text: impl Into<String>) {
        let text = text.into();
        tracing::warn!(%text, "toast");
        self.push(ToastLevel::Warn, text);
    }

    pub fn push_info(&mut self, text: impl Into<String>) {
        let text = text.into();
        tracing::info!(%text, "toast");
        self.push(ToastLevel::Info, text);
    }

    /// UI-3: тост группы `group`. Если тост этой группы ещё виден — его
    /// текст обновляется, счётчик растёт, срок продлевается; журнал (Консоль)
    /// получает только первое уведомление группы. `true` — тост новый.
    #[cfg(test)]
    pub fn push_grouped(&mut self, level: ToastLevel, group: u64, text: impl Into<String>) -> bool {
        self.push_grouped_with(level, group, text, None)
    }

    /// Тост группы (как `push_grouped` тестов) с кнопкой (UI-5): её нажатие вернёт
    /// [`Self::show`].
    pub(crate) fn push_grouped_with(
        &mut self,
        level: ToastLevel,
        group: u64,
        text: impl Into<String>,
        action: Option<(String, crate::notice::NoticeAction)>,
    ) -> bool {
        let text = text.into();
        let now = Instant::now();
        if let Some(t) = self.items.iter_mut().find(|t| t.group == Some(group) && t.until > now) {
            t.text = text;
            t.level = level;
            t.action = action;
            t.count = t.count.saturating_add(1);
            t.until = now + Duration::from_secs(TOAST_SECS);
            return false;
        }
        match level {
            ToastLevel::Error => tracing::error!(%text, "toast"),
            ToastLevel::Warn => tracing::warn!(%text, "toast"),
            ToastLevel::Info => tracing::info!(%text, "toast"),
        }
        self.push_item(level, text, Some(group));
        if let Some(t) = self.items.back_mut() {
            t.action = action;
        }
        true
    }

    fn push(&mut self, level: ToastLevel, text: String) {
        self.push_item(level, text, None);
    }

    fn push_item(&mut self, level: ToastLevel, text: String, group: Option<u64>) {
        while self.items.len() >= MAX_TOASTS {
            self.items.pop_front();
        }
        self.items.push_back(Toast {
            level,
            text,
            until: Instant::now() + Duration::from_secs(TOAST_SECS),
            group,
            count: 1,
            action: None,
        });
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(any(test, feature = "test-harness"))]
    #[must_use]
    pub fn texts(&self) -> Vec<&str> {
        self.items.iter().map(|t| t.text.as_str()).collect()
    }

    /// Подписи кнопок тостов (UI-5, UI-6) — для проверок.
    #[cfg(test)]
    #[must_use]
    pub fn action_labels(&self) -> Vec<&str> {
        self.items.iter().filter_map(|t| t.action.as_ref().map(|(l, _)| l.as_str())).collect()
    }

    /// Тексты так, как их видит пользователь (со счётчиком «×N»).
    #[cfg(test)]
    #[must_use]
    pub fn shown_texts(&self) -> Vec<String> {
        self.items.iter().map(|t| t.shown().into_owned()).collect()
    }

    /// Нарисовать тосты; ответ — нажатые кнопки тостов (UI-5).
    pub(crate) fn show(
        &mut self,
        ctx: &egui::Context,
        sem: &Semantic,
    ) -> Vec<crate::notice::NoticeAction> {
        let now = Instant::now();
        self.items.retain(|t| t.until > now);
        let mut acted = Vec::new();
        if self.items.is_empty() {
            return acted;
        }
        ctx.request_repaint_after(Duration::from_millis(200));

        let mut dismiss: Option<usize> = None;
        egui::Area::new(egui::Id::new("vect_toasts"))
            .anchor(Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -48.0))
            .order(egui::Order::Foreground)
            .interactable(true)
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                for (i, toast) in self.items.iter().enumerate().rev() {
                    // UI-6: заливка — статус палитры, текст — контрастнейший
                    // к ней токен палитры (AA, `Semantic::toasts`): прежний
                    // светлый `ink` на `danger` давал 1,6:1.
                    let tone = match toast.level {
                        ToastLevel::Info => sem.toasts[0],
                        ToastLevel::Warn => sem.toasts[1],
                        ToastLevel::Error => sem.toasts[2],
                    };
                    let (fill, fg) = (tone.fill, tone.ink);
                    let mut button = None;
                    let resp = Frame::new()
                        .fill(fill)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(396.0);
                            ui.label(RichText::new(toast.shown()).size(12.5).color(fg));
                            // Кнопка — подписью с рамкой; нажатие ловит
                            // рамка тоста (она поверх), по месту указателя.
                            if let Some((label, _)) = &toast.action {
                                let text = RichText::new(format!("▸ {label}"))
                                    .size(12.5)
                                    .strong()
                                    .underline()
                                    .color(fg);
                                button = Some(ui.label(text).rect);
                            }
                        })
                        .response
                        .on_hover_text("Click to dismiss")
                        .interact(Sense::click());
                    if resp.clicked() {
                        let at = resp.interact_pointer_pos();
                        if let (Some(rect), Some(at), Some((_, action))) =
                            (button, at, toast.action.as_ref())
                            && rect.expand(3.0).contains(at)
                        {
                            acted.push(*action);
                        }
                        dismiss = Some(i);
                    }
                    ui.add_space(6.0);
                }
            });
        // `enumerate().rev()` — индексы исходные, по убыванию.
        if let Some(i) = dismiss
            && i < self.items.len()
        {
            self.items.remove(i);
        }
        acted
    }
}
