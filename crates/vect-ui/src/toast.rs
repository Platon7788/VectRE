//! Short-lived toast popups for errors and warnings (5 seconds).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use egui::{Align2, CornerRadius, Frame, Margin, RichText, Sense};
use vect_theme::Tokens;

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
    pub fn push_grouped(&mut self, level: ToastLevel, group: u64, text: impl Into<String>) -> bool {
        let text = text.into();
        let now = Instant::now();
        if let Some(t) = self.items.iter_mut().find(|t| t.group == Some(group) && t.until > now) {
            t.text = text;
            t.level = level;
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

    /// Тексты так, как их видит пользователь (со счётчиком «×N»).
    #[cfg(test)]
    #[must_use]
    pub fn shown_texts(&self) -> Vec<String> {
        self.items.iter().map(|t| t.shown().into_owned()).collect()
    }

    pub fn show(&mut self, ctx: &egui::Context, tokens: &Tokens) {
        let now = Instant::now();
        self.items.retain(|t| t.until > now);
        if self.items.is_empty() {
            return;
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
                    let (fill, fg) = match toast.level {
                        ToastLevel::Error => (tokens.danger.to_color32(), tokens.ink.to_color32()),
                        // UI-3: на светлых заливках (warn, ok) — тёмный текст фона:
                        // светлый `ink` на жёлтом не читался.
                        ToastLevel::Warn => (tokens.warn.to_color32(), tokens.ground.to_color32()),
                        ToastLevel::Info => (tokens.ok.to_color32(), tokens.ground.to_color32()),
                    };
                    let resp = Frame::new()
                        .fill(fill)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(396.0);
                            ui.label(RichText::new(toast.shown()).size(12.5).color(fg));
                        })
                        .response
                        .on_hover_text("Click to dismiss")
                        .interact(Sense::click());
                    if resp.clicked() {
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
    }
}
