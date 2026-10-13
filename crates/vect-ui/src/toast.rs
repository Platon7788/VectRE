//! Короткие уведомления (5 с) — очередь `egui-toast` (ADOPT-1).
//!
//! Здесь — только то, что знает программа, а не крейт: уровни VectRE
//! ([`ToastLevel`] → `ToastKind`), запись в журнал (первое уведомление
//! группы — один раз), действия кнопок ([`crate::notice::NoticeAction`] под
//! числовыми id крейта), подписи на языке интерфейса и тема из палитры
//! (`egui_theme_kit::widgets::toast_theme`). Группировку повторов («×N» в
//! карточке, срок заново, место прежнее), срок, паузу под курсором,
//! крестик и событийную перерисовку (один `request_repaint_after` до
//! ближайшего срока) делает крейт.

use egui_toast::{Toast, ToastId, ToastKind, ToastLabels, Toasts};

use crate::i18n::Locale;
use crate::notice::NoticeAction;

const TOAST_SECS: f32 = 5.0;
const MAX_TOASTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    /// Подтверждение, не ошибка («Проект сохранён»).
    Info,
    Warn,
    Error,
}

impl ToastLevel {
    fn kind(self) -> ToastKind {
        match self {
            Self::Info => ToastKind::Info,
            Self::Warn => ToastKind::Warning,
            Self::Error => ToastKind::Error,
        }
    }

    fn log(self, text: &str) {
        match self {
            Self::Error => tracing::error!(%text, "toast"),
            Self::Warn => tracing::warn!(%text, "toast"),
            Self::Info => tracing::info!(%text, "toast"),
        }
    }
}

#[derive(Debug)]
pub struct ToastState {
    inner: Toasts,
    /// Кнопки уведомлений: (уведомление, id действия крейта, действие).
    /// Чистится по `dismissed` крейта.
    actions: Vec<(ToastId, u64, NoticeAction)>,
    next_action: u64,
    /// Язык подписей крейта (крестик, скринридер), под который он собран.
    labels: Option<Locale>,
    /// Кадры для проверок без окна ([`Self::visible_now`]).
    #[cfg(any(test, feature = "test-harness"))]
    probe: Option<(egui::Context, std::time::Instant)>,
}

impl Default for ToastState {
    fn default() -> Self {
        let inner = Toasts::new()
            .id_salt("vect_toasts")
            .anchor(egui::Align2::RIGHT_BOTTOM)
            .margin(egui::vec2(16.0, 48.0))
            .width(420.0)
            .max_visible(MAX_TOASTS)
            .default_duration(TOAST_SECS)
            .theme(crate::theme::toast_theme());
        Self {
            inner,
            actions: Vec::new(),
            next_action: 1,
            labels: None,
            #[cfg(any(test, feature = "test-harness"))]
            probe: None,
        }
    }
}

impl ToastState {
    pub fn push_error(&mut self, text: impl Into<String>) {
        self.push(ToastLevel::Error, text.into());
    }

    pub fn push_warn(&mut self, text: impl Into<String>) {
        self.push(ToastLevel::Warn, text.into());
    }

    pub fn push_info(&mut self, text: impl Into<String>) {
        self.push(ToastLevel::Info, text.into());
    }

    fn push(&mut self, level: ToastLevel, text: String) {
        level.log(&text);
        let _ = self.inner.push(Toast::new(level.kind(), text));
    }

    /// UI-3: тост группы `group`. Если тост этой группы ещё виден — повтор
    /// вливается в него (`Toast::group_key`: текст и кнопка — новые, «×N»,
    /// срок заново); журнал (Консоль) получает только первое уведомление
    /// группы. `true` — тост новый.
    #[cfg(test)]
    pub fn push_grouped(&mut self, level: ToastLevel, group: u64, text: impl Into<String>) -> bool {
        self.push_grouped_with(level, group, text, None)
    }

    /// Тост группы (как `push_grouped` тестов) с кнопкой (UI-5): её нажатие
    /// вернёт [`Self::show`].
    pub(crate) fn push_grouped_with(
        &mut self,
        level: ToastLevel,
        group: u64,
        text: impl Into<String>,
        action: Option<(String, NoticeAction)>,
    ) -> bool {
        let text = text.into();
        let mut toast = Toast::new(level.kind(), text.clone()).group_key(("vect_notice", group));
        let mut registered = None;
        if let Some((label, act)) = action {
            let id = self.next_action;
            self.next_action += 1;
            toast = toast.action(id, label);
            registered = Some((id, act));
        }
        let out = self.inner.push_outcome(toast);
        if let Some((id, act)) = registered {
            self.actions.push((out.id, id, act));
        }
        if !out.merged {
            level.log(&text);
        }
        !out.merged
    }

    /// Нарисовать тосты; ответ — нажатые кнопки тостов (UI-5).
    pub(crate) fn show(&mut self, ctx: &egui::Context, locale: Locale) -> Vec<NoticeAction> {
        if self.labels != Some(locale) {
            self.labels = Some(locale);
            let labels = match locale {
                Locale::Ru => ToastLabels::ru(),
                Locale::En => ToastLabels::en(),
            };
            self.inner = std::mem::take(&mut self.inner).labels(labels);
        }
        let ev = self.inner.show(ctx);
        let acted = ev
            .action
            .and_then(|(toast, id)| {
                self.actions.iter().find(|a| a.0 == toast && a.1 == id).map(|a| a.2)
            })
            .into_iter()
            .collect();
        for (gone, _) in &ev.dismissed {
            self.actions.retain(|a| a.0 != *gone);
        }
        acted
    }
}

/// Проверки без окна: что видит пользователь — `Toasts::visible` после
/// кадра крейта на своём контексте (время — с создания очереди).
#[cfg(any(test, feature = "test-harness"))]
impl ToastState {
    fn visible_now(&mut self) -> Vec<egui_toast::ToastInfo> {
        let (ctx, born) = self
            .probe
            .get_or_insert_with(|| (egui::Context::default(), std::time::Instant::now()))
            .clone();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1600.0, 1000.0),
            )),
            time: Some(born.elapsed().as_secs_f64()),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            let _ = self.inner.show(ui.ctx());
        });
        out.textures_delta.clear();
        self.inner.visible(&ctx).collect()
    }

    /// Очередь для снимков: срок — по времени кадров сцены (шаг 0,25 с), и
    /// 5 с истекали бы за 20 кадров «успокоения» — у снимков срок долгий.
    #[must_use]
    pub fn for_shots() -> Self {
        let mut me = Self::default();
        me.inner = std::mem::take(&mut me.inner).default_duration(600.0);
        me
    }

    /// Сколько уведомлений в очереди (показанные и ждущие) — без кадра:
    /// снимки рисуют настоящие кадры и ждут появления тоста.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.inner.len()
    }

    /// Тексты видимых тостов (без «×N»).
    #[must_use]
    pub fn texts(&mut self) -> Vec<String> {
        self.visible_now().into_iter().map(|t| t.text).collect()
    }
}

#[cfg(test)]
impl ToastState {
    #[must_use]
    pub fn is_empty(&mut self) -> bool {
        self.visible_now().is_empty()
    }

    #[must_use]
    pub fn len(&mut self) -> usize {
        self.visible_now().len()
    }

    /// Подписи кнопок тостов (UI-5, UI-6) — для проверок.
    #[must_use]
    pub fn action_labels(&mut self) -> Vec<String> {
        self.visible_now().into_iter().filter_map(|t| t.action_label).collect()
    }

    /// Тексты так, как их видит пользователь (со счётчиком «×N» крейта).
    #[must_use]
    pub fn shown_texts(&mut self) -> Vec<String> {
        self.visible_now()
            .into_iter()
            .map(|t| if t.count > 1 { format!("{} ×{}", t.text, t.count) } else { t.text })
            .collect()
    }
}

#[cfg(test)]
mod tests;
