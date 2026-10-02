//! UIFIX-1: «Запустить автоанализ» на панели инструментов открытой вкладки.
//!
//! До UIFIX-1 автоанализ образа запускало только предложение «Образ открыт»
//! ([`super::SampleOffer`]): «Позже» (и клик мимо карточки, который крейт
//! считал тем же «Позже») отпирали образ без автоанализа, повторно
//! предложение не показывалось (`activate_sample` у отпертого образа
//! молчит) — и запустить анализ было больше нечем. Теперь у вкладки, чей
//! автоанализ ни разу не запускался, на панели инструментов есть кнопка;
//! пока он идёт или стоит на паузе, вместо неё работает «Пауза».

use egui::Ui;

use super::App;
use crate::i18n::{Key, Locale};
use crate::view::LoadState;

/// Что показывает кнопка «Запустить автоанализ» для вкладки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AaStart {
    /// Кнопки нет: открыто предложение этого образа, идёт его проба, или
    /// автоанализ уже был (идёт, на паузе, закончен).
    Hidden,
    /// Запуск заказан, ждёт списка функций — кнопка выключена.
    Waiting,
    /// Список функций не загрузился — анализировать нечего, кнопка выключена.
    NoFunctions,
    /// Автоанализ не запускался — кнопка активна.
    Ready,
}

impl App {
    /// Состояние кнопки «Запустить автоанализ» вкладки `image_id`.
    ///
    /// «Не запускался» — у образа нет [`super::AutoanalyzeState`]: она
    /// появляется при первом `enqueue_autoanalyze` и живёт до закрытия
    /// вкладки (`forget_image`), так что идущий, приостановленный и
    /// законченный прогон кнопку прячут. Запертый образ (предложение
    /// отклонено, проба упала) кнопку показывает: она его и отопрёт.
    pub(crate) fn aa_start_state(&self, image_id: u64) -> AaStart {
        if self.sample_offer.as_ref().is_some_and(|o| o.image_id == image_id) {
            return AaStart::Hidden;
        }
        if !self.analysis_unlocked.contains(&image_id) && self.hold_functions_load {
            // Проба образа в полёте: за ней придёт предложение.
            return AaStart::Hidden;
        }
        if self.autoanalyze.contains_key(&image_id) || self.aa_active(image_id) {
            return AaStart::Hidden;
        }
        if self.pending_autoanalyze.contains(&image_id) {
            return AaStart::Waiting;
        }
        match self.view.functions_of(image_id) {
            Some(LoadState::Failed(_)) => AaStart::NoFunctions,
            _ => AaStart::Ready,
        }
    }

    /// Запустить автоанализ `image_id` по явной просьбе пользователя:
    /// открытое предложение этого образа закрывается как «Анализировать»;
    /// запертый образ отпирается (его функции начнут загружаться).
    pub(crate) fn start_autoanalyze_now(&mut self, image_id: u64) {
        if self.sample_offer.as_ref().is_some_and(|o| o.image_id == image_id) {
            self.dismiss_sample_offer(true);
            return;
        }
        if self.analysis_unlocked.insert(image_id) {
            tracing::info!(image_id, "sample analysis unlocked from the toolbar");
        }
        self.queue_autoanalyze(image_id);
    }

    /// Автоанализ сразу, если список функций готов, иначе — по его приходу
    /// (`Msg::Functions` разбирает `pending_autoanalyze`).
    pub(crate) fn queue_autoanalyze(&mut self, image_id: u64) {
        if matches!(self.view.functions_of(image_id), Some(LoadState::Ready(_))) {
            self.enqueue_autoanalyze(image_id);
        } else {
            self.pending_autoanalyze.insert(image_id);
        }
    }

    /// Чип «Запустить автоанализ» в правой группе панели инструментов.
    /// Нет вкладки или [`AaStart::Hidden`] — ничего не рисуется.
    pub(crate) fn paint_aa_start_chip(&mut self, ui: &mut Ui, loc: Locale) {
        let Some(id) = self.view.current_tab() else {
            return;
        };
        let (enabled, tip) = match self.aa_start_state(id) {
            AaStart::Hidden => return,
            AaStart::Waiting => (false, loc.t(Key::AutoanalyzeStartWaiting)),
            AaStart::NoFunctions => (false, loc.t(Key::AutoanalyzeStartNoFunctions)),
            AaStart::Ready => (true, loc.t(Key::AutoanalyzeStartTip)),
        };
        // Выключенный чип подсказку показывает тоже (`chip_box` выключает
        // только клик): почему он выключен.
        let label = loc.t(Key::AutoanalyzeStart);
        if crate::shell::tool_chip(ui, label, false, enabled, tip) {
            self.start_autoanalyze_now(id);
        }
    }
}
