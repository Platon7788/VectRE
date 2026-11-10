//! Ряд вкладок Настроек — сегментированный переключатель `egui-tabs`
//! (`TabControlConfig::segmented()`): клавиатура ←/→, Home/End, AccessKit
//! (`TabList`/`Tab`) — крейта. Какая страница видна, решает
//! [`SettingsTab`] окна: лента подводится к нему каждый кадр и сообщает
//! выбор пользователя.

use egui::Ui;
use egui_tabs::{TabControl, TabControlConfig, TabItem};

use super::SettingsTab;
use crate::i18n::{Key, Locale};

/// Страница в ленте.
struct Page {
    which: SettingsTab,
    title: String,
}

impl TabItem for Page {
    fn title(&self) -> &str {
        &self.title
    }
}

/// Лента вкладок Настроек (состояние — у App, между кадрами).
pub(crate) struct SettingsTabs {
    ctl: TabControl<Page>,
    /// Язык подписей ленты.
    locale: Option<Locale>,
}

impl Default for SettingsTabs {
    fn default() -> Self {
        Self {
            ctl: TabControl::with_config("vect_settings_tabs", TabControlConfig::segmented()),
            locale: None,
        }
    }
}

const PAGES: [(SettingsTab, Key); 3] = [
    (SettingsTab::Program, Key::SettingsTabProgram),
    (SettingsTab::Projects, Key::SettingsTabProjects),
    (SettingsTab::Mcp, Key::SettingsMcp),
];

impl SettingsTabs {
    /// Нарисовать ленту; выбор пользователя — в `tab`.
    pub(crate) fn show(&mut self, ui: &mut Ui, loc: Locale, tab: &mut SettingsTab) {
        if self.locale != Some(loc) {
            self.locale = Some(loc);
            self.ctl.theme = crate::theme::tab_theme().clone();
            self.ctl.clear();
            for (which, key) in PAGES {
                let _ = self.ctl.add(Page { which, title: loc.t(key).to_owned() });
            }
        }
        if let Some(id) = self.ctl.find_id(|p| p.which == *tab)
            && self.ctl.active() != Some(id)
        {
            self.ctl.set_active(id);
        }
        let _ = self.ctl.show(ui);
        if let Some(p) = self.ctl.active().and_then(|id| self.ctl.get(id)) {
            *tab = p.which;
        }
    }
}
