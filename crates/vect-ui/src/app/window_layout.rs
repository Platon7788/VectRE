//! UI-7 (UIA-2): геометрия инструментальных окон между запусками.
//!
//! Окна уровня программы ([`PERSISTED`]) помнят место, размер,
//! свёрнутость и развёрнутость в `[windows]` файла `VectRE.app` по
//! стабильному ключу (`console`, `graph`…), а не по хэшу `egui::Id`: id
//! окна в коде (`vect_console_v2`) может смениться, ключ файла — нет.
//!
//! - **Восстановление** — в первом кадре, до показа окон:
//!   `WindowPanel::set_state` для каждого запомненного ключа. Невалидное
//!   крейт считает незаданным; геометрию с большего монитора он ужимает под
//!   область окон при рисовании, не трогая запомненное.
//! - **Запись** — когда окно сообщило о конце жеста или переключении
//!   «свернуть / развернуть» (`windows::take_geometry_events`): снимок
//!   `WindowPanel::state` в `[windows]`, если он отличается от
//!   запомненного, и общий отложенный путь настроек (`save_settings`,
//!   400 мс; выход пишет сразу). Простой кадр ничего не пишет и кадров не
//!   заказывает.
//! - **Окна вкладки** (строки, диагностика, кучи — по id образа) живут
//!   только сессию: в `[windows]` не попадают, при закрытии вкладки
//!   забываются (`WindowPanel::forget`).

use egui::{Context, Id};
use egui_window::WindowPanel;

use super::{App, SETTINGS_SAVE_DEBOUNCE};
use crate::settings::windows::WindowsSettings;

pub(crate) const SETTINGS: &str = "vect_settings_window_v1";
pub(crate) const CONSOLE: &str = "vect_console_v2";
pub(crate) const GRAPH: &str = "vect_graph_v1";
pub(crate) const C: &str = "vect_c_v1";
pub(crate) const HEX: &str = "vect_hex_v1";
pub(crate) const DEBUG: &str = "vect_debug_v1";
pub(crate) const IMPORTS: &str = "vect_imports_v1";
pub(crate) const EXPORTS: &str = "vect_exports_v1";
pub(crate) const VFTABLES: &str = "vect_vftables_v1";
pub(crate) const CLASSES: &str = "vect_classes_v1";
pub(crate) const TYPES: &str = "vect_types_v1";
pub(crate) const SEARCH: &str = "vect_search_v1";
pub(crate) const XREFS: &str = "vect_xrefs_v1";
pub(crate) const RENAME: &str = "vect_rename_v1";
pub(crate) const RECOVERY: &str = "vect_listing_recovery_v1";
pub(crate) const PROFILER: &str = "vect_profiler";
pub(crate) const AGENTS: &str = "vect_agents_v1";

/// Окна уровня программы: (ключ в `[windows]`, id окна).
pub(crate) const PERSISTED: &[(&str, &str)] = &[
    ("settings", SETTINGS),
    ("console", CONSOLE),
    ("graph", GRAPH),
    ("c", C),
    ("hex", HEX),
    ("debug", DEBUG),
    ("imports", IMPORTS),
    ("exports", EXPORTS),
    ("vftables", VFTABLES),
    ("classes", CLASSES),
    ("types", TYPES),
    ("search", SEARCH),
    ("xrefs", XREFS),
    ("rename", RENAME),
    ("listing_recovery", RECOVERY),
    ("profiler", PROFILER),
    ("agents", AGENTS),
];

/// Поставить запомненную геометрию окнам (до их первого показа).
pub(crate) fn restore(ctx: &Context, windows: &WindowsSettings) {
    for &(key, id) in PERSISTED {
        if let Some(state) = windows.get(key) {
            WindowPanel::set_state(ctx, id, state);
        }
    }
}

/// Запомнить геометрию окон, у которых в этом кадре закончился жест.
/// `true` — `[windows]` изменилась.
pub(crate) fn capture(ctx: &Context, windows: &mut WindowsSettings) -> bool {
    let events = crate::windows::take_geometry_events(ctx);
    let mut changed = false;
    for event in events {
        let Some(&(key, id)) = PERSISTED.iter().find(|(_, id)| Id::unique(id) == event) else {
            continue; // окно вкладки — только на сессию
        };
        if let Some(state) = WindowPanel::state(ctx, id) {
            changed |= windows.remember(key, state);
        }
    }
    changed
}

impl App {
    /// Начало кадра: забыть окна закрытых вкладок, в первом кадре —
    /// вернуть окнам программы запомненную геометрию.
    pub(super) fn window_layout_begin(&mut self, ctx: &Context) {
        for image_id in std::mem::take(&mut self.forgotten_windows) {
            let _ = WindowPanel::forget(ctx, crate::strings_window::window_id(image_id));
            let _ = WindowPanel::forget(ctx, crate::diagnostics_window::window_id(image_id));
            let _ = WindowPanel::forget(ctx, crate::file_window::window_id(image_id));
            let _ = WindowPanel::forget(ctx, crate::heaps_window::window_id(image_id));
        }
        if !self.windows_restored {
            self.windows_restored = true;
            restore(ctx, &self.settings.windows);
        }
    }

    /// Конец кадра (после всех окон): записать изменённую геометрию общим
    /// отложенным путём настроек.
    pub(super) fn window_layout_end(&mut self, ctx: &Context) {
        if capture(ctx, &mut self.settings.windows) {
            self.save_settings();
            ctx.request_repaint_after(SETTINGS_SAVE_DEBOUNCE);
        }
    }
}

/// Ручки снимков UI-7 (`crate::shots::ui7`, фича `test-harness`).
#[cfg(feature = "test-harness")]
impl App {
    /// Открыть или закрыть окно hex.
    pub(crate) fn shots_set_hex_open(&mut self, open: bool) {
        self.hex_open = open;
    }

    /// Запомненное в `[windows]` под ключом `key`.
    pub(crate) fn shots_remembered(&self, key: &str) -> Option<egui_window::WindowState> {
        self.settings.windows.get(key)
    }

    /// «Перезапуск» раскладки окон: контекст забывает окна программы,
    /// как свежий, и следующий кадр ставит их из `[windows]`; без
    /// `remembered` — и `[windows]` пуста (первый запуск).
    pub(crate) fn shots_restart_window_layout(&mut self, ctx: &Context, remembered: bool) {
        if !remembered {
            self.settings.windows = WindowsSettings::default();
        }
        for &(_, id) in PERSISTED {
            let _ = WindowPanel::forget(ctx, id);
        }
        self.windows_restored = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_ids_are_unique() {
        for (i, (key, id)) in PERSISTED.iter().enumerate() {
            for (other_key, other_id) in &PERSISTED[i + 1..] {
                assert_ne!(key, other_key);
                assert_ne!(id, other_id);
            }
        }
    }
}
