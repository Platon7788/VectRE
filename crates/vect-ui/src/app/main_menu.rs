//! UI-M1: главное меню в заголовке окна (`egui_menu::MenuBar` в слоте
//! `egui_host::chrome::title_bar_with`). Меню — данные: дерево пунктов с
//! [`MenuAction`] строится из состояния App каждый кадр, выбранное действие
//! уходит в [`App::run_menu_action`].
//!
//! Полоса — единственный владелец глобальных горячих клавиш программы
//! (`MenuBar::shortcuts`): Ctrl+S, F2…F6, F11, `` ` ``, Ctrl+Shift+буква,
//! Alt+←/→. Выключенный пункт своё сочетание не съедает — так клавиша
//! достаётся тому, кому она принадлежит в этом кадре:
//!
//! - F3 под указателем над окном профайлера — поиск зоны egui-prof (EXT-1):
//!   «Граф» выключен в этом кадре;
//! - F3 и Alt+←/→ у листинга в фокусе — его «найти дальше» и своя история
//!   переходов: у «Графа» и «Назад/Вперёд» на это время нет сочетания (мышью
//!   пункты работают);
//! - открытый хаб проектов (модалка) держит свои клавиши (F5, Delete,
//!   Ctrl+N/O/Z, F2 в таблице) — меню на это время выключено целиком.
//!
//! Сочетания с модификатором срабатывают и в текстовом поле, без
//! модификатора (F-клавиши, `` ` ``) — остаются полю (`egui_mods_core::
//! shortcut::consume_first`).

use egui::{Id, Key, KeyboardShortcut, Modifiers};
use egui_menu::{Item, Menu};

use super::App;
use super::windows_menu::WindowItem;
use crate::i18n::{Key as K, Locale};

const CTRL_SHIFT: Modifiers = Modifiers::COMMAND.plus(Modifiers::SHIFT);

/// Действие пункта главного меню (и кнопок справа в заголовке).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuAction {
    /// Хаб проектов: открыть / закрыть.
    Projects,
    Save,
    SaveAll,
    /// Перечитать overlay проекта с диска (Ctrl+R).
    Reload,
    Settings,
    Rename,
    /// «Где этот адрес» для курсора листинга (Ctrl+Shift+W).
    WhereIs,
    Back,
    Forward,
    Graph,
    C,
    Hex,
    Xrefs,
    Strings,
    Types,
    /// «Кучи» — только у вкладки минидампа.
    Heaps,
    /// Окна меню «Окна ▾» (импорты, экспорты, диагностики, отладка, поиск,
    /// консоль) — с их клавишами (`WindowItem::shortcut`).
    Window(WindowItem),
    /// Окно «Профайлер» (F11) — у хоста (`event_loop::host`).
    Profiler,
}

/// Что включено в этом кадре — снимок состояния App для [`menus`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MenuState {
    /// Открыт ли хаб проектов (модалка): меню выключено целиком.
    pub modal: bool,
    /// Есть вкладка образца.
    pub tab: bool,
    /// Вкладка — минидамп (кучи, отладка).
    pub dump: bool,
    /// Открыт хоть один проект («Сохранить всё»).
    pub projects: bool,
    pub can_back: bool,
    pub can_forward: bool,
    /// Фокус у листинга: F3 и Alt+←/→ — его.
    pub listing_focus: bool,
    /// Указатель над окном профайлера: F3 — его.
    pub over_profiler: bool,
}

fn sc(modifiers: Modifiers, key: Key) -> KeyboardShortcut {
    KeyboardShortcut::new(modifiers, key)
}

/// Пункт с подписью `key`, действием и сочетанием (если есть).
fn item(
    loc: Locale,
    key: K,
    action: MenuAction,
    shortcut: Option<KeyboardShortcut>,
    enabled: bool,
) -> Item<MenuAction> {
    let mut it = Item::new(loc.t(key), action).enabled(enabled);
    if let Some(s) = shortcut {
        it = it.shortcut(s);
    }
    it
}

fn window(loc: Locale, w: WindowItem, enabled: bool) -> Item<MenuAction> {
    item(loc, w.label(), MenuAction::Window(w), Some(w.shortcut()), enabled)
}

/// Меню полосы для состояния `s`. Id меню — постоянные (не от подписи), чтобы
/// открытое меню пережило смену языка.
pub(crate) fn menus(loc: Locale, s: MenuState) -> Vec<Menu<MenuAction>> {
    use MenuAction as A;
    let on = !s.modal;
    let ctrl = |k| Some(sc(Modifiers::COMMAND, k));
    let ctrl_shift = |k| Some(sc(CTRL_SHIFT, k));
    let plain = |k| Some(sc(Modifiers::NONE, k));
    let alt = |k| Some(sc(Modifiers::ALT, k));
    // У листинга в фокусе F3 и Alt+←/→ — его клавиши: пункт без сочетания.
    let listing_keys = |k: Option<KeyboardShortcut>| if s.listing_focus { None } else { k };
    let file = Menu::new(loc.t(K::MenuFile))
        .with_id(Id::unique("vect_menu_file"))
        .enabled(on)
        .item(item(loc, K::MenuProjects, A::Projects, None, true))
        .separator()
        .item(item(loc, K::MenuSave, A::Save, ctrl(Key::S), s.tab))
        .item(item(loc, K::MenuSaveAll, A::SaveAll, ctrl_shift(Key::S), s.projects))
        .item(item(loc, K::MenuReload, A::Reload, ctrl(Key::R), true))
        .separator()
        .item(item(loc, K::MenuSettings, A::Settings, None, true));
    let edit = Menu::new(loc.t(K::MenuEdit))
        .with_id(Id::unique("vect_menu_edit"))
        .enabled(on)
        .item(item(loc, K::MenuRename, A::Rename, plain(Key::F2), s.tab))
        .item(item(loc, K::HexMenuWhere, A::WhereIs, ctrl_shift(Key::W), s.tab));
    let navigate = Menu::new(loc.t(K::MenuNavigate))
        .with_id(Id::unique("vect_menu_navigate"))
        .enabled(on)
        .item(item(loc, K::NavBack, A::Back, listing_keys(alt(Key::ArrowLeft)), s.can_back))
        .item(item(
            loc,
            K::NavForward,
            A::Forward,
            listing_keys(alt(Key::ArrowRight)),
            s.can_forward,
        ))
        .separator()
        .item(window(loc, WindowItem::Search, true));
    let view = Menu::new(loc.t(K::MenuView))
        .with_id(Id::unique("vect_menu_view"))
        .enabled(on)
        .item(item(
            loc,
            K::PaneGraph,
            A::Graph,
            listing_keys(plain(Key::F3)),
            s.tab && !s.over_profiler,
        ))
        .item(item(loc, K::PaneC, A::C, plain(Key::F6), s.tab))
        .item(item(loc, K::PaneHex, A::Hex, plain(Key::F4), s.tab))
        .item(item(loc, K::AnalysisPhaseXrefs, A::Xrefs, plain(Key::F5), s.tab))
        .item(item(loc, K::PaneStrings, A::Strings, None, s.tab))
        .item(item(loc, K::PaneTypes, A::Types, None, s.tab))
        .item(item(loc, K::PaneHeaps, A::Heaps, ctrl_shift(Key::H), s.tab && s.dump))
        .separator()
        .item(window(loc, WindowItem::Imports, s.tab))
        .item(window(loc, WindowItem::Exports, s.tab))
        .item(window(loc, WindowItem::Vftables, s.tab))
        .item(window(loc, WindowItem::Classes, s.tab))
        .item(window(loc, WindowItem::Diagnostics, s.tab))
        .item(window(loc, WindowItem::File, s.tab))
        .item(window(loc, WindowItem::Debug, s.tab && s.dump))
        .item(window(loc, WindowItem::Console, true))
        .separator()
        .item(item(loc, K::ProfilerTitle, A::Profiler, plain(Key::F11), true));
    vec![file, edit, navigate, view]
}

impl App {
    /// Снимок состояния для [`menus`] в этом кадре.
    pub(super) fn menu_state(&self, ctx: &egui::Context) -> MenuState {
        let current = self.view.current_tab();
        MenuState {
            modal: self.project_open,
            tab: current.is_some(),
            dump: current.is_some_and(|id| self.is_dump_tab(id)),
            projects: !self.view.projects().is_empty(),
            can_back: self.view.can_nav_back(),
            can_forward: self.view.can_nav_forward(),
            listing_focus: self.listing_has_focus(ctx),
            over_profiler: crate::profiling::pointer_over_window(ctx),
        }
    }

    /// Меню полосы на этот кадр.
    pub(super) fn main_menu(&self, ctx: &egui::Context) -> Vec<Menu<MenuAction>> {
        menus(self.locale(), self.menu_state(ctx))
    }

    /// Выполнить действие пункта меню (мышь, клавиатура, сочетание или
    /// кнопка заголовка) — те же методы, что у чипов панели.
    pub(super) fn run_menu_action(&mut self, action: MenuAction, ctx: &egui::Context) {
        match action {
            MenuAction::Projects => self.project_open = !self.project_open,
            MenuAction::Save => self.save_now(),
            MenuAction::SaveAll => self.save_all(),
            MenuAction::Reload => self.reload_project_overlay(),
            MenuAction::Settings => self.settings_open = !self.settings_open,
            MenuAction::Rename => self.begin_rename(),
            MenuAction::WhereIs => self.where_listing_cursor(ctx),
            MenuAction::Back => {
                if self.view.nav_back() {
                    self.focus_current_function();
                }
            }
            MenuAction::Forward => {
                if self.view.nav_forward() {
                    self.focus_current_function();
                }
            }
            MenuAction::Graph => self.graph_open = !self.graph_open,
            MenuAction::C => self.c_open = !self.c_open,
            MenuAction::Hex => self.hex_open = !self.hex_open,
            MenuAction::Xrefs => self.xrefs_open = !self.xrefs_open,
            MenuAction::Strings => {
                let _ = self.open_strings_window();
            }
            MenuAction::Types => self.types_open = !self.types_open,
            MenuAction::Heaps => {
                let _ = self.open_heaps_window();
            }
            MenuAction::Window(item) => self.toggle_window_item(item),
            MenuAction::Profiler => self.profiler_toggle = true,
        }
    }

    /// Хост: окно профайлера переключено из меню, F11 или кнопкой
    /// заголовка в этом кадре (сам профайлер живёт у хоста).
    pub fn take_profiler_toggle(&mut self) -> bool {
        std::mem::take(&mut self.profiler_toggle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_menu::Entry;

    fn all_on() -> MenuState {
        MenuState {
            tab: true,
            dump: true,
            projects: true,
            can_back: true,
            can_forward: true,
            ..MenuState::default()
        }
    }

    fn items(menus: &[Menu<MenuAction>]) -> Vec<&Item<MenuAction>> {
        fn walk<'m>(entries: &'m [Entry<MenuAction>], out: &mut Vec<&'m Item<MenuAction>>) {
            for e in entries {
                match e {
                    Entry::Item(i) => out.push(i),
                    Entry::Submenu(m) => walk(&m.entries, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        for m in menus {
            walk(&m.entries, &mut out);
        }
        out
    }

    #[test]
    fn no_two_items_share_a_shortcut() {
        for loc in Locale::all() {
            let menus = menus(*loc, all_on());
            let shortcuts: Vec<KeyboardShortcut> =
                items(&menus).iter().filter_map(|i| i.shortcut).collect();
            for (n, a) in shortcuts.iter().enumerate() {
                assert!(!shortcuts[n + 1..].contains(a), "{a:?} is bound twice in the main menu");
            }
            // Все глобальные клавиши — в меню (они больше нигде не ловятся):
            // Ctrl+S, Ctrl+Shift+S, Ctrl+R, F2, Ctrl+Shift+W, Alt+←/→,
            // Ctrl+F, F3–F6, Ctrl+Shift+H/I/E/V/L/D/T/M, `, F11.
            assert_eq!(shortcuts.len(), 22, "{shortcuts:?}");
        }
    }

    #[test]
    fn the_key_owner_of_the_frame_gets_f3_and_alt_arrows() {
        let graph = |s: MenuState| {
            let menus = menus(Locale::Ru, s);
            items(&menus)
                .into_iter()
                .find(|i| i.action == MenuAction::Graph)
                .map(|i| (i.enabled, i.shortcut.is_some()))
                .expect("graph item")
        };
        assert_eq!(graph(all_on()), (true, true));
        assert_eq!(graph(MenuState { over_profiler: true, ..all_on() }), (false, true));
        assert_eq!(graph(MenuState { listing_focus: true, ..all_on() }), (true, false));
        let menus = menus(Locale::Ru, MenuState { listing_focus: true, ..all_on() });
        let back = items(&menus).into_iter().find(|i| i.action == MenuAction::Back);
        assert_eq!(back.map(|i| i.shortcut), Some(None), "Alt+← is the listing's own history");
    }

    #[test]
    fn a_modal_hub_disables_the_whole_bar_and_dump_items_need_a_dump() {
        let menus = menus(Locale::En, MenuState { modal: true, ..all_on() });
        assert!(menus.iter().all(|m| !m.enabled));
        let menus = menus_pe();
        let off = |a: MenuAction| items(&menus).iter().any(|i| i.action == a && !i.enabled);
        assert!(off(MenuAction::Heaps) && off(MenuAction::Window(WindowItem::Debug)));
        assert!(!off(MenuAction::Graph));
    }

    fn menus_pe() -> Vec<Menu<MenuAction>> {
        menus(Locale::En, MenuState { dump: false, ..all_on() })
    }
}
