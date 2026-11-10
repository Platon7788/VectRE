//! Ctrl+K — палитра команд: `egui_nav::Switcher` в карточке `egui_modal`.
//!
//! Список строится из того же дерева, что главное меню (`main_menu::menus`
//! этого кадра): группа на меню, пункт на пункт с его подписью, сочетанием
//! и включённостью — второго списка команд нет, и палитра не может
//! разойтись с меню. Последняя группа — вкладки образцов. Выбранная
//! команда уходит в [`App::run_menu_action`], вкладка — в
//! [`App::activate_sample`] (как клик по полосе вкладок).
//!
//! Сочетания пунктов здесь не ловятся (`Switcher::shortcuts(false)`): ими
//! владеет полоса меню. Ctrl+K открывает палитру (и, пока она открыта,
//! возвращает фокус в поле — `Switcher::focus_shortcut`); блокирующая
//! модалка (хаб проектов, диалог) его не пускает.
//!
//! Esc: с запросом — очищает его (`Switcher`), с пустым — закрывает
//! палитру. Клик мимо карточки — закрывает. «Недавние» — первые в списке
//! (`egui_nav::NavState::recent`), живут, пока живёт приложение.

use egui::{Context, Key, KeyboardShortcut, Modifiers};
use egui_menu::{Entry, Menu};
use egui_nav::{Group, Item, Nav, NavId, Switcher};

use super::App;
use super::main_menu::MenuAction;
use crate::i18n::{Key as K, Locale};

/// Ширина карточки и высота списка с полем и подсказками.
const WIDTH: f32 = 520.0;
const HEIGHT: f32 = 380.0;

const OPEN: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);

/// Id поля фильтра `Switcher::new(SWITCHER)` — схема egui-nav
/// (`switcher/mod.rs`: `Id::unique(("egui_nav_switcher", salt)).with("field")`);
/// открытого `field_id` у `Switcher` нет (`VECTRE-FEEDBACK.md`). Расхождение
/// ловит `app::tests::palette` (Ctrl+K, текст, Enter).
fn switcher_field_id() -> egui::Id {
    egui::Id::unique(("egui_nav_switcher", SWITCHER)).with("field")
}

const SWITCHER: &str = "vect_palette";

/// Что выбрано в палитре.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaletteAction {
    Menu(MenuAction),
    /// Вкладка образца по `image_id`.
    Tab(u64),
}

/// Состояние палитры между кадрами.
#[derive(Default)]
pub(crate) struct Palette {
    open: bool,
    /// Выбор и «Недавние» `Switcher`.
    state: egui_nav::NavState,
}

/// Пункты меню (и подменю) по порядку, с включённостью меню.
fn menu_items(
    entries: &[Entry<MenuAction>],
    on: bool,
    group: Group<PaletteAction>,
) -> Group<PaletteAction> {
    entries.iter().fold(group, |g, e| match e {
        Entry::Item(i) => {
            let mut it = Item::new(i.label.clone(), PaletteAction::Menu(i.action))
                .enabled(on && i.enabled)
                .with_id(NavId::new(format!("menu:{:?}", i.action)));
            if let Some(s) = i.shortcut {
                it = it.shortcut(s);
            }
            g.item(it)
        }
        Entry::Submenu(m) => menu_items(&m.entries, on && m.enabled, g),
        _ => g,
    })
}

/// Модель палитры: меню кадра и вкладки `(image_id, имя)`. Id пунктов — от
/// действия, не от подписи: «Недавние» переживают смену языка.
pub(crate) fn model(
    loc: Locale,
    menus: &[Menu<MenuAction>],
    tabs: &[(u64, String)],
) -> Nav<PaletteAction> {
    let nav = menus.iter().fold(Nav::new(), |nav, m| {
        nav.group(menu_items(&m.entries, m.enabled, Group::new(m.label.clone())))
    });
    if tabs.is_empty() {
        return nav;
    }
    let tabs = tabs.iter().fold(Group::new(loc.t(K::PaletteTabs)), |g, (id, name)| {
        g.item(
            Item::new(name.clone(), PaletteAction::Tab(*id))
                .with_id(NavId::new(format!("tab:{id}"))),
        )
    });
    nav.group(tabs)
}

impl App {
    /// Ctrl+K в этом кадре открывает палитру. Сочетание не забирается:
    /// его заберёт `Switcher` того же кадра и поставит фокус в поле.
    fn palette_wanted(ctx: &Context) -> bool {
        // По событиям, как `consume_shortcut`: модификаторы нажатия — в
        // самом событии.
        !egui_modal::is_blocking(ctx)
            && ctx.input(|i| {
                i.events.iter().any(|e| {
                    matches!(e, egui::Event::Key { key, pressed: true, modifiers, .. }
                        if *key == OPEN.logical_key && modifiers.matches_logically(OPEN.modifiers))
                })
            })
    }

    /// Палитра на этот кадр: после полосы меню (её сочетания уже разобраны),
    /// до панелей и окон.
    pub(super) fn palette(&mut self, ctx: &Context) {
        if !self.palette.open {
            if !Self::palette_wanted(ctx) {
                return;
            }
            self.palette.open = true;
            // Кадр открытия карточки egui рисует выключенным (проход
            // измерения) и снимает фокус, который поставил бы `Switcher`
            // по Ctrl+K; фокус, заказанный до показа, `egui_modal` вернёт
            // после него.
            ctx.memory_mut(|m| m.request_focus(switcher_field_id()));
        }
        let loc = self.locale();
        let menus = self.main_menu(ctx);
        let tabs: Vec<(u64, String)> =
            self.view.images().iter().map(|t| (t.image_id, t.name.clone())).collect();
        let nav = model(loc, &menus, &tabs);
        // Esc с пустым запросом: `Switcher` снимает фокус с поля — палитра
        // закрывается (с запросом он только очищает поле, фокус остаётся).
        let esc = ctx.input(|i| i.key_pressed(Key::Escape));
        let focused_before = ctx.memory(|m| m.focused()).is_some();
        let mut open = true;
        let mut picked = None;
        let state = &mut self.palette.state;
        let _ = egui_modal::Modal::new("vect_palette")
            .theme(crate::theme::modal_theme())
            .title(loc.t(K::PaletteTitle))
            .width(WIDTH)
            .max_width(WIDTH)
            .close_on_escape(false)
            .open(&mut open)
            .show(ctx, |ui, _| {
                ui.set_height(HEIGHT);
                picked = Switcher::new(SWITCHER)
                    .style(*crate::theme::nav_theme())
                    .placeholder(loc.t(K::PalettePlaceholder))
                    .empty_label(loc.t(K::PaletteEmpty))
                    .hint_label(loc.t(K::PaletteHint))
                    .recent_label(loc.t(K::PaletteRecent))
                    .hint_bar(true)
                    .shortcuts(false)
                    .focus_shortcut(Some(OPEN))
                    .show(ui, &nav, state)
                    .action;
            });
        let closed_by_esc = esc && focused_before && ctx.memory(|m| m.focused()).is_none();
        self.palette.open = open && picked.is_none() && !closed_by_esc;
        match picked {
            Some(PaletteAction::Menu(action)) => self.run_menu_action(action, ctx),
            Some(PaletteAction::Tab(id)) => self.activate_sample(id),
            None => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn palette_open(&self) -> bool {
        self.palette.open
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::main_menu::{MenuState, menus};
    use crate::app::windows_menu::WindowItem;

    fn on() -> MenuState {
        MenuState { tab: true, dump: false, projects: true, ..MenuState::default() }
    }

    #[test]
    fn the_palette_lists_every_menu_item_and_the_tabs() {
        let m = menus(Locale::En, on());
        let nav = model(Locale::En, &m, &[(7, "a.exe".into()), (9, "b.dmp".into())]);
        let flat = nav.flatten();
        let actions: Vec<PaletteAction> = flat.iter().filter_map(|f| f.action.copied()).collect();
        let mut menu_count = 0;
        fn count(es: &[Entry<MenuAction>], n: &mut usize) {
            for e in es {
                match e {
                    Entry::Item(_) => *n += 1,
                    Entry::Submenu(m) => count(&m.entries, n),
                    _ => {}
                }
            }
        }
        for menu in &m {
            count(&menu.entries, &mut menu_count);
        }
        assert_eq!(actions.len(), menu_count + 2, "every menu item and both tabs");
        assert!(actions.contains(&PaletteAction::Menu(MenuAction::Graph)));
        assert!(actions.contains(&PaletteAction::Menu(MenuAction::Window(WindowItem::Search))));
        assert_eq!(&actions[menu_count..], &[PaletteAction::Tab(7), PaletteAction::Tab(9)]);
    }

    #[test]
    fn ids_follow_the_action_not_the_language() {
        let ru = model(Locale::Ru, &menus(Locale::Ru, on()), &[(3, "x".into())]);
        let en = model(Locale::En, &menus(Locale::En, on()), &[(3, "x".into())]);
        for a in [PaletteAction::Menu(MenuAction::Hex), PaletteAction::Tab(3)] {
            assert!(ru.find(&a).is_some());
            assert_eq!(ru.find(&a), en.find(&a), "{a:?}");
        }
    }

    #[test]
    fn a_disabled_menu_disables_its_items_in_the_palette() {
        let m = menus(Locale::En, MenuState { modal: true, ..on() });
        let nav = model(Locale::En, &m, &[]);
        assert!(nav.flatten().iter().filter(|f| f.action.is_some()).all(|f| !f.enabled));
        let m = menus(Locale::En, on());
        let nav = model(Locale::En, &m, &[]);
        let heaps = nav
            .flatten()
            .into_iter()
            .find(|f| f.action == Some(&PaletteAction::Menu(MenuAction::Heaps)));
        assert!(heaps.is_some_and(|f| !f.enabled), "heaps need a dump tab");
    }
}
