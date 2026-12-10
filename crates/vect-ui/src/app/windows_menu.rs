//! «Окна ▾» на панели инструментов (UI-2, backlog UI-TB): на панели — частые
//! окна (Граф, C, Hex, Перекрёстки, Строки, Типы), остальные — в этом меню,
//! у каждого пункта — его горячая клавиша.
//!
//! Меню — список под чипом в скине оверлеев (`overlay::menu_below`, UI-POP):
//! у `egui_menu` пока нет галочек открытого окна и числа строк у пункта. Клавиши пунктов ловит только главное меню в
//! заголовке (`app/main_menu.rs`, UI-M1) — чип их не перехватывает.

use egui::{Key, KeyboardShortcut, Modifiers, Ui};

use crate::overlay::Tip as _;

use super::App;
use crate::i18n::Key as K;
use crate::shell::ChipTone;

const CTRL_SHIFT: Modifiers = Modifiers::COMMAND.plus(Modifiers::SHIFT);

/// Пункт меню «Окна».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowItem {
    Imports,
    Exports,
    /// Таблицы виртуальных методов модуля (rdex).
    Vftables,
    /// Классы модуля деревом наследования (rdex).
    Classes,
    Diagnostics,
    /// Сводка файла образа (W1): хэши, Rich header, защиты, находки rdex.
    File,
    /// Только у минидампа — на вкладке PE пункта нет.
    Debug,
    Search,
    Console,
}

impl WindowItem {
    /// Все пункты в порядке меню.
    pub(crate) const ALL: [Self; 9] = [
        Self::Imports,
        Self::Exports,
        Self::Vftables,
        Self::Classes,
        Self::Diagnostics,
        Self::File,
        Self::Debug,
        Self::Search,
        Self::Console,
    ];

    /// Горячая клавиша пункта. Ctrl+Shift+буква свободны у листинга и hex
    /// (у них Ctrl+Shift — только C, Z и слоты закладок на цифрах).
    pub(crate) fn shortcut(self) -> KeyboardShortcut {
        match self {
            Self::Imports => KeyboardShortcut::new(CTRL_SHIFT, Key::I),
            Self::Exports => KeyboardShortcut::new(CTRL_SHIFT, Key::E),
            Self::Vftables => KeyboardShortcut::new(CTRL_SHIFT, Key::V),
            Self::Classes => KeyboardShortcut::new(CTRL_SHIFT, Key::L),
            Self::Diagnostics => KeyboardShortcut::new(CTRL_SHIFT, Key::D),
            Self::File => KeyboardShortcut::new(CTRL_SHIFT, Key::T),
            Self::Debug => KeyboardShortcut::new(CTRL_SHIFT, Key::M),
            Self::Search => KeyboardShortcut::new(Modifiers::COMMAND, Key::F),
            Self::Console => KeyboardShortcut::new(Modifiers::NONE, Key::Backtick),
        }
    }

    /// Подпись клавиши в меню: как её пишет egui, кроме консоли — у egui
    /// это слово «Backtick», а на клавише нарисован знак.
    pub(crate) fn shortcut_text(self, ctx: &egui::Context) -> String {
        match self {
            Self::Console => "`".to_owned(),
            _ => ctx.format_shortcut(&self.shortcut()),
        }
    }

    pub(super) fn label(self) -> K {
        match self {
            Self::Imports => K::PaneImports,
            Self::Exports => K::PaneExports,
            Self::Vftables => K::PaneVftables,
            Self::Classes => K::PaneClasses,
            Self::Diagnostics => K::PaneDiagnostics,
            Self::File => K::PaneFile,
            Self::Debug => K::PaneDebug,
            Self::Search => K::SearchTitle,
            Self::Console => K::ConsoleTitle,
        }
    }
}

impl App {
    /// Пункт есть в меню текущей вкладки: «Отладка» — только у минидампа.
    fn window_item_shown(&self, item: WindowItem) -> bool {
        match item {
            WindowItem::Debug => {
                self.view.current_tab().is_some_and(|id| self.dump_meta.contains_key(&id))
            }
            _ => true,
        }
    }

    /// Окно пункта открыто — галочка в меню.
    fn window_item_open(&self, item: WindowItem) -> bool {
        match item {
            WindowItem::Imports => self.imports_open,
            WindowItem::Exports => self.exports_open,
            WindowItem::Vftables => self.vftables_open,
            WindowItem::Classes => self.classes_open,
            WindowItem::Diagnostics => {
                self.view.current_tab().is_some_and(|id| self.diagnostics_window_open(id))
            }
            WindowItem::File => self.view.current_tab().is_some_and(|id| self.file_window_open(id)),
            WindowItem::Debug => self.debug_open,
            WindowItem::Search => self.search_open,
            WindowItem::Console => self.console_open,
        }
    }

    /// Открыть или закрыть окно пункта (как чип раньше): каталоги и
    /// «Отладка» переключаются, диагностики, «Файл» и поиск — открываются или
    /// поднимаются, консоль — переключается, как по `` ` ``.
    pub(crate) fn toggle_window_item(&mut self, item: WindowItem) {
        match item {
            WindowItem::Imports => self.imports_open = !self.imports_open,
            WindowItem::Exports => self.exports_open = !self.exports_open,
            WindowItem::Vftables => self.vftables_open = !self.vftables_open,
            WindowItem::Classes => self.classes_open = !self.classes_open,
            WindowItem::Diagnostics => {
                let _ = self.open_diagnostics_window();
            }
            WindowItem::File => {
                let _ = self.open_file_window();
            }
            WindowItem::Debug => self.debug_open = !self.debug_open,
            WindowItem::Search => self.search_open = true,
            WindowItem::Console => self.console_open = !self.console_open,
        }
    }

    /// Чип «Окна ▾» и его меню. У «Диагностик» — число строк и подсказка по
    /// уровням, как было на их чипе; чип горит, пока открыто любое окно из
    /// меню.
    pub(super) fn windows_menu_chip(&mut self, ui: &mut Ui, enabled: bool) {
        let loc = self.locale();
        let any_open = WindowItem::ALL
            .into_iter()
            .any(|i| self.window_item_shown(i) && self.window_item_open(i));
        let (diag_tip, diag_warn) = self.diagnostics_hint();
        // Тон — как был у чипа «Диагностик»: жёлтый при warn/error, пока
        // окна из меню закрыты.
        let tone = if any_open {
            ChipTone::On
        } else if diag_warn {
            ChipTone::Warning
        } else {
            ChipTone::Plain
        };
        let label = format!("{} \u{25BE}", loc.t(K::ToolbarWindows));
        let tip = loc.t(K::ToolbarWindowsTip);
        let resp = crate::shell::tool_chip_tone(ui, &label, tone, enabled, tip);
        let diag_count = self
            .view
            .current_tab()
            .and_then(|id| self.view.diagnostics_of(id))
            .and_then(|r| r.as_ref().ok())
            .map(|g| vect_db::diagnostic_counts(g).total())
            .filter(|&n| n > 0);
        let items: Vec<(WindowItem, String, bool, String)> = WindowItem::ALL
            .into_iter()
            .filter(|&i| self.window_item_shown(i))
            .map(|i| {
                let mut text = loc.t(i.label()).to_owned();
                if let (WindowItem::Diagnostics, Some(n)) = (i, diag_count) {
                    text = format!("{text} {n}");
                }
                (i, text, self.window_item_open(i), i.shortcut_text(ui.ctx()))
            })
            .collect();
        let picked = crate::overlay::menu_below(
            &resp,
            crate::overlay::MENU_WIDTH,
            egui::PopupCloseBehavior::CloseOnClick,
            |ui| {
                let mut picked = None;
                for (item, text, open, keys) in &items {
                    let button = egui::Button::new(text.as_str())
                        .selected(*open)
                        .shortcut_text(keys.as_str());
                    let mut r = ui.add(button);
                    if *item == WindowItem::Diagnostics {
                        r = r.tip(diag_tip.as_str());
                    }
                    if r.clicked() {
                        picked = Some(*item);
                    }
                }
                picked
            },
        )
        .flatten();
        if let Some(item) = picked {
            self.toggle_window_item(item);
        }
    }
}
