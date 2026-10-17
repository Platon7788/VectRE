//! Сцены SET-1: «Настройки» прокручиваются на любом размере окна — каждая
//! вкладка обычного размера (верх и низ страницы) и наименьшего (низ);
//! хаб «Проект» со сплиттером между списками — по умолчанию и сдвинутым;
//! модалки — с компактным заголовком «как у окна» (сцены вопросов MP-2,
//! RGN-3 и эти сцены хаба).

use anyhow::{Result, bail};
use egui_window::{WindowPanel, WindowState};

use super::Stage;
use crate::app::window_layout::SETTINGS;
use crate::settings::SettingsTab;
use crate::settings::view::{MIN_SIZE, SIZE};

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("set-program", "Settings → Program, default size, top of the page"),
    ("set-program-end", "Settings → Program, default size, scrolled to the bottom"),
    ("set-program-small-end", "Settings → Program, the smallest window, scrolled to the bottom"),
    ("set-projects", "Settings → Projects, default size, top of the page"),
    ("set-projects-end", "Settings → Projects, default size, scrolled to the bottom"),
    ("set-projects-small-end", "Settings → Projects, the smallest window, scrolled to the bottom"),
    ("set-mcp", "Settings → MCP, default size, top of the page"),
    ("set-mcp-end", "Settings → MCP, default size, scrolled to the bottom"),
    ("set-mcp-small-end", "Settings → MCP, the smallest window, scrolled to the bottom"),
    ("set-hub", "the project hub: the window-style header, the splitter at its default"),
    ("set-hub-dragged", "the project hub after the splitter was dragged 200 px left"),
];

/// Сцены, снимок которых — открытая модалка (хаб).
pub(super) fn wants_modal(name: &str) -> bool {
    name.starts_with("set-hub")
}

/// Где окно Настроек стоит в сценах.
const SETTINGS_POS: egui::Pos2 = egui::pos2(420.0, 120.0);
/// Насколько тянем сплиттер хаба.
const HUB_DRAG: f32 = -200.0;

impl Stage {
    /// Сцена SET-1 по имени; `None` — не этого модуля.
    pub(super) fn scene_set1(&mut self, name: &str) -> Option<Result<()>> {
        let (tab, rest) = if let Some(r) = name.strip_prefix("set-program") {
            (SettingsTab::Program, r)
        } else if let Some(r) = name.strip_prefix("set-projects") {
            (SettingsTab::Projects, r)
        } else if let Some(r) = name.strip_prefix("set-mcp") {
            (SettingsTab::Mcp, r)
        } else {
            return match name {
                "set-hub" => Some(self.hub_default()),
                "set-hub-dragged" => Some(self.hub_dragged()),
                _ => None,
            };
        };
        Some(match rest {
            "" => self.settings_page(tab, false, false),
            "-end" => self.settings_page(tab, false, true),
            "-small-end" => self.settings_page(tab, true, true),
            _ => return None,
        })
    }

    /// Настройки на вкладке `tab`: окно размера по умолчанию или
    /// наименьшего, страница вверху или прокручена до конца колесом.
    fn settings_page(&mut self, tab: SettingsTab, small: bool, end: bool) -> Result<()> {
        let size = if small { MIN_SIZE } else { SIZE };
        WindowPanel::set_state(
            &self.ctx,
            SETTINGS,
            WindowState {
                pos: Some(SETTINGS_POS),
                size: Some(egui::vec2(size[0], size[1])),
                ..Default::default()
            },
        );
        self.app.shots_open_settings();
        self.app.shots_settings_tab(tab);
        self.settle(vec![])?;
        let Some(win) = WindowPanel::drawn_rect(&self.ctx, SETTINGS) else {
            bail!("the Settings window is not drawn");
        };
        // Указатель над страницей: колесо крутит её, полоса прокрутки видна.
        let at = win.center();
        self.pointer = Some(at);
        let wheel = |dy: f32| egui::Event::MouseWheel {
            source: egui::MouseWheelSource::Wheel,
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, dy),
            phase: egui::TouchPhase::Move,
            modifiers: egui::Modifiers::NONE,
        };
        // Сначала — к началу страницы (смещение прошлой сцены той же
        // вкладки живёт в памяти egui), затем, если нужно, — к концу.
        self.frame(vec![egui::Event::PointerMoved(at), wheel(20_000.0)]);
        self.settle(vec![])?;
        if end {
            self.frame(vec![egui::Event::PointerMoved(at), wheel(-20_000.0)]);
            self.settle(vec![])?;
        }
        Ok(())
    }

    fn hub_default(&mut self) -> Result<()> {
        self.app.shots_open_hub();
        self.settle(vec![])?;
        self.settle(vec![])
    }

    fn hub_dragged(&mut self) -> Result<()> {
        self.hub_default()?;
        let Some(hit) = self.ctx.read_response(crate::project_hub::split_id()) else {
            bail!("the hub splitter is not laid out");
        };
        let from = hit.rect.center();
        let to = from + egui::vec2(HUB_DRAG, 0.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.pointer = None;
        self.frame(vec![egui::Event::PointerMoved(from)]);
        self.frame(vec![button(from, true)]);
        self.frame(vec![egui::Event::PointerMoved(from + egui::vec2(HUB_DRAG / 2.0, 0.0))]);
        self.frame(vec![egui::Event::PointerMoved(to)]);
        self.frame(vec![button(to, false)]);
        let away = egui::pos2(1590.0, 990.0);
        self.pointer = Some(away);
        self.settle(vec![egui::Event::PointerMoved(away)])?;
        if self.app.shots_hub_split() == 0 {
            bail!("the drag was not remembered in [layout] hub_split");
        }
        Ok(())
    }
}
