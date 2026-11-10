//! Left navigation rail on `egui_nav::Sidebar` (UI-M2): an icon rail
//! (`NavMode::Mini`) with the section glyphs (egui-icons), Settings pinned to
//! the bottom, section names as rail tooltips. Colours and metrics come from
//! the theme-kit `nav` bridge with VectRE's tweaks (`theme::nav_theme`).
//!
//! [`NavState`] holds the selected section (the app's source of truth) next
//! to the widget's own state (mode per view). The [`NavVisibility`] setting
//! maps onto the widget's modes:
//!
//! - `AlwaysVisible` — the icon rail, no collapse button;
//! - `Manual` — `.collapsible(true)`: the header button toggles the labelled
//!   sidebar (`Expanded`) and the icon rail (`Mini`);
//! - `AutoHide` — the icon rail hides (`Hidden`) once the pointer leaves it;
//!   the widget's 4 pt edge zone (`.auto_hide(true)`) brings it back on hover.
//!
//! Settings and Project open their windows instead of switching the section
//! (`App::main`): the widget's selection is put back to [`NavState::selected`]
//! after every frame.

use egui::{FontId, Frame, Panel, Stroke, Ui};
use egui_icons::Icon;
use egui_icons::icons::{ICON_DATA_OBJECT, ICON_FOLDER, ICON_GRID_VIEW, ICON_SETTINGS};
use egui_nav::{Glyph, Group, Item, Nav, NavId, NavMode, Sidebar};

use crate::i18n::{Key, Locale};

/// View key of the rail in `egui_nav::NavState` (mode, width).
const VIEW: &str = "vect_nav";

/// Pixel margin past the rail's right edge that still counts as "pointer
/// over the nav" for [`apply_visibility_mode`]. Small buffer against jittery
/// pointer motion near the border.
const AUTO_HIDE_HYSTERESIS: f32 = 6.0;

/// One entry in the nav rail. `all()` drives iteration in one place so
/// adding a section is a single-line change.
///
/// VectRE sections, not E-NxT Home/Bots. Workspace is the current analysis
/// (Functions + image tabs + listing/graph/C/hex/xrefs/search).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavItem {
    /// Current analysis workspace (Listing; tools are floating windows).
    Workspace,
    /// Image library (`.vectre` / PE tabs).
    Project,
    /// Types query (placeholder until a later task).
    Types,
    /// App-wide settings. Click opens the Settings window; does not
    /// switch `NavState::selected` to Settings.
    Settings,
}

/// Click from the left rail: section jump or workspace tool toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavAction {
    Section(NavItem),
}

impl NavItem {
    #[must_use]
    pub const fn all() -> &'static [NavItem] {
        // STR-UI (владелец, 2026-09-29): «Строки» ушли из навигатора на
        // панель инструментов — окно строк своего образца.
        &[NavItem::Workspace, NavItem::Project, NavItem::Types, NavItem::Settings]
    }

    /// The Material Symbols glyph for this section. Carries its own font
    /// family, so it renders from the icon face regardless of the ambient
    /// text font.
    #[must_use]
    pub const fn icon(self) -> Icon {
        match self {
            NavItem::Workspace => ICON_GRID_VIEW,
            NavItem::Project => ICON_FOLDER,
            NavItem::Types => ICON_DATA_OBJECT,
            NavItem::Settings => ICON_SETTINGS,
        }
    }

    /// Hover tooltip / placeholder heading for this section.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        locale.t(match self {
            NavItem::Workspace => Key::NavWorkspace,
            NavItem::Project => Key::NavProject,
            NavItem::Types => Key::NavTypes,
            NavItem::Settings => Key::NavSettings,
        })
    }

    /// Stable widget id: selection survives a language change (labels are
    /// localized).
    #[must_use]
    fn id(self) -> NavId {
        NavId::new(match self {
            NavItem::Workspace => "workspace",
            NavItem::Project => "project",
            NavItem::Types => "types",
            NavItem::Settings => "settings",
        })
    }

    fn entry(self, locale: Locale, icon_size: f32) -> Item<NavItem> {
        let glyph = Glyph::new(self.icon().codepoint).font(FontId::new(icon_size, Icon::family()));
        Item::new(self.label(locale), self).icon(glyph).with_id(self.id())
    }
}

/// How the left rail behaves when the user is not interacting with it.
/// Persisted under `[application] nav_visibility` in `VectRE.app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavVisibility {
    /// Rail hides when the pointer leaves the column.
    AutoHide,
    /// The collapse button toggles the labelled sidebar and the icon rail.
    Manual,
    /// Icon rail pinned open; no collapse button. Default — the owner's
    /// mockup shows four icons and nothing else on the rail.
    #[default]
    AlwaysVisible,
}

impl NavVisibility {
    /// Stable code written to `VectRE.app`. Kebab-case, matching E-NxT.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            NavVisibility::AutoHide => "auto-hide",
            NavVisibility::Manual => "manual",
            NavVisibility::AlwaysVisible => "always-visible",
        }
    }

    /// Parse a persisted code. Unknown values are `None` so the caller
    /// can fall back to the default.
    #[must_use]
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "auto-hide" => Some(NavVisibility::AutoHide),
            "manual" => Some(NavVisibility::Manual),
            "always-visible" => Some(NavVisibility::AlwaysVisible),
            _ => None,
        }
    }

    /// All variants — drives the settings dropdown.
    #[must_use]
    pub const fn all() -> &'static [NavVisibility] {
        &[NavVisibility::AutoHide, NavVisibility::Manual, NavVisibility::AlwaysVisible]
    }

    /// Dropdown / radio label.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        locale.t(match self {
            NavVisibility::AutoHide => Key::NavVisAutoHide,
            NavVisibility::Manual => Key::NavVisManual,
            NavVisibility::AlwaysVisible => Key::NavVisAlwaysVisible,
        })
    }
}

/// The rail's state: the selected section and the widget's own state (mode
/// per view, its last wanted width — fed back to the panel every frame).
/// Not persisted: the rail starts on Workspace, as an icon rail.
pub struct NavState {
    pub selected: NavItem,
    rail: egui_nav::NavState,
    width: Option<f32>,
}

impl Default for NavState {
    fn default() -> Self {
        let mut rail = egui_nav::NavState::default();
        rail.set_mode(VIEW, NavMode::Mini);
        rail.select(&NavItem::Workspace.id());
        Self { selected: NavItem::Workspace, rail, width: None }
    }
}

impl NavState {
    /// Mode of the rail: `Mini` (icons), `Expanded` (labels, `Manual`) or
    /// `Hidden` (`AutoHide`, pointer away).
    #[must_use]
    pub fn mode(&self) -> NavMode {
        self.rail.mode(VIEW)
    }
}

/// Apply the visibility policy to the rail's mode before it is drawn.
///
/// * `AlwaysVisible` pins the icon rail (`Mini`).
/// * `Manual` keeps what the collapse button chose (`Expanded` / `Mini`);
///   a rail hidden by `AutoHide` comes back as `Mini`.
/// * `AutoHide` hides the rail when the pointer is not over it (plus a small
///   hysteresis); the widget's edge zone reveals it. No labels there.
pub fn apply_visibility_mode(state: &mut NavState, mode: NavVisibility, ui: &Ui) {
    let now = state.mode();
    let next = match mode {
        NavVisibility::AlwaysVisible => NavMode::Mini,
        NavVisibility::Manual if now == NavMode::Hidden => NavMode::Mini,
        NavVisibility::Manual => now,
        NavVisibility::AutoHide => {
            let width = state.width.unwrap_or_else(|| crate::theme::nav_theme().mini_width);
            let over_nav = ui.input(|i| {
                i.pointer.hover_pos().is_some_and(|p| p.x <= width + AUTO_HIDE_HYSTERESIS)
            });
            match now {
                NavMode::Hidden => NavMode::Hidden,
                _ if !over_nav => NavMode::Hidden,
                _ => NavMode::Mini,
            }
        }
    };
    if next != now {
        state.rail.set_mode(VIEW, next);
    }
}

/// The rail's model: sections in one untitled group, Settings pinned to the
/// bottom.
fn model(locale: Locale, icon_size: f32) -> Nav<NavItem> {
    let main = NavItem::all()
        .iter()
        .filter(|&&i| i != NavItem::Settings)
        .fold(Group::new(""), |g, &i| g.item(i.entry(locale, icon_size)));
    Nav::new()
        .group(main)
        .pinned_bottom(Group::new("").item(NavItem::Settings.entry(locale, icon_size)))
}

/// Draw the nav rail as a left panel. Returns the [`NavItem`] the user
/// clicked this frame, if any — the caller (`App::main`) decides how to
/// route it; the selection stays [`NavState::selected`] until the caller
/// changes it. A hairline closes the rail on the right.
#[must_use]
pub fn show(
    ui: &mut Ui,
    state: &mut NavState,
    visibility: NavVisibility,
    locale: Locale,
) -> Option<NavAction> {
    let style = *crate::theme::nav_theme();
    let nav = model(locale, style.icon_size);
    let width = state.width.unwrap_or(style.mini_width);
    let hair = crate::theme::hair();
    let out = Panel::left("vect_nav")
        .resizable(false)
        .exact_size(width)
        .show_separator_line(false)
        .frame(Frame::NONE)
        .show(ui, |ui| {
            let out = Sidebar::new(VIEW)
                .style(style)
                .collapsible(visibility == NavVisibility::Manual)
                .auto_hide(visibility == NavVisibility::AutoHide)
                .tooltips_in_mini(true)
                .toggle_labels(locale.t(Key::NavCollapse), locale.t(Key::NavExpand))
                .show(ui, &nav, &mut state.rail);
            let r = out.used_rect;
            if r.width() > 0.0 {
                ui.painter().vline(r.right() - 0.5, r.y_range(), Stroke::new(1.0, hair));
            }
            out
        })
        .inner;
    state.width = Some(out.width);
    // Settings / Project open windows: the section does not change.
    state.rail.select(&state.selected.id());
    out.action.map(NavAction::Section)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: egui::Rect = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(400.0, 400.0));

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        egui_icons::install(&ctx);
        ctx
    }

    fn input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput { screen_rect: Some(SCREEN), events, ..Default::default() }
    }

    /// A frame of the rail; its action and the painted texts.
    fn frame(
        ctx: &egui::Context,
        state: &mut NavState,
        vis: NavVisibility,
        events: Vec<egui::Event>,
    ) -> Option<NavAction> {
        let mut action = None;
        ctx.run_ui(input(events), |ui| {
            apply_visibility_mode(state, vis, ui);
            action = show(ui, state, vis, Locale::En);
        })
        .drop_without_applying_deltas();
        action
    }

    #[test]
    fn all_lists_every_section() {
        assert_eq!(NavItem::all().len(), 4);
        for &item in NavItem::all() {
            assert!(!item.label(Locale::En).is_empty());
            assert!(!item.label(Locale::Ru).is_empty());
        }
    }

    #[test]
    fn the_model_pins_settings_to_the_bottom_with_stable_ids() {
        let nav = model(Locale::Ru, 15.0);
        let flat = nav.flatten();
        let actions: Vec<NavItem> = flat.iter().filter_map(|f| f.action.copied()).collect();
        assert_eq!(actions, NavItem::all(), "rail order: workspace, project, types, settings");
        for &item in NavItem::all() {
            assert_eq!(nav.find(&item), Some(item.id()), "{item:?} keeps its id in any language");
        }
        assert_eq!(model(Locale::En, 15.0).find(&NavItem::Settings), Some(NavItem::Settings.id()));
    }

    #[test]
    fn default_state_is_workspace_icon_rail() {
        let s = NavState::default();
        assert_eq!(s.selected, NavItem::Workspace);
        assert_eq!(s.mode(), NavMode::Mini);
    }

    #[test]
    fn nav_visibility_codes_roundtrip() {
        for &v in NavVisibility::all() {
            assert_eq!(NavVisibility::from_code(v.code()), Some(v));
            assert!(!v.label(Locale::En).is_empty());
            assert!(!v.label(Locale::Ru).is_empty());
        }
        assert_eq!(NavVisibility::from_code("bogus"), None);
        assert_eq!(NavVisibility::from_code("").unwrap_or_default(), NavVisibility::AlwaysVisible);
        assert_eq!(NavVisibility::Manual.label(Locale::En), "Manual");
        assert_eq!(NavVisibility::AutoHide.label(Locale::En), "Auto-hide");
        assert_eq!(NavVisibility::AlwaysVisible.label(Locale::En), "Always visible");
        assert_eq!(NavVisibility::Manual.label(Locale::Ru), "Вручную");
    }

    #[test]
    fn visibility_maps_onto_the_widget_modes() {
        let ctx = ctx();
        ctx.run_ui(input(vec![]), |ui| {
            let mut state = NavState::default();
            state.rail.set_mode(VIEW, NavMode::Expanded);
            apply_visibility_mode(&mut state, NavVisibility::AlwaysVisible, ui);
            assert_eq!(state.mode(), NavMode::Mini, "always visible: the icon rail");

            state.rail.set_mode(VIEW, NavMode::Expanded);
            apply_visibility_mode(&mut state, NavVisibility::Manual, ui);
            assert_eq!(state.mode(), NavMode::Expanded, "manual keeps the button's choice");

            apply_visibility_mode(&mut state, NavVisibility::AutoHide, ui);
            assert_eq!(state.mode(), NavMode::Hidden, "no pointer → auto-hide hides");

            apply_visibility_mode(&mut state, NavVisibility::Manual, ui);
            assert_eq!(state.mode(), NavMode::Mini, "back to manual: the icon rail");
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn the_pointer_over_the_rail_keeps_it_with_auto_hide() {
        let ctx = ctx();
        let mut state = NavState::default();
        let over = vec![egui::Event::PointerMoved(egui::pos2(10.0, 100.0))];
        let _ = frame(&ctx, &mut state, NavVisibility::AutoHide, over);
        assert_eq!(state.mode(), NavMode::Mini);
        let away = vec![egui::Event::PointerMoved(egui::pos2(300.0, 100.0))];
        let _ = frame(&ctx, &mut state, NavVisibility::AutoHide, away);
        assert_eq!(state.mode(), NavMode::Hidden);
    }

    #[test]
    fn settings_click_is_routed_without_switching_the_section() {
        // Settings sits pinned at the bottom of the rail, on the icon axis.
        let ctx = ctx();
        let mut state = NavState::default();
        let vis = NavVisibility::AlwaysVisible;
        for _ in 0..2 {
            let _ = frame(&ctx, &mut state, vis, vec![]);
        }
        let style = crate::theme::nav_theme();
        let at = egui::pos2(style.mini_width / 2.0, SCREEN.bottom() - style.row_height / 2.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let mut got = None;
        for events in [vec![egui::Event::PointerMoved(at)], vec![button(true)], vec![button(false)]]
        {
            got = got.or(frame(&ctx, &mut state, vis, events));
        }
        assert_eq!(got, Some(NavAction::Section(NavItem::Settings)));
        assert_eq!(state.selected, NavItem::Workspace);
        assert_eq!(state.rail.selected(), Some(&NavItem::Workspace.id()));
    }
}
