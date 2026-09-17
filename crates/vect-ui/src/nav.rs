//! Left navigation rail. An icon-only vertical strip: 42 px expanded, and a
//! thin 14 px sliver when collapsed. Section names are never drawn as text —
//! they surface as hover tooltips, so the rail stays narrow. Holds just
//! [`NavState`]: the selected section and the collapsed flag.
//!
//! # Focus / selection style
//!
//! The selected item is **not** filled with an accent tint — instead its
//! icon is animated up from [`ICON_SIZE_NORMAL`] to [`ICON_SIZE_SELECTED`]
//! and painted in that item's semantic hue ([`NavItem::icon_tint`]),
//! lifting slightly toward `ink` so hover/selection stay readable on
//! `chrome`. Hover on an unselected item animates halfway up. Same
//! size idiom the borderless title bar uses for the window buttons:
//! no fill chrome, just a slightly emphatic glyph that reads as
//! "you are here".
//!
//! # Collapse toggle
//!
//! Both ends of the rail carry a chevron button — the top and the bottom
//! do the exact same thing (toggle `collapsed`), so an operator's
//! mouse doesn't have to travel to the header just to pin the rail
//! open. Direction of the chevron mirrors the state: `«` in expanded
//! mode (click to collapse), `»` in collapsed mode (click to expand).

use egui::{
    Align2, CornerRadius, FontId, Frame, Panel, Rect, Response, Sense, Stroke, Ui, Vec2, pos2,
};
use egui_material_icons::MaterialIcon;
use egui_material_icons::icons::{
    ICON_ABC, ICON_ACCOUNT_TREE, ICON_ALT_ROUTE, ICON_DATA_OBJECT, ICON_FOLDER, ICON_GRID_VIEW,
    ICON_KEYBOARD_DOUBLE_ARROW_LEFT, ICON_KEYBOARD_DOUBLE_ARROW_RIGHT, ICON_MEMORY, ICON_SETTINGS,
};
use vect_theme::{Rgba8, Tokens};

use crate::i18n::{Key, Locale};

/// Expanded rail width — wide enough for one centred icon, nothing more.
const RAIL_WIDTH: f32 = 30.0;
/// Collapsed sliver width — a grab strip, clickable to reopen.
const COLLAPSED_WIDTH: f32 = 14.0;

/// Height of the top and bottom chevron toggle rows.
const TOGGLE_HEIGHT: f32 = 30.0;
/// Height of each icon row.
const ITEM_HEIGHT: f32 = 40.0;

/// Base icon glyph size in points. ~17% down from the original 18px —
/// the narrower 30px rail has less room either side of the glyph.
const ICON_SIZE_NORMAL: f32 = 15.0;
/// Icon glyph size when the item is fully selected (focused). Slightly
/// larger than the base — 22 % — so the eye finds the current section
/// without any background chrome.
const ICON_SIZE_SELECTED: f32 = 18.0;
/// Toggle chevron glyph size.
const TOGGLE_ICON_SIZE: f32 = 12.0;

/// Hover / selection animation duration (seconds). Fast — the operator
/// should not feel a lag between click and visual confirmation.
const ANIM_DURATION: f32 = 0.12;

/// Pixel margin past the rail's right edge that still counts as
/// "pointer over the nav" for [`apply_visibility_mode`]. Small buffer
/// against jittery pointer motion near the border.
const AUTO_HIDE_HYSTERESIS: f32 = 6.0;

/// One entry in the nav rail. `all()` drives iteration in one place so
/// adding a section is a single-line change.
///
/// VectRE sections, not E-NxT Home/Bots. Workspace is the current analysis
/// (Functions + image tabs + listing/graph/C/hex/xrefs/search).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavItem {
    /// Current analysis tiles.
    Workspace,
    /// Image library (`.vectre` / PE tabs).
    Project,
    /// Strings query (placeholder until a later task).
    Strings,
    /// Types query (placeholder until a later task).
    Types,
    /// App-wide settings. Click opens the Settings modal; does not
    /// switch `NavState::selected` to Settings.
    Settings,
}

/// Click from the left rail: section jump or workspace tool toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavAction {
    Section(NavItem),
    ToggleGraph,
    ToggleHex,
    ToggleXrefs,
}

/// Which floating tool windows are open (for rail icon emphasis).
#[derive(Debug, Clone, Copy, Default)]
pub struct ToolToggles {
    pub graph: bool,
    pub hex: bool,
    pub xrefs: bool,
    /// Graph / Hex / Xrefs only when a project is open.
    pub enabled: bool,
}

impl NavItem {
    #[must_use]
    pub const fn all() -> &'static [NavItem] {
        &[NavItem::Workspace, NavItem::Project, NavItem::Strings, NavItem::Types, NavItem::Settings]
    }

    /// The Material Symbols glyph for this section. Carries its own font
    /// family, so it renders from the icon face regardless of the ambient
    /// text font.
    #[must_use]
    pub const fn icon(self) -> MaterialIcon {
        match self {
            NavItem::Workspace => ICON_GRID_VIEW,
            NavItem::Project => ICON_FOLDER,
            NavItem::Strings => ICON_ABC,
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
            NavItem::Strings => Key::NavStrings,
            NavItem::Types => Key::NavTypes,
            NavItem::Settings => Key::NavSettings,
        })
    }

    /// Semantic icon hue from the shared token set. Each section keeps a
    /// distinct colour so the rail is not a column of muted grey glyphs.
    #[must_use]
    pub const fn icon_tint(self, tokens: &Tokens) -> Rgba8 {
        match self {
            NavItem::Workspace => tokens.accent,
            NavItem::Project => tokens.warn,
            NavItem::Strings => tokens.hero_crest,
            NavItem::Types => tokens.ok,
            NavItem::Settings => tokens.danger,
        }
    }
}

/// How the left rail behaves when the user is not interacting with it.
/// Persisted under `[application] nav_visibility` in `VectRE.app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavVisibility {
    /// Rail auto-collapses when the pointer leaves the column.
    AutoHide,
    /// Chevron toggles drive collapse. Default.
    #[default]
    Manual,
    /// Rail pinned open; chevrons hidden.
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
    /// can fall back to [`NavVisibility::Manual`].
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

pub struct NavState {
    pub selected: NavItem,
    pub collapsed: bool,
}

impl Default for NavState {
    fn default() -> Self {
        Self { selected: NavItem::Workspace, collapsed: false }
    }
}

/// Apply the visibility policy to a [`NavState`] and report whether the
/// manual collapse toggles should render this frame.
///
/// * `AlwaysVisible` pins `collapsed = false` and hides both toggles.
/// * `AutoHide` sets `collapsed = !pointer_over_nav_column` on every frame.
/// * `Manual` leaves `collapsed` alone and shows the toggles.
///
/// Returns whether [`show`] should draw the top + bottom chevrons.
pub fn apply_visibility_mode(state: &mut NavState, mode: NavVisibility, ui: &Ui) -> bool {
    match mode {
        NavVisibility::AlwaysVisible => {
            state.collapsed = false;
            false
        }
        NavVisibility::Manual => true,
        NavVisibility::AutoHide => {
            let current_width = if state.collapsed { COLLAPSED_WIDTH } else { RAIL_WIDTH };
            let over_nav = ui.input(|i| {
                i.pointer
                    .hover_pos()
                    .map(|p| p.x <= current_width + AUTO_HIDE_HYSTERESIS)
                    .unwrap_or(false)
            });
            state.collapsed = !over_nav;
            false
        }
    }
}

/// A [`FontId`] that renders `icon`'s glyph at `size` from its icon family.
fn icon_font(icon: MaterialIcon, size: f32) -> FontId {
    FontId::new(size, icon.font_family())
}

/// Draw the nav rail. Returns the [`NavItem`] the user clicked this
/// frame, if any — the caller (`App::ui`) decides how to route the click.
///
/// Regular section items switch `state.selected` when the caller
/// receives them; [`NavItem::Settings`] is the one exception — the
/// caller opens the settings modal instead of switching sections, so
/// this function never mutates `state.selected` itself.
///
/// `collapse_toggle_visible` gates whether the top + bottom chevron
/// buttons render.
#[must_use]
pub fn show(
    ui: &mut Ui,
    tokens: &Tokens,
    state: &mut NavState,
    collapse_toggle_visible: bool,
    locale: Locale,
    tools: ToolToggles,
) -> Option<NavAction> {
    let width = if state.collapsed { COLLAPSED_WIDTH } else { RAIL_WIDTH };

    let mut clicked: Option<NavAction> = None;
    Panel::left("vect_nav")
        .resizable(false)
        .exact_size(width)
        .frame(
            Frame::NONE
                .fill(tokens.chrome.to_color32())
                .stroke(Stroke::new(1.0, tokens.hair.to_color32())),
        )
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            if state.collapsed {
                collapsed_strip(ui, tokens, state, locale);
                return;
            }

            if collapse_toggle_visible && chevron_button(ui, tokens, false, locale).clicked() {
                state.collapsed = true;
            }

            ui.add_space(4.0);

            for &item in NavItem::all() {
                let selected = state.selected == item;
                if nav_icon(ui, tokens, item, selected, locale).clicked() {
                    clicked = Some(NavAction::Section(item));
                }
            }

            ui.add_space(8.0);
            {
                let sep = ui.available_rect_before_wrap();
                let x0 = sep.left() + 6.0;
                let x1 = sep.right() - 6.0;
                if x1 > x0 {
                    ui.painter().hline(
                        x0..=x1,
                        sep.top(),
                        Stroke::new(1.0, tokens.hair.to_color32()),
                    );
                }
            }
            ui.add_space(8.0);

            if tool_icon(
                ui,
                tokens,
                ICON_ACCOUNT_TREE,
                tools.graph,
                tools.enabled,
                tokens.accent.to_color32(),
                locale.t(crate::i18n::Key::PaneGraph),
                "F3",
                locale.t(crate::i18n::Key::HubSamplesNeedProject),
            )
            .clicked()
            {
                clicked = Some(NavAction::ToggleGraph);
            }
            if tool_icon(
                ui,
                tokens,
                ICON_MEMORY,
                tools.hex,
                tools.enabled,
                tokens.warn.to_color32(),
                locale.t(crate::i18n::Key::PaneHex),
                "F4",
                locale.t(crate::i18n::Key::HubSamplesNeedProject),
            )
            .clicked()
            {
                clicked = Some(NavAction::ToggleHex);
            }
            if tool_icon(
                ui,
                tokens,
                ICON_ALT_ROUTE,
                tools.xrefs,
                tools.enabled,
                tokens.ok.to_color32(),
                locale.t(crate::i18n::Key::XrefsHeader),
                "F5",
                locale.t(crate::i18n::Key::HubSamplesNeedProject),
            )
            .clicked()
            {
                clicked = Some(NavAction::ToggleXrefs);
            }

            if collapse_toggle_visible {
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    if chevron_button(ui, tokens, false, locale).clicked() {
                        state.collapsed = true;
                    }
                });
            }
        });
    clicked
}

/// One chevron button (top or bottom). `collapsed_direction=true` paints
/// a right-facing chevron (visible in the collapsed sliver, where a
/// click expands the rail); `false` paints the left-facing one used in
/// the expanded rail's top + bottom rows.
fn chevron_button(
    ui: &mut Ui,
    tokens: &Tokens,
    collapsed_direction: bool,
    locale: Locale,
) -> Response {
    let size = Vec2::new(ui.available_width(), TOGGLE_HEIGHT);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), ANIM_DURATION);
    let painter = ui.painter_at(rect);
    if hover_t > 0.0 {
        let a = (140.0 * hover_t) as u8;
        painter.rect_filled(rect, CornerRadius::ZERO, tokens.hair.alpha(a).to_color32());
    }
    let icon = if collapsed_direction {
        ICON_KEYBOARD_DOUBLE_ARROW_RIGHT
    } else {
        ICON_KEYBOARD_DOUBLE_ARROW_LEFT
    };
    let size_now = TOGGLE_ICON_SIZE + hover_t * 2.0;
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon.codepoint,
        icon_font(icon, size_now),
        tokens.muted.to_color32(),
    );
    let hint = locale.t(if collapsed_direction { Key::NavExpand } else { Key::NavCollapse });
    resp.on_hover_text(hint)
}

/// One icon row in the expanded rail. Selection is signalled by a
/// slightly larger icon in the item's semantic hue — no background
/// fill, no left-side bar. Hover interpolates half-way toward the
/// selected size so the affordance reads even before a click.
fn tool_icon(
    ui: &mut Ui,
    tokens: &Tokens,
    icon: MaterialIcon,
    on: bool,
    enabled: bool,
    on_color: egui::Color32,
    tip: &str,
    shortcut: &str,
    need_project: &str,
) -> Response {
    let size = Vec2::new(ui.available_width(), ITEM_HEIGHT);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let hover_t = if enabled {
        ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), ANIM_DURATION)
    } else {
        0.0
    };
    let on_t = ui.ctx().animate_bool_with_time(resp.id.with("on"), on && enabled, ANIM_DURATION);
    let boost = on_t.max(hover_t * 0.5);
    let icon_size = ICON_SIZE_NORMAL + (ICON_SIZE_SELECTED - ICON_SIZE_NORMAL) * boost;
    let muted = tokens.muted.to_color32();
    let hue = if !enabled {
        egui::Color32::from_rgba_unmultiplied(muted.r(), muted.g(), muted.b(), 90)
    } else if on {
        on_color
    } else {
        muted
    };
    let fg = if enabled {
        lerp_color(hue, tokens.ink.to_color32(), boost * 0.35)
    } else {
        hue
    };
    let painter = ui.painter_at(rect);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon.codepoint,
        icon_font(icon, icon_size),
        fg,
    );
    if enabled {
        resp.on_hover_text(format!("{tip} ({shortcut})"))
    } else {
        resp.on_hover_text(need_project)
    }
}

fn nav_icon(
    ui: &mut Ui,
    tokens: &Tokens,
    item: NavItem,
    selected: bool,
    locale: Locale,
) -> Response {
    let size = Vec2::new(ui.available_width(), ITEM_HEIGHT);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), ANIM_DURATION);
    let sel_t = ui.ctx().animate_bool_with_time(resp.id.with("sel"), selected, ANIM_DURATION);

    let boost = sel_t.max(hover_t * 0.5);
    let icon_size = ICON_SIZE_NORMAL + (ICON_SIZE_SELECTED - ICON_SIZE_NORMAL) * boost;

    // Keep the semantic hue at all times so the rail stays multicolored.
    // Selected/hover only grow the glyph and lift a little toward ink.
    let hue = item.icon_tint(tokens).to_color32();
    let fg = lerp_color(hue, tokens.ink.to_color32(), boost * 0.35);

    let painter = ui.painter_at(rect);
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        item.icon().codepoint,
        icon_font(item.icon(), icon_size),
        fg,
    );
    resp.on_hover_text(item.label(locale))
}

/// The collapsed 14 px sliver: a click target that reopens the rail,
/// plus a small right-chevron so operators know it's the toggle.
fn collapsed_strip(ui: &mut Ui, tokens: &Tokens, state: &mut NavState, locale: Locale) {
    let (rect, resp) = ui.allocate_exact_size(ui.available_size(), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered(), ANIM_DURATION);
    let painter = ui.painter_at(rect);
    if hover_t > 0.0 {
        let a = (160.0 * hover_t) as u8;
        painter.rect_filled(rect, CornerRadius::ZERO, tokens.hair.alpha(a).to_color32());
    }
    let tick = Rect::from_min_size(pos2(rect.left(), rect.top() + 6.0), Vec2::new(2.0, 18.0));
    painter.rect_filled(tick, CornerRadius::ZERO, tokens.accent.to_color32());
    painter.text(
        pos2(rect.center().x, rect.center().y),
        Align2::CENTER_CENTER,
        ICON_KEYBOARD_DOUBLE_ARROW_RIGHT.codepoint,
        icon_font(ICON_KEYBOARD_DOUBLE_ARROW_RIGHT, TOGGLE_ICON_SIZE),
        tokens.muted.to_color32(),
    );
    if resp.clicked() {
        state.collapsed = false;
    }
    let _ = resp.on_hover_text(locale.t(Key::NavExpand));
}

/// Linear interpolation between two `Color32` values in the sRGB space.
/// The rail's hover/select lift (semantic hue → a little `ink`) does
/// not need perceptual (Oklab) accuracy — both endpoints are already
/// bright on `chrome`, so channel-wise lerp reads fine.
fn lerp_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let ap = a.to_array();
    let bp = b.to_array();
    egui::Color32::from_rgba_unmultiplied(
        lerp(ap[0], bp[0], t),
        lerp(ap[1], bp[1], t),
        lerp(ap[2], bp[2], t),
        lerp(ap[3], bp[3], t),
    )
}

fn lerp(a: u8, b: u8, t: f32) -> u8 {
    let af = f32::from(a);
    let bf = f32::from(b);
    (af + (bf - af) * t).round().clamp(0.0, 255.0) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lists_every_section() {
        assert_eq!(NavItem::all().len(), 5);
        for &item in NavItem::all() {
            assert!(!item.label(Locale::En).is_empty());
            assert!(!item.label(Locale::Ru).is_empty());
        }
    }

    #[test]
    fn nav_icon_tints_are_distinct_semantic_tokens() {
        let tokens = &vect_theme::NXT_DARK;
        assert_eq!(NavItem::Workspace.icon_tint(tokens), tokens.accent);
        assert_eq!(NavItem::Project.icon_tint(tokens), tokens.warn);
        assert_eq!(NavItem::Strings.icon_tint(tokens), tokens.hero_crest);
        assert_eq!(NavItem::Types.icon_tint(tokens), tokens.ok);
        assert_eq!(NavItem::Settings.icon_tint(tokens), tokens.danger);
        let tints: Vec<_> = NavItem::all().iter().map(|item| item.icon_tint(tokens)).collect();
        for (i, a) in tints.iter().enumerate() {
            for b in tints.iter().skip(i + 1) {
                assert_ne!(a, b, "each nav icon must keep its own hue");
            }
        }
        assert_ne!(NavItem::Workspace.icon_tint(tokens), tokens.ink);
        assert_ne!(NavItem::Workspace.icon_tint(tokens), tokens.muted);
    }

    #[test]
    fn default_state_is_workspace_expanded() {
        let s = NavState::default();
        assert_eq!(s.selected, NavItem::Workspace);
        assert!(!s.collapsed);
    }

    #[test]
    fn nav_order_is_workspace_project_strings_types_settings() {
        let all = NavItem::all();
        assert_eq!(all[0], NavItem::Workspace);
        assert_eq!(all[1], NavItem::Project);
        assert_eq!(all[2], NavItem::Strings);
        assert_eq!(all[3], NavItem::Types);
        assert_eq!(all[4], NavItem::Settings);
    }

    #[test]
    fn collapse_flag_toggles_without_a_window() {
        let mut s = NavState::default();
        assert!(!s.collapsed);
        s.collapsed = true;
        assert!(s.collapsed);
        s.collapsed = false;
        assert!(!s.collapsed);
    }

    #[test]
    fn lerp_endpoints_match_and_midpoint_is_average() {
        assert_eq!(lerp(0, 100, 0.0), 0);
        assert_eq!(lerp(0, 100, 1.0), 100);
        assert_eq!(lerp(0, 100, 0.5), 50);
    }

    #[test]
    fn nav_visibility_codes_roundtrip() {
        for &v in NavVisibility::all() {
            assert_eq!(NavVisibility::from_code(v.code()), Some(v));
            assert!(!v.label(Locale::En).is_empty());
            assert!(!v.label(Locale::Ru).is_empty());
        }
        assert_eq!(NavVisibility::from_code("bogus"), None);
        assert_eq!(NavVisibility::from_code("").unwrap_or_default(), NavVisibility::Manual);
        assert_eq!(NavVisibility::Manual.label(Locale::En), "Manual");
        assert_eq!(NavVisibility::AutoHide.label(Locale::En), "Auto-hide");
        assert_eq!(NavVisibility::AlwaysVisible.label(Locale::En), "Always visible");
        assert_eq!(NavVisibility::Manual.label(Locale::Ru), "Вручную");
    }

    #[test]
    fn visibility_mode_without_a_window() {
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let mut state = NavState { selected: NavItem::Workspace, collapsed: true };
            let toggles = apply_visibility_mode(&mut state, NavVisibility::AlwaysVisible, ui);
            assert!(!toggles);
            assert!(!state.collapsed);

            state.collapsed = true;
            let toggles = apply_visibility_mode(&mut state, NavVisibility::Manual, ui);
            assert!(toggles);
            assert!(state.collapsed);

            let toggles = apply_visibility_mode(&mut state, NavVisibility::AutoHide, ui);
            assert!(!toggles);
            assert!(state.collapsed, "no pointer → auto-hide collapses");
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn paints_expanded_and_collapsed_without_a_window() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let tokens = &vect_theme::NXT_DARK;
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let mut state = NavState::default();
            let clicked = show(ui, tokens, &mut state, true, Locale::En, ToolToggles::default());
            assert!(clicked.is_none());
            assert!(!state.collapsed);
        })
        .drop_without_applying_deltas();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            let mut state = NavState { selected: NavItem::Workspace, collapsed: true };
            let _ = show(ui, tokens, &mut state, true, Locale::Ru, ToolToggles::default());
            assert!(state.collapsed);
        })
        .drop_without_applying_deltas();
    }
}
