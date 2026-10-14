use super::*;
use egui_mods_core::color::contrast_ratio;
use vect_theme::NXT_DARK;

fn palette() -> ThemePalette {
    egui_theme_kit::default_pack().palette
}

#[test]
fn the_theme_object_is_built_once_and_shared() {
    let a = current();
    let b = current();
    assert!(std::ptr::eq(a, b), "one object, not a rebuild per call");
    assert!(std::ptr::eq(table_theme(), &a.widgets.table));
    assert!(std::ptr::eq(window_theme(), &a.widgets.window));
    // Та же палитра — `install` объект не пересобирает.
    let ctx = egui::Context::default();
    install(&ctx, &NXT_DARK);
    assert!(std::ptr::eq(current(), a));
    assert_eq!(ctx.global_style().visuals.panel_fill, ground());
}

#[test]
fn modal_and_window_themes_are_the_night_rider_bridges() {
    let m = modal_theme();
    let p = palette();
    // Заливки кнопок — те, что даёт мост кита (с 2026-10-13 — заливки под
    // светлые чернила: `accent_fill`, `status_fill`, а не цвета текста
    // палитры, egui-custom-mods `a2e0fa1`), не чистый красный egui.
    let kit = egui_theme_kit::widgets::modal_theme(&p);
    assert_eq!(m.danger, kit.danger, "danger — моста палитры");
    assert_ne!(m.danger, egui::Color32::RED, "не чистый красный");
    assert_eq!(m.primary, kit.primary);
    assert_eq!(m.card_fill, ground());
    assert_eq!(m.title_color, ink());
    // SET-1: компактный заголовок «как у окна» на той же подложке `well`,
    // что заголовок инструментальных окон.
    assert_eq!(m.header, egui_modal::ModalHeader::Window);
    assert_eq!(m.title_bg, chrome_bg());
    // Сплиттер хаба (`egui_docking::splitter`) красится как сплиттеры
    // основных панелей.
    let d = dock_theme();
    assert_eq!([d.splitter, d.splitter_hover, d.splitter_active], splitter());
    let w = window_theme();
    assert_eq!(w.body_bg, Some(surface()));
    assert_eq!(w.title_bg, Some(chrome_bg()));
    assert_eq!(w.border, Some(hair()));
    assert_eq!(w.text, Some(ink()));
}

#[test]
fn aliases_come_from_night_rider() {
    let p = palette();
    assert_eq!(ground(), p.ground.to_color32());
    assert_eq!(surface(), p.surface.to_color32());
    assert_eq!(chrome_bg(), p.well.to_color32(), "chrome — тон well");
    assert_eq!(hair(), p.hair.to_color32());
    assert_eq!(ink(), p.ink.to_color32());
    assert_eq!(ink_dim(), p.ink_dim.to_color32());
    assert_eq!(muted(), p.muted.to_color32());
    assert_eq!(accent(), p.accent.to_color32());
    assert_eq!(warn(), p.warn.to_color32());
    assert_eq!(danger(), p.danger.to_color32());
}

#[test]
fn listing_theme_is_the_kit_bridge_with_our_sticky_and_font() {
    let t = listing_theme();
    let bridged = egui_theme_kit::widgets::listing_theme(&palette());
    assert_eq!(t.bg, bridged.bg);
    assert_eq!(t.fg, bridged.fg);
    assert_eq!(t.accent, bridged.accent);
    assert_eq!(t.selection, bridged.selection);
    assert_eq!(t.hover, bridged.hover, "hover — токен пака `hover_overlay`");
    assert_eq!(t.mnemonic, bridged.mnemonic);
    assert_eq!(t.plain, palette().ink.to_color32());
    assert_eq!(t.sticky_bg, chrome_bg(), "sticky — полоса каркаса, не карточка");
    assert_eq!(t.font(12.0), egui::FontId::monospace(12.0));
}

#[test]
fn table_theme_takes_selection_and_hover_from_the_pack() {
    let t = table_theme();
    let p = palette();
    let bridged = egui_theme_kit::widgets::table_theme(&p);
    assert_eq!(t.bg, bridged.bg);
    assert_eq!(t.fg, bridged.fg);
    assert_eq!(t.hair, bridged.hair);
    assert_eq!(t.drop_target, bridged.drop_target);
    assert_eq!((t.check_fill, t.check_mark), (bridged.check_fill, bridged.check_mark));
    // UI-6: выделение — `selection_fill` пака (α70), не приглушённое α42.
    assert_eq!(t.selection, p.selection_fill());
    assert_eq!(t.hover, p.hover_overlay());
    // Наши правки.
    assert_eq!(t.header_bg, chrome_bg());
    assert_eq!(t.font_mono, egui::FontId::monospace(12.0));
    assert_eq!(t.font_ui, egui::FontId::proportional(12.0));
}

/// Чек-лист 22.2: точка «не сохранено» читается и на активной вкладке, и
/// на неактивной, в покое и под курсором — тема ленты — мост kit под нашу
/// конфигурацию (`tab_theme_for`, ADOPT-1), без шва.
#[test]
fn the_dirty_dot_reads_on_active_and_inactive_tabs() {
    let t = tab_theme();
    let p = palette();
    let bridged = egui_theme_kit::widgets::tab_theme_for(&p, &crate::sample_tabs::strip_config());
    assert_eq!(t.dot_dirty, bridged.dot_dirty);
    assert_eq!(t.accent, bridged.accent);
    assert_eq!(t.seam, Color32::TRANSPARENT);
    for active in [true, false] {
        for hover in [0.0, 1.0] {
            let fill = t.colored_fill(t.accent, active, hover);
            let c = contrast_ratio(t.dot_dirty, fill);
            assert!(c >= 3.0, "dirty dot {c:.2}:1 on {fill:?}");
            let ink = contrast_ratio(t.text_on_dark, fill);
            assert!(ink >= 4.5, "tab text {ink:.2}:1 on {fill:?}");
        }
    }
}

/// ADOPT-1: включённый чип — заливка `accent_fill`, текст `on_accent` (AA).
#[test]
fn an_on_chip_reads_on_the_accent_fill() {
    let p = palette();
    assert_eq!(accent_fill(), p.accent_fill().to_color32());
    assert_eq!(on_accent(), p.on_accent().to_color32());
    assert!(contrast_ratio(on_accent(), accent_fill()) >= 4.5);
    assert_eq!(splitter(), egui_theme_kit::widgets::splitter_colors(&p));
}

#[test]
fn graph_theme_is_the_bridge_with_palette_text() {
    let g = graph_theme();
    assert_eq!(g.text, ink());
    assert_eq!(g.text_dim, ink_dim());
}
