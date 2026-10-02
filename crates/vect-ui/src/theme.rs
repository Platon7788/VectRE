//! Тонкие Color32-обёртки над палитрой Night Rider и темы виджетов, собранные
//! из той же палитры.
//!
//! Источник цветов — `egui_theme_night_rider::PACK` через `egui-theme-kit`:
//! мосты `widgets::listing_theme` / `widgets::table_theme` дают хром
//! (`bg/fg/hair/accent/selection`), а мы поверх ставим то, чего мост не
//! знает: моноширинный шрифт 12 (как у листинга), приглушённый hover α28
//! из акцента и полоса `sticky_bg`/`header_bg` тона `chrome` (глубокий
//! `well` Night Rider), а не тон карточек. Общие алиасы `ground()`, `ink()`
//! и т. п. сохранены, чтобы шелл не переписывать построчно; сами они
//! читаются из [`vect_theme::NXT_DARK`], который построен на той же
//! палитре Night Rider.

use egui::Color32;
use egui_theme_kit::ThemePalette;
use vect_theme::NXT_DARK;

/// Палитра активного пака — источник цветов для мостов виджетных тем.
/// Реестр kit собран с одним паком (`night-rider`), поэтому `default_pack`
/// всегда возвращает его; при расширении списка пришедший `id` возьмётся из
/// настроек.
#[must_use]
fn palette() -> &'static ThemePalette {
    &egui_theme_kit::default_pack().palette
}

#[must_use]
#[cfg(test)]
fn surface() -> Color32 {
    NXT_DARK.surface.to_color32()
}

#[must_use]
pub fn ground() -> Color32 {
    NXT_DARK.ground.to_color32()
}

/// Полоса каркаса (титлбар/статус-бар/шапки таблиц/sticky-заголовок): тон
/// `well` Night Rider — темнее ground/surface, отделяет каркас от контента.
#[must_use]
pub fn chrome_bg() -> Color32 {
    NXT_DARK.chrome.to_color32()
}

#[must_use]
pub fn hair() -> Color32 {
    NXT_DARK.hair.to_color32()
}

#[must_use]
pub fn ink() -> Color32 {
    NXT_DARK.ink.to_color32()
}

#[must_use]
pub fn ink_dim() -> Color32 {
    NXT_DARK.ink_dim.to_color32()
}

#[must_use]
pub fn muted() -> Color32 {
    NXT_DARK.muted.to_color32()
}

/// Зелёный «успех» палитры (тег типа образа на активной вкладке).
#[must_use]
pub fn ok() -> Color32 {
    NXT_DARK.ok.to_color32()
}

#[must_use]
pub fn warn() -> Color32 {
    NXT_DARK.warn.to_color32()
}

/// Мягкая заливка «успеха» — чип «Сохранить», когда есть несохранённое:
/// тот же `ok`, прозрачнее, чтобы иконка `ok` на нём читалась.
#[must_use]
pub fn ok_soft() -> Color32 {
    NXT_DARK.ok.alpha(48).to_color32()
}

/// Мягкая заливка «внимания» — чип «Пауза», пока идёт автоанализ.
#[must_use]
pub fn warn_soft() -> Color32 {
    NXT_DARK.warn.alpha(48).to_color32()
}

#[must_use]
pub fn danger() -> Color32 {
    NXT_DARK.danger.to_color32()
}

#[must_use]
pub fn hero_crest() -> Color32 {
    NXT_DARK.hero_crest.to_color32()
}

#[must_use]
pub fn accent() -> Color32 {
    NXT_DARK.accent.to_color32()
}

/// Мягкий hover: тот же акцент, что и выделение, но заметно прозрачнее —
/// не спорит с `selection` и остаётся видимым на `surface`.
#[must_use]
fn hover_soft() -> Color32 {
    NXT_DARK.accent.alpha(28).to_color32()
}

/// Тема таблиц `egui-vtable` (и `egui-vtree`) из палитры Night Rider.
/// База — мост `egui_theme_kit::widgets::table_theme`; сверху наши
/// доводки: шапка на полосе `chrome` (а не `surface`), hover — акцент α28
/// (мягче стандартного белого α14 из моста), шрифты чисел и подписей —
/// 12 (тот же, что у листинга и заголовков блоков).
#[must_use]
pub fn table_theme() -> egui_vtable::TableTheme {
    let mut t = egui_theme_kit::widgets::table_theme(palette());
    t.header_bg = chrome_bg();
    t.hover = hover_soft();
    t.font_mono = egui::FontId::monospace(12.0);
    t.font_ui = egui::FontId::proportional(12.0);
    // Bridge selection is accent @ alpha 70 in dark mode — that reads
    // as a solid blue slab across multi-row selection in the Console
    // and drowns the level-badge tint underneath. 42/255 keeps the
    // "you are here" cue but lets the level bg and row content
    // breathe through it.
    t.selection = NXT_DARK.accent.alpha(42).to_color32();
    t
}

/// Тема листинга `egui-listing` из палитры Night Rider. База — мост
/// `egui_theme_kit::widgets::listing_theme` (хром + семантика токенов из
/// пресета `dark()`); сверху наши доводки: `sticky_bg` — полоса `chrome`
/// (а не `surface`), hover — акцент α28 (мост даёт белый α14),
/// моноширинный шрифт 12 — тот же, что был у старого вида.
#[must_use]
pub fn listing_theme() -> egui_listing::ListingTheme {
    let mut t = egui_theme_kit::widgets::listing_theme(palette());
    t.sticky_bg = chrome_bg();
    t.hover = hover_soft();
    t.font_family = egui::FontFamily::Monospace;
    t
}

/// RV-H H7: тема `egui-hex` — мост палитры Night Rider; шрифт ячеек —
/// моноширинный шрифт приложения, как у листинга.
#[must_use]
pub fn hex_theme() -> egui_hex::HexTheme {
    egui_theme_kit::widgets::hex_theme(palette())
}

/// Тема полосы вкладок `egui-tabs` из палитры Night Rider с одним
/// override поверх моста: `accent` (базовая заливка активной вкладки)
/// получает alpha ≈ 75%, чтобы полоса содержимого просвечивала под
/// вкладкой мягче — visual weight active-таба падает, но подсветка
/// остаётся читаемой на тёмной шапке.
///
/// Мост `egui_theme_kit::widgets::tab_theme` держит остальные слоты
/// (strip_bg, text_muted, точки-статусы) — единственную точку правды
/// по палитре не смещаем.
#[must_use]
pub fn tab_theme() -> egui_tabs::TabTheme {
    let mut t = egui_theme_kit::widgets::tab_theme(palette());
    // `accent` в mesh-заливке идёт как есть (без premultiplied
    // conversion): alpha работает буквально как opacity. 0xC0 =
    // 75% — заметно, что вкладка «дышит», но не «растворяется».
    let a = t.accent;
    t.accent = egui::Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), 0xC0);
    t
}

/// Тема модалок `egui-modal` (подтверждения, хаб проекта, предложение
/// анализа) — мост `egui_theme_kit::widgets::modal_theme` как есть: карточка
/// `ground`, основное действие `cta`, опасное — `danger` палитры, а не
/// умолчание крейта (чистый красный `from_visuals`).
#[must_use]
pub fn modal_theme() -> &'static egui_modal::ModalTheme {
    static THEME: std::sync::LazyLock<egui_modal::ModalTheme> =
        std::sync::LazyLock::new(|| egui_theme_kit::widgets::modal_theme(palette()));
    &THEME
}

/// Тема инструментальных окон `egui-window` — мост
/// `egui_theme_kit::widgets::window_theme` как есть: тело `surface`,
/// заголовок `well`, рамка `hair`. Статическая: `WindowPanel::theme` берёт
/// ссылку на время жизни панели.
#[must_use]
pub fn window_theme() -> &'static egui_window::WindowTheme {
    static THEME: std::sync::LazyLock<egui_window::WindowTheme> =
        std::sync::LazyLock::new(|| egui_theme_kit::widgets::window_theme(palette()));
    &THEME
}

/// Тема панели профайлера `egui-prof` (F11) — мост kit без доводок: панель
/// живёт в своём окне, её таблицы и вкладки берут те же мосты, что наши.
#[must_use]
pub fn prof_theme() -> egui_prof::ProfTheme {
    egui_theme_kit::widgets::prof_theme(palette())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vect_theme::NXT_DARK;

    #[test]
    fn modal_and_window_themes_are_the_night_rider_bridges() {
        let m = modal_theme();
        let p = palette();
        assert_eq!(m.danger, p.danger.to_color32(), "danger — палитры, не чистый красный");
        assert_ne!(m.danger, Color32::from_rgb(0xFF, 0, 0));
        assert_eq!(m.primary, p.cta.to_color32());
        assert_eq!(m.card_fill, ground());
        assert_eq!(m.title_color, ink());
        let w = window_theme();
        assert_eq!(w.body_bg, Some(surface()));
        assert_eq!(w.title_bg, Some(chrome_bg()));
        assert_eq!(w.border, Some(hair()));
        assert_eq!(w.text, Some(ink()));
    }

    #[test]
    fn aliases_come_from_night_rider_via_nxt_dark() {
        // `NXT_DARK` пересобран из `egui_theme_night_rider::PALETTE` —
        // алиасы обязаны читаться из него, а не из старых литералов E-NxT.
        // Заодно ловим кейс, когда апстрим Night Rider поменяет цвет: у нас
        // не должно остаться забытой копии.
        let p = palette();
        assert_eq!(ground(), NXT_DARK.ground.to_color32());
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
        // Стальной акцент Night Rider — обязательный признак пака.
        assert_eq!(accent(), Color32::from_rgb(0x47, 0x6B, 0xA2));
    }

    #[test]
    fn listing_theme_is_the_kit_bridge_with_our_own_sticky_hover_and_font() {
        // Хром и семантика токенов приходят через мост
        // `egui_theme_kit::widgets::listing_theme`; наши поверх — `sticky_bg`
        // на полосе `chrome`, hover — акцент α28 и моноширинный шрифт 12.
        let t = listing_theme();
        let bridged = egui_theme_kit::widgets::listing_theme(palette());
        assert_eq!(t.bg, bridged.bg);
        assert_eq!(t.fg, bridged.fg);
        assert_eq!(t.hair, bridged.hair);
        assert_eq!(t.accent, bridged.accent);
        assert_eq!(t.selection, bridged.selection);
        assert_eq!(t.addr, bridged.addr);
        assert_eq!(t.bytes, bridged.bytes);
        assert_eq!(t.arrow_active, bridged.arrow_active);
        assert_eq!(t.progress, bridged.progress);
        assert_eq!(t.bookmark, bridged.bookmark);
        // Семантика токенов — из `dark()` крейта, мост её оставил на месте.
        // Исключение: `plain` мост перекрывает на `p.ink` (обычный текст
        // должен совпадать с ink палитры, а не с независимым `dark.plain`).
        let dark = egui_listing::ListingTheme::dark();
        for (ours, theirs) in [
            (t.mnemonic, dark.mnemonic),
            (t.register, dark.register),
            (t.immediate, dark.immediate),
            (t.address, dark.address),
            (t.symbol, dark.symbol),
            (t.label, dark.label),
            (t.string, dark.string),
            (t.keyword, dark.keyword),
            (t.punct, dark.punct),
            (t.comment, dark.comment),
            (t.function, dark.function),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(t.plain, palette().ink.to_color32(), "plain overridden to palette ink");
        // Наши доводки.
        assert_eq!(t.sticky_bg, chrome_bg(), "sticky — полоса каркаса, не карточка");
        assert_eq!(t.hover, hover_soft());
        assert_eq!(t.font_family, egui::FontFamily::Monospace);
        assert_eq!(t.font(12.0), egui::FontId::monospace(12.0));
    }

    #[test]
    fn table_theme_is_the_kit_bridge_with_our_own_header_hover_and_fonts() {
        let t = table_theme();
        let bridged = egui_theme_kit::widgets::table_theme(palette());
        assert_eq!(t.bg, bridged.bg);
        assert_eq!(t.fg, bridged.fg);
        assert_eq!(t.fg_dim, bridged.fg_dim);
        assert_eq!(t.hair, bridged.hair);
        assert_eq!(t.accent, bridged.accent);
        // Наши доводки.
        assert_eq!(t.header_bg, chrome_bg());
        assert_eq!(t.hover, hover_soft());
        assert_eq!(t.font_mono, egui::FontId::monospace(12.0));
        assert_eq!(t.font_ui, egui::FontId::proportional(12.0));
        // Selection мы приглушаем над мостовым значением, чтобы синяя
        // плита не забивала level-badge под ней. См. table_theme().
        assert_eq!(t.selection, NXT_DARK.accent.alpha(42).to_color32());
        assert_ne!(t.selection, bridged.selection, "must be softer than bridge");
    }
}
