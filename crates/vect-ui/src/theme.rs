//! Тема приложения одним объектом (UI-6, UIB-3, вердикт D1b разведки B).
//!
//! [`UiTheme`] держит всё, что окно берёт из темы: наши
//! токены палитры пака ([`vect_theme::Tokens`]), смысловые цвета VectRE
//! ([`vect_theme::Semantic`] — агенты, «упаковано», уровни журнала, …) и
//! темы всех виджетов (`egui_theme_kit::WidgetThemes` с нашими правками в
//! одной функции [`widget_themes`]). Объект строится **один раз** на палитру
//! и пересобирается только при её смене ([`install`]); каждый кадр мост не
//! зовётся ни в одном месте.
//!
//! Доступ — [`current`]: `&'static UiTheme` за неоспариваемым чтением
//! `RwLock`. Объект прошлой палитры при смене не освобождается (ссылки на
//! него могли уйти в окна текущего кадра — `egui-window` держит тему
//! ссылкой на время жизни панели): смена палитры — действие пользователя,
//! объект — единицы килобайт, утечка ограничена числом смен.
//!
//! Пак не переключается: kit собран с одним `night-rider`, выбора пака у
//! владельца нет (D1: полный `ActiveTheme` — отдельным шагом, если
//! владелец попросит светлую тему). [`install`] уже готов к смене.

use std::sync::{PoisonError, RwLock};

use egui::Color32;
use egui_theme_kit::ThemePalette;
use egui_theme_kit::widgets::WidgetThemes;
use vect_theme::{Semantic, Tokens};

/// Размер шрифта таблиц (чисел и подписей) — тот же 12, что у листинга.
const TABLE_FONT: f32 = 12.0;

/// Тема окна: токены пака, смысловые цвета, темы виджетов.
#[derive(Debug)]
pub struct UiTheme {
    pub tokens: Tokens,
    pub sem: Semantic,
    pub widgets: WidgetThemes,
}

impl UiTheme {
    /// Собрать тему из токенов (палитра — [`Tokens::palette`]).
    #[must_use]
    pub fn new(tokens: &Tokens) -> Self {
        let palette = tokens.palette();
        Self {
            sem: Semantic::from_palette(&palette),
            widgets: widget_themes(&palette, tokens),
            tokens: *tokens,
        }
    }
}

/// Темы виджетов: мосты kit из палитры и наши правки — **только здесь**.
///
/// - таблицы: шапка на полосе `well` (у моста — `surface`), шрифты чисел и
///   подписей 12 (как у листинга). Выделение и hover — токены пака
///   (`selection_fill` α70, `hover_overlay`): прежнее приглушённое
///   выделение α42 владелец счёл слишком слабым (UI-4, Ctrl+A);
/// - листинг: `sticky_bg` — полоса `well`, моноширинное семейство;
/// - граф: текст узлов — `ink` / `ink_dim` палитры;
/// - вкладки: без шва `seam` (пара пресету `compact()`, запрос UI-1), точка
///   «не сохранено» — `cta_ink`, текст пака на `cta` (= акцент): у
///   `compact()` вкладка залита акцентом (неактивная — приглушённым), и
///   точка цвета акцента на ней не читалась (чек-лист 22.2).
#[must_use]
fn widget_themes(p: &ThemePalette, t: &Tokens) -> WidgetThemes {
    let mut w = WidgetThemes::from_palette(p);
    let well = p.well.to_color32();
    w.table.header_bg = well;
    w.table.font_mono = egui::FontId::monospace(TABLE_FONT);
    w.table.font_ui = egui::FontId::proportional(TABLE_FONT);
    w.listing.sticky_bg = well;
    w.listing.font_family = egui::FontFamily::Monospace;
    w.graph.text = t.ink.to_color32();
    w.graph.text_dim = t.ink_dim.to_color32();
    w.tabs.seam = Color32::TRANSPARENT;
    w.tabs.dot_dirty = p.cta_ink.to_color32();
    w
}

static CURRENT: RwLock<Option<&'static UiTheme>> = RwLock::new(None);

/// Текущая тема. Первый вызов строит тему Night Rider (её же ставит
/// [`install`] при старте окна).
#[must_use]
pub fn current() -> &'static UiTheme {
    if let Some(t) = *CURRENT.read().unwrap_or_else(PoisonError::into_inner) {
        return t;
    }
    publish(&startup_tokens())
}

/// Токены пака, с которым окно стартует: пак по умолчанию реестра kit
/// (собран с одним `night-rider`). Когда появится выбор пака, сюда придёт
/// id из настроек (`egui_theme_kit::by_id_or_default`).
#[must_use]
pub fn startup_tokens() -> Tokens {
    Tokens::from_palette(&egui_theme_kit::default_pack().palette)
}

/// Применить токены к контексту (`Visuals`) и сделать их текущей темой.
/// Та же палитра — объект не пересобирается.
pub fn install(ctx: &egui::Context, tokens: &Tokens) {
    vect_theme::apply(ctx, tokens);
    publish(tokens);
}

/// Опубликовать тему `tokens`: та же, что текущая, — ничего не строится;
/// иначе новый объект (прежний остаётся жить, см. описание модуля).
fn publish(tokens: &Tokens) -> &'static UiTheme {
    let mut slot = CURRENT.write().unwrap_or_else(PoisonError::into_inner);
    match *slot {
        Some(t) if t.tokens == *tokens => t,
        _ => {
            let fresh: &'static UiTheme = Box::leak(Box::new(UiTheme::new(tokens)));
            *slot = Some(fresh);
            fresh
        }
    }
}

/// Токены текущей темы.
#[must_use]
pub fn tokens() -> &'static Tokens {
    &current().tokens
}

/// Смысловые цвета текущей темы.
#[must_use]
pub fn sem() -> &'static Semantic {
    &current().sem
}

#[must_use]
#[cfg(test)]
fn surface() -> Color32 {
    tokens().surface.to_color32()
}

#[must_use]
pub fn ground() -> Color32 {
    tokens().ground.to_color32()
}

/// Полоса каркаса (титлбар/статус-бар/шапки таблиц/sticky-заголовок): тон
/// `well` — темнее ground/surface, отделяет каркас от контента.
#[must_use]
pub fn chrome_bg() -> Color32 {
    tokens().chrome.to_color32()
}

#[must_use]
pub fn hair() -> Color32 {
    tokens().hair.to_color32()
}

#[must_use]
pub fn ink() -> Color32 {
    tokens().ink.to_color32()
}

#[must_use]
pub fn ink_dim() -> Color32 {
    tokens().ink_dim.to_color32()
}

#[must_use]
pub fn muted() -> Color32 {
    tokens().muted.to_color32()
}

/// Зелёный «успех» палитры (тег типа образа на активной вкладке).
#[must_use]
pub fn ok() -> Color32 {
    tokens().ok.to_color32()
}

#[must_use]
pub fn warn() -> Color32 {
    tokens().warn.to_color32()
}

/// Мягкая заливка «успеха» — чип «Сохранить», когда есть несохранённое:
/// тот же `ok`, прозрачнее, чтобы иконка `ok` на нём читалась.
#[must_use]
pub fn ok_soft() -> Color32 {
    tokens().ok.alpha(48).to_color32()
}

/// Мягкая заливка «внимания» — чип «Пауза», пока идёт автоанализ.
#[must_use]
pub fn warn_soft() -> Color32 {
    tokens().warn.alpha(48).to_color32()
}

#[must_use]
pub fn danger() -> Color32 {
    tokens().danger.to_color32()
}

#[must_use]
pub fn hero_crest() -> Color32 {
    tokens().hero_crest.to_color32()
}

#[must_use]
pub fn accent() -> Color32 {
    tokens().accent.to_color32()
}

/// Текст на заливке `cta` / акценте (чип во включённом состоянии).
#[must_use]
pub fn cta_ink() -> Color32 {
    tokens().cta_ink.to_color32()
}

/// Тема таблиц `egui-vtable` (и `egui-vtree`).
#[must_use]
pub fn table_theme() -> &'static egui_vtable::TableTheme {
    &current().widgets.table
}

/// Тема листинга `egui-listing`.
#[must_use]
pub fn listing_theme() -> &'static egui_listing::ListingTheme {
    &current().widgets.listing
}

/// Тема `egui-hex`.
#[must_use]
pub fn hex_theme() -> &'static egui_hex::HexTheme {
    &current().widgets.hex
}

/// Тема графов `egui-graph` (CFG, поток перекрёстных ссылок).
#[must_use]
pub fn graph_theme() -> &'static egui_graph::GraphTheme {
    &current().widgets.graph
}

/// Тема полосы вкладок `egui-tabs` в паре с пресетом `compact()`
/// (`sample_tabs`).
#[must_use]
pub fn tab_theme() -> &'static egui_tabs::TabTheme {
    &current().widgets.tabs
}

/// Тема модалок `egui-modal`: карточка `ground`, основное действие `cta`,
/// опасное — `danger` палитры.
#[must_use]
pub fn modal_theme() -> &'static egui_modal::ModalTheme {
    &current().widgets.modal
}

/// Тема инструментальных окон `egui-window`: тело `surface`, заголовок
/// `well`, рамка `hair`.
#[must_use]
pub fn window_theme() -> &'static egui_window::WindowTheme {
    &current().widgets.window
}

/// Тема панели профайлера `egui-prof`.
#[must_use]
pub fn prof_theme() -> &'static egui_prof::ProfTheme {
    &current().widgets.prof
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod guard;
