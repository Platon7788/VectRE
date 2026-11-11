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

/// Тема окна: токены пака, смысловые цвета, темы виджетов и выводы kit из
/// палитры, которые окно рисует само.
#[derive(Debug)]
pub struct UiTheme {
    pub tokens: Tokens,
    pub sem: Semantic,
    pub widgets: WidgetThemes,
    /// Заливка под акцентный контент и чернила на ней
    /// (`ThemePalette::accent_fill` / `on_accent`): чип во включённом
    /// состоянии.
    pub accent_fill: Color32,
    pub on_accent: Color32,
    /// UI-POP: скин всплывающих слоёв — меню, подсказок, панелей (мост kit
    /// `overlay_skin`, тот же, что у тем листинга, hex и дока).
    pub overlay: egui_mods_core::overlay::OverlaySkin,
}

impl UiTheme {
    /// Собрать тему из токенов (палитра — [`Tokens::palette`]).
    #[must_use]
    pub fn new(tokens: &Tokens) -> Self {
        let palette = tokens.palette();
        Self {
            sem: Semantic::from_palette(&palette),
            widgets: widget_themes(&palette, tokens),
            accent_fill: palette.accent_fill().to_color32(),
            on_accent: palette.on_accent().to_color32(),
            overlay: egui_theme_kit::widgets::overlay_skin(&palette),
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
/// - вкладки: мост под нашу конфигурацию ленты (`tab_theme_for`, пресет
///   `compact()` с цветной заливкой): без шва, заливка — `accent_fill`,
///   затемнённый до 4.5:1 с чернилами, точка «не сохранено» — `cta_ink`,
///   поднятый до 3:1 на всех заливках (чек-лист 22.2);
/// - модалки (SET-1): заголовок «как у окна» (`ModalHeader::Window`) —
///   полоса 26 px на подложке `well`, как у `egui-window`. Все модалки
///   программы (хаб, решения, вопросы, подтверждения) берут тему отсюда
///   ([`modal_theme`]) и выглядят как инструментальные окна.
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
    w.tabs = egui_theme_kit::widgets::tab_theme_for(p, &crate::sample_tabs::strip_config());
    w.modal.header = egui_modal::ModalHeader::Window;
    // UI-M2: рейка навигации — полоса каркаса `chrome`, как заголовок и
    // строка состояния; рейка значков 30 px, строки 40 px, значок 15 pt
    // (метрики прежней рейки), подписанная панель (`Manual`) — 180 px.
    w.nav.bg = t.chrome.to_color32();
    w.nav.mini_width = 30.0;
    w.nav.row_height = 40.0;
    w.nav.icon_size = 15.0;
    w.nav.header_height = 30.0;
    w.nav.width = 180.0;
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
    let theme = publish(tokens);
    // UI-POP: рамка всплывающих слоёв, которые рисует egui сам (выпадающие
    // меню `egui-menu`, списки `ComboBox`), — та же, что у скина меню и
    // подсказок ([`overlay_skin`]).
    ctx.all_styles_mut(|s| popup_frame_from_skin(&mut s.visuals, &theme.overlay));
    // Цвета ролей значков (`egui_icons::IconRole`) — мост kit из палитры.
    theme.widgets.icons.install(ctx);
}

/// Рамка всплывающего слоя egui (`Frame::popup`: заливка, линия, тень,
/// скругление меню) — из скина оверлеев. У kit `Visuals` пака заливка окна
/// — `ground`, у скина — `surface`: без этого меню главного меню и списки
/// `ComboBox` отличались бы от наших меню и подсказок. Окон `egui::Window`
/// программа не рисует (окна — `egui-window`, модалки — `egui-modal`, у
/// каждого своя тема), поэтому `window_*` трогает только всплывающие слои.
pub fn popup_frame_from_skin(v: &mut egui::Visuals, skin: &egui_mods_core::overlay::OverlaySkin) {
    v.window_fill = skin.bg;
    v.window_stroke = egui::Stroke::new(1.0, skin.border);
    v.popup_shadow = skin.shadow;
    v.menu_corner_radius = egui::CornerRadius::same(skin.corner);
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

/// Заливка под акцентный контент — чип во включённом состоянии
/// (`ThemePalette::accent_fill`: `cta`, если на нём читается текст, иначе
/// акцент, затемнённый до 4.5:1).
#[must_use]
pub fn accent_fill() -> Color32 {
    current().accent_fill
}

/// Текст на [`accent_fill`].
#[must_use]
pub fn on_accent() -> Color32 {
    current().on_accent
}

/// UI-POP: скин всплывающих слоёв (меню, подсказки, панели) — `crate::overlay`.
#[must_use]
pub fn overlay_skin() -> &'static egui_mods_core::overlay::OverlaySkin {
    &current().overlay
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

/// Тема редактора кода панели C (`code-editor`, мост kit
/// `code_editor_theme`: скин оверлеев, цвета ссылок и вхождений, классы
/// токенов не ниже 4.5:1 на фоне пака).
#[must_use]
pub fn code_editor_theme() -> &'static code_editor::EditorTheme {
    &current().widgets.code_editor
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

/// Цвет из данных пользователя (маркер листинга, сохранённый в проекте как
/// `Color32::to_array`) — не литерал темы: им владеет пользователь.
#[must_use]
pub fn stored_color([r, g, b, a]: [u8; 4]) -> Color32 {
    Color32::from_rgba_premultiplied(r, g, b, a)
}

/// Тема уведомлений `egui-toast` (мост kit: карточка `ground`, полоса
/// вида — статус палитры, кнопка — `cta`).
#[must_use]
pub fn toast_theme() -> &'static egui_toast::ToastTheme {
    &current().widgets.toast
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

/// Тема `egui-docking` — у нас только для отдельных сплиттеров
/// (`egui_docking::splitter`: основные панели — DOCK-1, хаб проектов —
/// SET-1): цвета линии — мост kit `splitter_colors` (покой, наведение,
/// перетаскивание).
#[must_use]
pub fn dock_theme() -> &'static egui_docking::DockTheme {
    &current().widgets.dock
}

/// Тема левой рейки `egui-nav` (мост kit `nav_theme` с правками
/// [`widget_themes`]).
#[must_use]
pub fn nav_theme() -> &'static egui_nav::NavStyle {
    &current().widgets.nav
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
