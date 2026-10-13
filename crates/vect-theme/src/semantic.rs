//! Смысловые цвета VectRE из палитры пака (UI-6, UIB-3; ADOPT-1).
//!
//! `egui_theme::ThemePalette` — хром (фон, текст, линии, акцент) и четыре
//! статуса (`ok`/`warn`/`danger`/`cta`). Роли потребителя палитра даёт
//! отдельно (ответ на наш запрос UI-6, п. 1): `SemanticTokens` — восемь
//! категориальных цветов (агенты) и «особая» роль (`special` — «упаковано»),
//! `ThemePalette::level_tint` — подложка и чернила уровня журнала. Здесь —
//! только их назначение ролям VectRE и то, чего в kit нет (сообщение
//! уровня, рамка исключения, затемнение, тосты до ADOPT-1 шага 6).
//! [`Semantic::from_palette`] строит всё из палитры активного пака, так что
//! смена пака доходит и до них.
//!
//! Правило каждого своего цвета — читаемость, а не число из кода:
//! - текст — WCAG AA 4.5:1 на своих фонах ([`TEXT`]);
//! - графика (точка агента, полоса навигатора) — 3:1 ([`GRAPHIC`],
//!   WCAG 1.4.11; категориальные цвета kit держат его на фонах пака);
//! - базовый тон сдвигается к контрастному полюсу ровно настолько, чтобы
//!   порог выполнялся (`egui_theme::readable_on`) — оттенок сохраняется.

use egui::Color32;
use egui_theme::{LogLevel, Rgba8, ThemePalette, contrast_ratio, mix, readable_on};

/// Порог контраста текста (WCAG 2.x AA).
pub const TEXT: f32 = 4.5;
/// Порог контраста графики и крупного текста (WCAG 2.x, 1.4.11).
pub const GRAPHIC: f32 = 3.0;

/// Прозрачность полосы «упаковано» под статусами навигатора: тон виден,
/// статусы ячеек поверх читаются.
const PACKED_BAND_ALPHA: u8 = 0x38;

/// Прозрачность затемнения под подсказкой перетаскивания файла.
const SCRIM_ALPHA: u8 = 160;

/// Уровень журнала: подложка плашки, текст на ней, текст сообщения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelColors {
    /// Непрозрачная подложка плашки уровня (`ThemePalette::level_tint`).
    pub badge_bg: Color32,
    /// Текст плашки: AA на подложке (`level_tint`).
    pub badge_fg: Color32,
    /// Текст сообщения строки этого уровня.
    pub message: Color32,
}

/// Заливка тоста и текст на ней.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tone {
    pub fill: Color32,
    pub ink: Color32,
}

/// Смысловые цвета VectRE из палитры пака.
#[derive(Debug, Clone, PartialEq)]
pub struct Semantic {
    /// Цвета агентов MCP (`color_of(origin)` выбирает по имени) —
    /// категориальные цвета пака (`SemanticTokens::categorical`).
    pub agents: [Color32; 8],
    /// Ячейки навигатора «упаковано» — «особая» роль пака
    /// (`SemanticTokens::special`).
    pub packed: Color32,
    /// Полоса «упаковано» под статусами навигатора.
    pub packed_band: Color32,
    /// Trace, Debug, Info, Warn, Error.
    pub levels: [LevelColors; 5],
    /// Рамка исключения окна «Отладка»: заливка (обводка — `danger`).
    pub exception_fill: Color32,
    /// Тексты в рамке исключения: заголовок, основной, вторичный — AA на
    /// заливке.
    pub exception_title: Color32,
    pub exception_ink: Color32,
    pub exception_dim: Color32,
    /// Затемнение окна под подсказкой «отпустите файл».
    pub scrim: Color32,
    /// Тосты: Info, Warn, Error.
    pub toasts: [Tone; 3],
}

impl Semantic {
    /// Смысловые цвета для палитры `p`.
    #[must_use]
    pub fn from_palette(p: &ThemePalette) -> Self {
        let panes = [p.ground, p.surface, p.well];
        let kit = p.derived_semantic();
        let special = kit.special;
        let level = |level: LogLevel, message: Rgba8| {
            let (bg, fg) = p.level_tint(level);
            LevelColors {
                badge_bg: bg.to_color32(),
                badge_fg: fg.to_color32(),
                message: readable_on(message, &panes, TEXT).to_color32(),
            }
        };
        let levels = [
            level(LogLevel::Trace, p.ink_dim),
            level(LogLevel::Debug, p.ink_dim),
            level(LogLevel::Info, p.ink),
            level(LogLevel::Warn, p.warn),
            level(LogLevel::Error, p.danger),
        ];
        // Рамка исключения — `danger`, смешанный с фоном в доле «нажатого»
        // виджета пака (`active_mix`): тёмно-красная плита, текст `ink` на
        // ней — AA.
        let exception = mix(p.ground, p.danger, p.active_mix());
        let exception_rgba = Rgba8::rgb(exception.r(), exception.g(), exception.b());
        let tone = |fill: Rgba8| Tone {
            fill: fill.to_color32(),
            ink: best_of(fill, &[p.ground, p.ink, p.cta_ink]).to_color32(),
        };
        Self {
            agents: kit.categorical.map(Rgba8::to_color32),
            packed: special.to_color32(),
            packed_band: special.alpha(PACKED_BAND_ALPHA).to_color32(),
            levels,
            exception_fill: exception,
            exception_title: readable_on(p.danger, &[exception_rgba], TEXT).to_color32(),
            exception_ink: readable_on(p.ink, &[exception_rgba], TEXT).to_color32(),
            exception_dim: readable_on(p.muted, &[exception_rgba], TEXT).to_color32(),
            scrim: p.well.alpha(SCRIM_ALPHA).to_color32(),
            toasts: [tone(p.ok), tone(p.warn), tone(p.danger)],
        }
    }
}

/// `fg`, сдвинутый к контрастному полюсу ровно настолько, чтобы читаться на
/// **каждом** из непрозрачных фонов `bgs` с контрастом `min` (тон
/// сохраняется; `egui_theme::readable_on`). Для цветов, которые строятся из
/// темы на месте (тег вкладки поверх её заливки).
#[must_use]
pub fn lift(fg: Color32, bgs: &[Color32], min: f32) -> Color32 {
    let rgba = |c: Color32| {
        let [r, g, b, a] = c.to_srgba_unmultiplied();
        Rgba8(r, g, b, a)
    };
    let bgs: Vec<Rgba8> = bgs.iter().map(|&c| rgba(c)).collect();
    readable_on(rgba(fg), &bgs, min).to_color32()
}
/// Самый контрастный к `bg` из кандидатов палитры.
fn best_of(bg: Rgba8, candidates: &[Rgba8]) -> Rgba8 {
    candidates
        .iter()
        .copied()
        .max_by(|a, b| contrast_ratio(*a, bg).total_cmp(&contrast_ratio(*b, bg)))
        .unwrap_or(bg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgba(c: Color32) -> Rgba8 {
        let [r, g, b, a] = c.to_srgba_unmultiplied();
        Rgba8(r, g, b, a)
    }

    fn p() -> ThemePalette {
        egui_theme_night_rider::PALETTE
    }

    #[test]
    fn agent_dots_and_packed_cells_are_visible_on_every_pane() {
        let p = p();
        let s = Semantic::from_palette(&p);
        for c in s.agents.iter().chain([&s.packed]) {
            for bg in [p.ground, p.surface, p.well] {
                assert!(contrast_ratio(rgba(*c), bg) >= GRAPHIC, "{c:?} on {bg:?}");
            }
        }
        let mut uniq = s.agents.to_vec();
        uniq.dedup();
        assert_eq!(uniq.len(), 8, "eight distinct agent colours");
    }

    #[test]
    fn level_badges_and_messages_read_as_text() {
        let p = p();
        let s = Semantic::from_palette(&p);
        for (l, level) in s.levels.iter().zip(LogLevel::ALL) {
            let (bg, fg) = p.level_tint(level);
            assert_eq!((l.badge_bg, l.badge_fg), (bg.to_color32(), fg.to_color32()), "kit tint");
            assert!(contrast_ratio(rgba(l.badge_fg), rgba(l.badge_bg)) >= TEXT, "{l:?}");
            for pane in [p.ground, p.surface] {
                assert!(contrast_ratio(rgba(l.message), pane) >= TEXT, "{l:?}");
            }
        }
        // Важнее — заметнее: подложка Error дальше от фона, чем у Trace.
        let far = |l: &LevelColors| contrast_ratio(rgba(l.badge_bg), p.surface);
        assert!(far(&s.levels[4]) > far(&s.levels[0]));
    }

    #[test]
    fn agents_and_packed_are_the_pack_semantic_tokens() {
        let p = p();
        let s = Semantic::from_palette(&p);
        let kit = egui_theme_night_rider::SEMANTIC;
        assert_eq!(s.agents, kit.categorical.map(Rgba8::to_color32));
        assert_eq!(s.packed, kit.special.to_color32());
    }

    #[test]
    fn toasts_and_exception_meet_their_thresholds() {
        let p = p();
        let s = Semantic::from_palette(&p);
        for t in s.toasts {
            assert!(contrast_ratio(rgba(t.ink), rgba(t.fill)) >= TEXT, "{t:?}");
        }
        for c in [s.exception_title, s.exception_ink, s.exception_dim] {
            assert!(contrast_ratio(rgba(c), rgba(s.exception_fill)) >= TEXT);
        }
    }
}
