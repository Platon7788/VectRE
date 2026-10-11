//! Смысловые цвета VectRE, которых нет в палитре пака (UI-6, UIB-3).
//!
//! `egui_theme::ThemePalette` — хром (фон, текст, линии, акцент) и четыре
//! статуса (`ok`/`warn`/`danger`/`cta`). Категориальных цветов (агенты),
//! «упаковано» (секции упаковщика / протектора), подложек уровней журнала
//! и прочих смысловых ролей в нём нет, и у kit нет способа добавить свои
//! токены к палитре — запрос в `egui-custom-mods/docs/VECTRE-FEEDBACK.md`
//! (UI-6, п. 1). Пока его нет, такие цвета живут **здесь и только здесь**:
//! [`Semantic::from_palette`] строит их из палитры активного пака, так что
//! смена пака доходит и до них.
//!
//! Правило каждого цвета — читаемость, а не число из кода:
//! - текст — WCAG AA 4.5:1 на своих фонах ([`TEXT`]);
//! - графика (точка агента, полоса навигатора, линия сплиттера) — 3:1
//!   ([`GRAPHIC`], WCAG 1.4.11);
//! - базовый тон сдвигается к контрастному полюсу ровно настолько, чтобы
//!   порог выполнялся (`egui_theme::readable_on`) — оттенок сохраняется.

use egui::Color32;
use egui_theme::{Rgba8, ThemePalette, contrast_ratio, mix, readable_on};

/// Порог контраста текста (WCAG 2.x AA).
pub const TEXT: f32 = 4.5;
/// Порог контраста графики и крупного текста (WCAG 2.x, 1.4.11).
pub const GRAPHIC: f32 = 3.0;

/// Восемь различимых тонов агентов (категориальные, не статусы): синий,
/// оранжевый, фиолетовый, зелёный, малиновый, оливковый, бирюзовый,
/// коричневый. Тон — устойчивый признак агента в журнале, на листинге и в
/// тостах; яркость подгоняется под фон пака в [`Semantic::from_palette`].
const AGENT_HUES: [Rgba8; 8] = [
    Rgba8::rgb(0x4E, 0xA8, 0xDE),
    Rgba8::rgb(0xE0, 0x8A, 0x3C),
    Rgba8::rgb(0x9C, 0x6A, 0xDE),
    Rgba8::rgb(0x4C, 0xB8, 0x7A),
    Rgba8::rgb(0xD8, 0x5A, 0x7A),
    Rgba8::rgb(0xC8, 0xB8, 0x40),
    Rgba8::rgb(0x40, 0xB8, 0xB0),
    Rgba8::rgb(0xB0, 0x80, 0x60),
];

/// «Упаковано»: magenta — привычный знак IDA и x64dbg для «не прямой код»,
/// глаз находит такие секции, не читая имён.
const PACKED_HUE: Rgba8 = Rgba8::rgb(0xA0, 0x50, 0xE0);

/// Прозрачность полосы «упаковано» под статусами навигатора: тон виден,
/// статусы ячеек поверх читаются.
const PACKED_BAND_ALPHA: u8 = 0x38;

/// Прозрачность затемнения под подсказкой перетаскивания файла.
const SCRIM_ALPHA: u8 = 160;

/// Уровень журнала: подложка плашки, текст на ней, текст сообщения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelColors {
    /// Полупрозрачная подложка плашки уровня (поверх фона строки).
    pub badge_bg: Color32,
    /// Текст плашки: AA на подложке поверх `ground` и `surface`.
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
    /// Цвета агентов MCP (`color_of(origin)` выбирает по имени).
    pub agents: [Color32; 8],
    /// Ячейки навигатора «упаковано».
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
    /// Сплиттер панелей: покой, наведение, перетаскивание.
    pub splitter: [Color32; 3],
    /// Тосты: Info, Warn, Error.
    pub toasts: [Tone; 3],
}

impl Semantic {
    /// Смысловые цвета для палитры `p`.
    #[must_use]
    pub fn from_palette(p: &ThemePalette) -> Self {
        let panes = [p.ground, p.surface, p.well];
        let graphic = |hue: Rgba8| readable_on(hue, &panes, GRAPHIC).to_color32();
        let agents = AGENT_HUES.map(graphic);
        let packed = readable_on(PACKED_HUE, &panes, GRAPHIC);
        let level = |tint: Rgba8, alpha: u8, fg: Rgba8, message: Rgba8| {
            let bg = tint.alpha(alpha);
            let under = [bg.over(p.ground), bg.over(p.surface)];
            LevelColors {
                badge_bg: bg.to_color32(),
                badge_fg: readable_on(fg, &under, TEXT).to_color32(),
                message: readable_on(message, &panes, TEXT).to_color32(),
            }
        };
        // Подложки уровней растут по важности: шёпот у Trace, заметная
        // плашка у Error. Альфы — доли от выделения пака (`selection_alpha`),
        // чтобы плашки не спорили с выделенной строкой.
        let sel = u16::from(p.selection_alpha());
        let part = |n: u16| u8::try_from(sel * n / 10).unwrap_or(u8::MAX);
        let levels = [
            level(p.hair, part(6), p.muted, p.ink_dim),
            level(p.accent, part(6), p.ink_dim, p.ink_dim),
            level(p.accent, part(10), p.selection_ink, p.ink),
            level(p.warn, part(12), p.warn, p.warn),
            level(p.danger, part(14), p.danger, p.danger),
        ];
        // Рамка исключения — `danger`, смешанный с фоном в доле «нажатого»
        // виджета пака (`active_mix`): тёмно-красная плита, текст `ink` на
        // ней — AA.
        let exception = mix(p.ground, p.danger, p.active_mix());
        let exception_rgba = Rgba8::rgb(exception.r(), exception.g(), exception.b());
        let rest = readable_on(p.hair, &panes, GRAPHIC);
        let tone = |fill: Rgba8| Tone {
            fill: fill.to_color32(),
            ink: best_of(fill, &[p.ground, p.ink, p.cta_ink]).to_color32(),
        };
        Self {
            agents,
            packed: packed.to_color32(),
            packed_band: packed.alpha(PACKED_BAND_ALPHA).to_color32(),
            levels,
            exception_fill: exception,
            exception_title: readable_on(p.danger, &[exception_rgba], TEXT).to_color32(),
            exception_ink: readable_on(p.ink, &[exception_rgba], TEXT).to_color32(),
            exception_dim: readable_on(p.muted, &[exception_rgba], TEXT).to_color32(),
            scrim: p.well.alpha(SCRIM_ALPHA).to_color32(),
            splitter: [rest.to_color32(), mix(rest, p.accent, 0.5), p.accent.to_color32()],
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
        for l in s.levels {
            let bg = rgba(l.badge_bg);
            for under in [p.ground, p.surface] {
                let fill = bg.over(under);
                assert!(contrast_ratio(rgba(l.badge_fg), fill) >= TEXT, "{l:?}");
            }
            for pane in [p.ground, p.surface] {
                assert!(contrast_ratio(rgba(l.message), pane) >= TEXT, "{l:?}");
            }
        }
        // Важнее — заметнее: альфа подложки не убывает к Error.
        let alphas: Vec<u8> = s.levels.iter().map(|l| l.badge_bg.a()).collect();
        assert!(alphas.windows(2).all(|w| w[0] <= w[1]), "{alphas:?}");
    }

    #[test]
    fn toasts_exception_and_splitter_meet_their_thresholds() {
        let p = p();
        let s = Semantic::from_palette(&p);
        for t in s.toasts {
            assert!(contrast_ratio(rgba(t.ink), rgba(t.fill)) >= TEXT, "{t:?}");
        }
        for c in [s.exception_title, s.exception_ink, s.exception_dim] {
            assert!(contrast_ratio(rgba(c), rgba(s.exception_fill)) >= TEXT);
        }
        let [rest, hover, active] = s.splitter;
        assert!(contrast_ratio(rgba(rest), p.ground) >= GRAPHIC, "rest line visible");
        assert!(
            contrast_ratio(rgba(rest), p.ground) < contrast_ratio(p.ink_dim, p.ground),
            "rest line stays quieter than secondary text"
        );
        assert_ne!(hover, rest);
        assert_eq!(active, p.accent.to_color32());
    }
}
