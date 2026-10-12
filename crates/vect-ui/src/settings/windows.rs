//! `[windows]` — UI-7 (UIA-2): геометрия инструментальных окон уровня
//! программы между запусками.
//!
//! Тип в памяти — официальный снимок крейта [`WindowState`] (тот, что
//! отдают `WindowPanel::state` / `WindowResponse::requested_state` и берёт
//! `WindowPanel::set_state`). Фича `serde` крейта не нужна: формат `.app`
//! не serde (только строки, логические и целые), а с ней крейт хранит
//! состояние в `ctx.data` как persisted — с оговоркой README о `TypeId`.
//!
//! В файле — целые точки (логические px), по ключу окна:
//!
//! ```text
//! [windows]
//! console.x = 120
//! console.y = 80
//! console.w = 640
//! console.h = 420
//! graph.collapsed = true
//! ```
//!
//! `collapsed` / `maximized` пишутся только когда `true`; «закрыто»
//! (`was_closed`) не хранится — какие окна открыты при старте, программа не
//! помнит и до UI-7. Неположительный размер или неполная пара координат —
//! «не задано» (так же поступает крейт); запись совсем без геометрии
//! отбрасывается. Незнакомые ключи окон **сохраняются** (до
//! [`WINDOWS_MAX`]): сборка другой ветки или старая версия не стирает
//! раскладку окон, которых не знает; ключи с неверным именем или полем
//! отбрасываются.

use std::collections::BTreeMap;

use egui::{Pos2, Vec2, pos2, vec2};
use egui_window::WindowState;

use super::format::{Document, Value};

/// Имя секции.
pub const SECTION: &str = "windows";

/// Сколько окон держит секция: испорченный файл не растит её без меры.
pub const WINDOWS_MAX: usize = 64;

/// Предел координаты и стороны окна, px (как у `[layout]`).
pub const COORD_MAX: f32 = 16_384.0;

/// Запомненная геометрия окон по стабильному ключу окна.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WindowsSettings {
    entries: BTreeMap<String, WindowState>,
}

impl WindowsSettings {
    /// Запомненное состояние окна `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<WindowState> {
        self.entries.get(key).copied()
    }

    /// Все записи в порядке ключей (проверки).
    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = (&str, WindowState)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), *v))
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Запомнить снимок окна (в виде, в каком он ляжет в файл). `true` —
    /// запись изменилась и настройки надо сохранить; снимок без геометрии,
    /// неверный ключ или полная секция — `false`.
    pub fn remember(&mut self, key: &str, state: WindowState) -> bool {
        let state = persisted(state);
        if !is_window_key(key) || (state.pos.is_none() && state.size.is_none()) {
            return false;
        }
        if self.entries.get(key) == Some(&state) {
            return false;
        }
        if !self.entries.contains_key(key) && self.entries.len() >= WINDOWS_MAX {
            return false;
        }
        self.entries.insert(key.to_owned(), state);
        true
    }

    /// Прочитать секцию; чего нет — пусто, никогда не ошибка.
    #[must_use]
    pub fn from_document(doc: &Document) -> Self {
        #[derive(Default)]
        struct Raw {
            x: Option<i64>,
            y: Option<i64>,
            w: Option<i64>,
            h: Option<i64>,
            collapsed: bool,
            maximized: bool,
        }
        let mut raw: BTreeMap<&str, Raw> = BTreeMap::new();
        for (key, value) in doc.entries(SECTION) {
            let Some((window, field)) = key.rsplit_once('.') else { continue };
            if !is_window_key(window) {
                continue;
            }
            let r = raw.entry(window).or_default();
            match (field, value) {
                ("x", Value::Int(n)) => r.x = Some(*n),
                ("y", Value::Int(n)) => r.y = Some(*n),
                ("w", Value::Int(n)) => r.w = Some(*n),
                ("h", Value::Int(n)) => r.h = Some(*n),
                ("collapsed", Value::Bool(b)) => r.collapsed = *b,
                ("maximized", Value::Bool(b)) => r.maximized = *b,
                _ => {}
            }
        }
        let mut out = Self::default();
        for (window, r) in raw {
            let pos = r.x.zip(r.y).map(|(x, y)| pos2(x as f32, y as f32));
            let size = r.w.zip(r.h).map(|(w, h)| vec2(w as f32, h as f32));
            let state = WindowState {
                pos,
                size,
                collapsed: r.collapsed,
                maximized: r.maximized,
                ..WindowState::default()
            };
            let _ = out.remember(window, state);
        }
        out
    }

    /// Записать секцию (только непустую).
    pub fn write(&self, doc: &mut Document) {
        for (key, s) in &self.entries {
            let mut int = |field: &str, v: f32| {
                doc.set(SECTION, &format!("{key}.{field}"), Value::Int(v as i64));
            };
            if let Some(p) = s.pos {
                int("x", p.x);
                int("y", p.y);
            }
            if let Some(v) = s.size {
                int("w", v.x);
                int("h", v.y);
            }
            if s.collapsed {
                doc.set(SECTION, &format!("{key}.collapsed"), Value::Bool(true));
            }
            if s.maximized {
                doc.set(SECTION, &format!("{key}.maximized"), Value::Bool(true));
            }
        }
    }
}

/// Снимок в том виде, в каком он живёт в файле: целые точки в пределах
/// [`COORD_MAX`], неконечное и неположительное — «не задано», без
/// `was_closed`. Сравнение «изменилось ли» идёт по этому виду: дробные
/// доли пикселя не будят запись.
#[must_use]
pub fn persisted(s: WindowState) -> WindowState {
    let coord = |v: f32| v.round().clamp(-COORD_MAX, COORD_MAX);
    let side = |v: f32| v.round().clamp(1.0, COORD_MAX);
    WindowState {
        pos: s
            .pos
            .filter(|p| p.x.is_finite() && p.y.is_finite())
            .map(|p| Pos2::new(coord(p.x), coord(p.y))),
        size: s
            .size
            .filter(|v| v.x.is_finite() && v.y.is_finite() && v.x > 0.0 && v.y > 0.0)
            .map(|v| Vec2::new(side(v.x), side(v.y))),
        collapsed: s.collapsed,
        maximized: s.maximized,
        ..WindowState::default()
    }
}

/// Ключ окна: `[a-z0-9_]`, 1..=64 символа.
fn is_window_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::format::{parse, serialize};

    fn state(pos: [f32; 2], size: [f32; 2]) -> WindowState {
        WindowState { pos: Some(pos.into()), size: Some(size.into()), ..WindowState::default() }
    }

    #[test]
    fn round_trip_through_the_file_text() {
        let mut w = WindowsSettings::default();
        assert!(w.remember("console", state([120.4, 80.6], [640.0, 420.2])));
        let graph = WindowState {
            collapsed: true,
            maximized: true,
            ..state([-30.0, 40.0], [700.0, 500.0])
        };
        assert!(w.remember("graph", graph));
        let mut doc = Document::new();
        w.write(&mut doc);
        let text = serialize(&doc);
        assert!(text.contains("console.x = 120\n"), "{text}");
        assert!(text.contains("console.y = 81\n"), "{text}");
        assert!(text.contains("graph.collapsed = true\n"), "{text}");
        assert!(!text.contains("console.collapsed"), "false flags are not written: {text}");
        let back = WindowsSettings::from_document(&parse(&text).unwrap());
        assert_eq!(back, w);
        assert_eq!(back.get("console"), Some(state([120.0, 81.0], [640.0, 420.0])));
    }

    #[test]
    fn the_same_rounded_state_is_not_a_change() {
        let mut w = WindowsSettings::default();
        assert!(w.remember("hex", state([100.0, 80.0], [640.0, 420.0])));
        assert!(!w.remember("hex", state([100.2, 79.8], [640.3, 419.9])));
        let closed = WindowState { was_closed: true, ..state([100.0, 80.0], [640.0, 420.0]) };
        assert!(!w.remember("hex", closed), "closing alone is not geometry");
        assert!(w.remember("hex", state([101.0, 80.0], [640.0, 420.0])));
    }

    #[test]
    fn invalid_geometry_is_unset_and_an_empty_entry_is_dropped() {
        let doc = parse(
            "[windows]\nhex.x = 10\nhex.y = 20\nhex.w = 0\nhex.h = 300\n\
             c.w = -5\nc.h = 10\nc.x = 1\n\
             big.x = 99999999\nbig.y = -99999999\nbig.w = 99999999\nbig.h = 5\n",
        )
        .unwrap();
        let w = WindowsSettings::from_document(&doc);
        assert_eq!(
            w.get("hex"),
            Some(WindowState { pos: Some(pos2(10.0, 20.0)), ..WindowState::default() })
        );
        assert_eq!(w.get("c"), None, "half a position and a negative size — nothing usable");
        assert_eq!(w.get("big"), Some(state([COORD_MAX, -COORD_MAX], [COORD_MAX, 5.0])));
        let mut nan = WindowsSettings::default();
        let bad = WindowState {
            pos: Some(pos2(f32::NAN, 1.0)),
            size: Some(vec2(f32::INFINITY, 2.0)),
            ..WindowState::default()
        };
        assert!(!nan.remember("x", bad));
    }

    #[test]
    fn a_file_without_the_section_loads_empty() {
        let doc = parse("[meta]\nschema = 1\n").unwrap();
        assert!(WindowsSettings::from_document(&doc).is_empty());
        let mut out = Document::new();
        WindowsSettings::default().write(&mut out);
        assert!(!serialize(&out).contains("[windows]"));
    }

    #[test]
    fn unknown_windows_are_kept_and_malformed_keys_dropped() {
        let doc = parse(
            "[windows]\nfuture_window.x = 5\nfuture_window.y = 6\nfuture_window.colour = \"red\"\n\
             Bad-Key.x = 1\nBad-Key.y = 1\nnodot = 3\nhex.x = \"10\"\nhex.y = 4\n",
        )
        .unwrap();
        let w = WindowsSettings::from_document(&doc);
        let keys: Vec<&str> = w.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["future_window"], "unknown field ignored, the window kept");
    }

    #[test]
    fn the_section_is_bounded() {
        let mut w = WindowsSettings::default();
        for i in 0..WINDOWS_MAX {
            assert!(w.remember(&format!("w{i}"), state([0.0, 0.0], [10.0, 10.0])));
        }
        assert!(!w.remember("one_more", state([0.0, 0.0], [10.0, 10.0])));
        assert!(w.remember("w0", state([1.0, 0.0], [10.0, 10.0])), "known keys still update");
    }
}
