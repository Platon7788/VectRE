//! Поле фильтра над таблицей и общий счёт «N из M» (UI-4, UIB-2; ADOPT-1).
//!
//! Поле — `egui_mods_core::filter_bar` (лупа, подсказка, счёт «N из M»
//! внутри поля, кнопка очистки, Esc очищает), подписи — на языке
//! интерфейса из i18n ([`labels`]). Счёт у всех отфильтрованных таблиц
//! один и тот же и на том же месте; виден, когда фильтр задан или строк
//! показано меньше, чем есть (`FilterCount::WhenFiltered` крейта): без
//! фильтра число строк — в заголовке блока или окна, и поле остаётся чистым
//! (макет). Окно «Поиск», где число находок — сам ответ, держит счёт всегда
//! (`FilterCount::Always`, [`filter_bar_always_counted`], ADOPT-2).

use egui::{Margin, Ui};
use egui_mods_core::filter_bar::{FilterBarLabels, FilterBarOptions, FilterCount, filter_bar};

use crate::i18n::{Key, Locale};

/// Отступ поля фильтра от рамки блока.
const FILTER_PAD: i8 = 4;

/// «N из M» на языке интерфейса — одна строка для всех таблиц.
#[must_use]
pub(crate) fn shown_of(loc: Locale, shown: usize, total: usize) -> String {
    loc.t(Key::TableShownOf)
        .replace("{shown}", &shown.to_string())
        .replace("{total}", &total.to_string())
}

/// Подписи поля крейта на языке `loc`: счёт — [`shown_of`] (ключ
/// `TableShownOf`), очистка — `TableFilterClear`.
#[must_use]
fn labels(loc: Locale) -> FilterBarLabels {
    FilterBarLabels {
        count: match loc {
            Locale::Ru => |shown, total| shown_of(Locale::Ru, shown, total),
            Locale::En => |shown, total| shown_of(Locale::En, shown, total),
        },
        clear: loc.t(Key::TableFilterClear),
    }
}

/// Поле фильтра на всю ширину блока со счётом `shown` из `total` внутри.
pub(crate) fn filter_bar_counted(
    ui: &mut Ui,
    loc: Locale,
    hint: &str,
    filter: &mut String,
    shown: usize,
    total: usize,
) -> egui::Response {
    counted_with(ui, loc, hint, filter, (shown, total), FilterCount::WhenFiltered)
}

/// То же, но счёт «N из M» виден и без фильтра (окно «Поиск»).
pub(crate) fn filter_bar_always_counted(
    ui: &mut Ui,
    loc: Locale,
    hint: &str,
    filter: &mut String,
    shown: usize,
    total: usize,
) -> egui::Response {
    counted_with(ui, loc, hint, filter, (shown, total), FilterCount::Always)
}

fn counted_with(
    ui: &mut Ui,
    loc: Locale,
    hint: &str,
    filter: &mut String,
    (shown, total): (usize, usize),
    count: FilterCount,
) -> egui::Response {
    egui::Frame::NONE
        .inner_margin(Margin::same(FILTER_PAD))
        .show(ui, |ui| {
            let options = FilterBarOptions {
                labels: labels(loc),
                count,
                ..FilterBarOptions::new(hint, shown, total)
            };
            filter_bar(ui, filter, options)
        })
        .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(out: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_owned(), s.shape.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_count_sits_inside_the_field_only_when_it_says_something() {
        let ctx = egui::Context::default();
        for (text, shown, total, want) in [
            ("", 10, 10, None),
            ("x", 3, 10, Some("3 из 10")),
            ("", 4, 10, Some("4 из 10")),
            ("x", 10, 10, Some("10 из 10")),
        ] {
            let mut filter = text.to_owned();
            let mut field = egui::Rect::NOTHING;
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_max_width(300.0);
                let _ = filter_bar_counted(ui, Locale::Ru, "", &mut filter, shown, total);
                field = ui.min_rect();
            });
            let all = texts(&out);
            out.drop_without_applying_deltas();
            let count = all.iter().find(|(t, _)| t.contains(" из "));
            match want {
                None => assert!(count.is_none(), "{all:?}"),
                Some(w) => {
                    let (t, r) = count.expect("a count");
                    assert_eq!(t, w);
                    assert!(field.contains_rect(*r), "inside: {r:?} in {field:?}");
                }
            }
        }
        assert_eq!(shown_of(Locale::En, 2, 7), "2 of 7");
        assert_eq!((labels(Locale::En).count)(2, 7), "2 of 7");
        assert_eq!(labels(Locale::Ru).clear, Locale::Ru.t(Key::TableFilterClear));
    }
}
