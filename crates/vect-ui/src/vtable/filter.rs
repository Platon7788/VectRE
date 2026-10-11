//! Поле фильтра над таблицей и общий счёт «N из M» (UI-4, UIB-2).
//!
//! Счёт у всех отфильтрованных таблиц один и тот же: тем же текстом
//! ([`shown_of`]) и на том же месте — справа **внутри** поля фильтра, слева
//! от лупы ([`filter_bar_counted`]). Виден, когда фильтр что-то скрывает или
//! задан: без фильтра число строк — в заголовке блока или окна, и поле
//! остаётся чистым (макет). До UI-4 счёт жил в трёх местах трёх видов:
//! подсказкой поля (`N / M`, не видно без наведения), меткой справа от поля
//! («Поиск») и строкой состояния («Строки»).

use egui::{Margin, Ui};
use egui_material_icons::icons::ICON_SEARCH;

use crate::i18n::{Key, Locale};
use crate::theme::muted;

/// Отступ поля фильтра от рамки блока.
const FILTER_PAD: i8 = 4;
/// Место под лупу справа внутри поля: текст под неё не заходит.
const FILTER_ICON_W: i8 = 20;
/// Зазор между текстом поля и счётом.
const COUNT_GAP: f32 = 8.0;

/// «N из M» на языке интерфейса — одна строка для всех таблиц.
#[must_use]
pub(crate) fn shown_of(loc: Locale, shown: usize, total: usize) -> String {
    loc.t(Key::TableShownOf)
        .replace("{shown}", &shown.to_string())
        .replace("{total}", &total.to_string())
}

/// Поле фильтра по макету: на всю ширину блока, лупа — справа **внутри**
/// поля (поверх `TextEdit`, по правому краю его rect), счёт «N из M» —
/// слева от лупы, когда фильтр задан (`active`) или строк показано меньше,
/// чем есть (флажки видов, длина); иначе поле чистое.
pub(crate) fn filter_bar_counted(
    ui: &mut Ui,
    loc: Locale,
    hint: &str,
    filter: &mut String,
    active: bool,
    shown: usize,
    total: usize,
) -> egui::Response {
    let count = (active || shown != total).then(|| shown_of(loc, shown, total));
    field(ui, hint, filter, count)
}

fn field(ui: &mut Ui, hint: &str, filter: &mut String, count: Option<String>) -> egui::Response {
    let font = egui::TextStyle::Body.resolve(ui.style());
    let count = count.map(|text| ui.painter().layout_no_wrap(text, font, muted()));
    let count_w = count.as_ref().map_or(0.0, |g| g.size().x + COUNT_GAP);
    let right = f32::from(FILTER_ICON_W) + count_w;
    egui::Frame::NONE
        .inner_margin(Margin::same(FILTER_PAD))
        .show(ui, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(filter)
                    .hint_text(hint)
                    .desired_width(ui.available_width())
                    .margin(Margin {
                        left: 4,
                        right: right.round().clamp(0.0, 127.0) as i8,
                        top: 2,
                        bottom: 2,
                    }),
            );
            let rect = resp.rect;
            let painter = ui.painter_at(rect);
            painter.text(
                egui::pos2(rect.right() - 5.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                ICON_SEARCH.codepoint,
                egui::FontId::new(13.0, ICON_SEARCH.font_family()),
                muted(),
            );
            if let Some(galley) = count {
                let x = rect.right() - f32::from(FILTER_ICON_W) - galley.size().x;
                let y = rect.center().y - galley.size().y / 2.0;
                painter.galley(egui::pos2(x, y), galley, muted());
            }
            resp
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
    fn the_count_sits_inside_the_field_left_of_the_magnifier_only_when_it_says_something() {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        for (active, shown, total, want) in [
            (false, 10, 10, None),
            (true, 3, 10, Some("3 из 10")),
            (false, 4, 10, Some("4 из 10")),
            (true, 10, 10, Some("10 из 10")),
        ] {
            let mut filter = if active { "x".to_owned() } else { String::new() };
            let mut field = egui::Rect::NOTHING;
            let out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ui.set_max_width(300.0);
                field =
                    filter_bar_counted(ui, Locale::Ru, "", &mut filter, active, shown, total).rect;
            });
            let all = texts(&out);
            out.drop_without_applying_deltas();
            let count = all.iter().find(|(t, _)| t.contains(" из "));
            match want {
                None => assert!(count.is_none(), "{all:?}"),
                Some(w) => {
                    let (t, r) = count.expect("a count");
                    assert_eq!(t, w);
                    assert!(field.contains_rect(*r), "inside the field: {r:?} in {field:?}");
                    let icon = all.iter().find(|(t, _)| t == ICON_SEARCH.codepoint).unwrap().1;
                    assert!(r.right() <= icon.left() + 1.0, "left of the magnifier");
                }
            }
        }
        assert_eq!(shown_of(Locale::En, 2, 7), "2 of 7");
    }
}
