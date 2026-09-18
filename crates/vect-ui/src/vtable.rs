//! Shared virtual-table helpers for Functions / Imports / Exports / Local Types.
//!
//! Filter and sort build an index list; [`egui_extras::TableBuilder::body`]
//! then paints only visible rows via `body.rows`. Never push one widget per
//! symbol.

use egui::{Align, Color32, Layout, Margin, RichText, Sense, Ui};
use egui_material_icons::icons::{ICON_ARROW_DROP_DOWN, ICON_ARROW_DROP_UP, ICON_SEARCH};

use crate::theme::muted;
use crate::view::{ExportRow, FunctionRow, ImportRow, TypeRow};

/// Column index + direction. Clicking the same column flips direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortSpec {
    pub col: u8,
    pub asc: bool,
}

impl SortSpec {
    #[must_use]
    pub const fn new(col: u8, asc: bool) -> Self {
        Self { col, asc }
    }

    pub fn toggle(&mut self, col: u8) {
        if self.col == col {
            self.asc = !self.asc;
        } else {
            self.col = col;
            self.asc = true;
        }
    }
}

/// Case-insensitive substring match (ASCII-aware, no per-row allocation beyond
/// the needle).
#[must_use]
pub fn filter_matches(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// Lowercase the filter once per frame.
#[must_use]
pub fn normalize_filter(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Высота строки и заголовка во всех таблицах — один ритм.
pub const ROW_H: f32 = 22.0;
pub const HEADER_H: f32 = 22.0;
/// Ширина полосы прокрутки таблиц и её отступ от содержимого.
pub const TABLE_BAR_W: f32 = 8.0;
pub const TABLE_BAR_INNER: f32 = 2.0;

/// Общий стиль таблиц (Секции / Функции / Импорты / Экспорты / Типы):
/// без зебры, выбранная строка — акцентная заливка, hover — мягкая, строки
/// без вертикальных зазоров. Полоса прокрутки — не плавающая: она забирает
/// свою полосу справа (`ScrollStyle::floating = false`), а не ложится поверх
/// последней колонки; `TableBuilder` вычитает её ширину из доступной всегда,
/// так что без полосы справа остаётся пустая полоска той же ширины.
///
/// Радиус захвата рёбер — обратно к умолчанию egui: каркас ставит его в
/// ширину зазора сплиттеров (10), а `egui_extras` тем же полем расширяет
/// ручки колонок (`table.rs`: `line_rect.expand(resize_grab_radius_side)`) —
/// 20 px мёртвой полосы на каждой границе колонок съедали клик по строке.
/// Стиль у `Ui` copy-on-write: панели-сплиттеры читают стиль родителя и
/// остаются при своих 10.
pub fn table_style(ui: &mut Ui) {
    ui.style_mut().interaction.resize_grab_radius_side =
        egui::style::Interaction::default().resize_grab_radius_side;
    let v = ui.visuals_mut();
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(
        crate::theme::accent().r(),
        crate::theme::accent().g(),
        crate::theme::accent().b(),
        70,
    );
    v.selection.stroke = egui::Stroke::NONE;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgba_unmultiplied(255, 255, 255, 10);
    v.widgets.hovered.bg_stroke = egui::Stroke::NONE;
    v.widgets.active.bg_stroke = egui::Stroke::NONE;
    let sp = ui.spacing_mut();
    sp.item_spacing.y = 0.0;
    sp.scroll.floating = false;
    sp.scroll.bar_width = TABLE_BAR_W;
    sp.scroll.bar_inner_margin = TABLE_BAR_INNER;
    sp.scroll.bar_outer_margin = 0.0;
}

/// Sortable header label: капитель, приглушённо; стрелка сортировки —
/// иконка, не символ. `spec` is updated when the header is clicked.
pub fn sort_header(ui: &mut Ui, label: &str, spec: &mut SortSpec, col: u8) {
    let resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let text = ui.add(
                egui::Label::new(RichText::new(label).size(10.5).color(muted()).strong())
                    .sense(Sense::click()),
            );
            let mut resp = text;
            if spec.col == col {
                let icon = if spec.asc { ICON_ARROW_DROP_UP } else { ICON_ARROW_DROP_DOWN };
                let arrow = ui.add(
                    egui::Label::new(
                        RichText::new(icon.codepoint)
                            .font(egui::FontId::new(14.0, icon.font_family()))
                            .color(muted()),
                    )
                    .sense(Sense::click()),
                );
                resp = resp.union(arrow);
            }
            resp
        })
        .inner;
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        spec.toggle(col);
    }
}

/// Простой заголовок колонки без сортировки, тем же шрифтом.
pub fn plain_header(ui: &mut Ui, label: &str) {
    ui.label(RichText::new(label).size(10.5).color(muted()).strong());
}

/// IDA-style bottom filter of the floating tool windows (Imports / Exports /
/// Types): magnifying glass + live field + `shown / total`.
pub fn filter_bar_counted(
    ui: &mut Ui,
    hint: &str,
    filter: &mut String,
    shown: usize,
    total: usize,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(
            RichText::new(ICON_SEARCH.codepoint)
                .font(egui::FontId::new(14.0, ICON_SEARCH.font_family()))
                .color(muted()),
        );
        let count = format!("{shown} / {total}");
        let count_w = 72.0;
        let edit_w = (ui.available_width() - count_w).max(72.0);
        ui.add(egui::TextEdit::singleline(filter).hint_text(hint).desired_width(edit_w));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(count).size(11.0).color(muted()));
        });
    });
}

/// Отступ поля фильтра от рамки блока.
const FILTER_PAD: i8 = 4;
/// Место под лупу справа внутри поля: текст под неё не заходит.
const FILTER_ICON_W: i8 = 20;

/// Поле фильтра по макету: на всю ширину блока, лупа — справа **внутри**
/// поля (поверх `TextEdit`, по правому краю его rect). Счётчика в строке нет —
/// он в заголовке блока; `shown / total` вызывающий вешает подсказкой на
/// возвращённый ответ, когда фильтр активен.
pub fn filter_bar(ui: &mut Ui, hint: &str, filter: &mut String) -> egui::Response {
    egui::Frame::NONE
        .inner_margin(Margin::same(FILTER_PAD))
        .show(ui, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(filter)
                    .hint_text(hint)
                    .desired_width(ui.available_width())
                    .margin(Margin { left: 4, right: FILTER_ICON_W, top: 2, bottom: 2 }),
            );
            let rect = resp.rect;
            ui.painter_at(rect).text(
                egui::pos2(rect.right() - 5.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                ICON_SEARCH.codepoint,
                egui::FontId::new(13.0, ICON_SEARCH.font_family()),
                muted(),
            );
            resp
        })
        .inner
}

/// Visible row in a grouped Imports table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportVis {
    Group { library: String, count: usize },
    Item(usize),
}

/// Filter + sort + group imports. `shown` is the number of matching **items**.
#[must_use]
pub fn flatten_imports(
    rows: &[ImportRow],
    filter: &str,
    sort: SortSpec,
    collapsed: &std::collections::HashSet<String>,
) -> (Vec<ImportVis>, usize) {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&r.library, &needle)
                || filter_matches(&format!("{:x}", r.iat_addr), &needle)
                || filter_matches(&format!("{:X}", r.iat_addr), &needle)
                || r.ordinal.is_some_and(|o| o.to_string().contains(&needle))
        })
        .map(|(i, _)| i)
        .collect();

    idxs.sort_by(|&a, &b| cmp_import(&rows[a], &rows[b], sort));

    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for i in idxs {
        let lib = rows[i].library.clone();
        match groups.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case(&lib)) {
            Some((_, items)) => items.push(i),
            None => groups.push((lib, vec![i])),
        }
    }
    groups.sort_by(|(a, ai), (b, bi)| match sort.col {
        3 => cmp_str(a, b, sort.asc),
        0 => {
            let aa = ai.first().map(|&i| rows[i].iat_addr).unwrap_or(0);
            let bb = bi.first().map(|&i| rows[i].iat_addr).unwrap_or(0);
            cmp_ord(&aa, &bb, sort.asc)
        }
        _ => cmp_str(a, b, true),
    });

    let shown = groups.iter().map(|(_, items)| items.len()).sum();
    let mut out = Vec::with_capacity(shown + groups.len());
    for (lib, items) in groups {
        let count = items.len();
        let expanded = !collapsed.contains(&lib) || !needle.is_empty();
        out.push(ImportVis::Group { library: lib, count });
        if expanded {
            for i in items {
                out.push(ImportVis::Item(i));
            }
        }
    }
    (out, shown)
}

fn cmp_import(a: &ImportRow, b: &ImportRow, sort: SortSpec) -> std::cmp::Ordering {
    let ord = match sort.col {
        0 => a.iat_addr.cmp(&b.iat_addr),
        1 => a.ordinal.unwrap_or(u16::MAX).cmp(&b.ordinal.unwrap_or(u16::MAX)),
        2 => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
        3 => a.library.to_ascii_lowercase().cmp(&b.library.to_ascii_lowercase()),
        _ => a.iat_addr.cmp(&b.iat_addr),
    };
    if sort.asc { ord } else { ord.reverse() }
}

/// Колонка «Длина» таблицы Функций — единственная, чей порядок зависит от
/// снимков (длины заполняются по одной).
pub const FN_COL_LENGTH: u8 = 2;

/// Отфильтрованные и отсортированные индексы функций: 0 — имя, 1 — старт,
/// 2 — длина (`None` — в конец при любом направлении). Сегмент в строке есть
/// (нужен листингу), но в таблице не показывается — по нему не ищут и не
/// сортируют.
#[must_use]
pub fn filter_sort_functions(rows: &[FunctionRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&format!("{:x}", r.rva), &needle)
                || filter_matches(&format!("{:X}", r.rva), &needle)
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let (ra, rb) = (&rows[a], &rows[b]);
        match sort.col {
            0 => cmp_str(&ra.name, &rb.name, sort.asc),
            FN_COL_LENGTH => match (ra.len, rb.len) {
                (Some(x), Some(y)) => cmp_ord(&x, &y, sort.asc).then(ra.addr.cmp(&rb.addr)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => ra.addr.cmp(&rb.addr),
            },
            _ => cmp_ord(&ra.addr, &rb.addr, sort.asc),
        }
    });
    idxs
}

/// Filtered + sorted export indices.
#[must_use]
pub fn filter_sort_exports(rows: &[ExportRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&format!("{:x}", r.addr), &needle)
                || filter_matches(&format!("{:X}", r.addr), &needle)
                || r.ordinal.to_string().contains(&needle)
                || (r.is_entry && filter_matches("main entry", &needle))
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let ord = match sort.col {
            0 => rows[a].name.to_ascii_lowercase().cmp(&rows[b].name.to_ascii_lowercase()),
            1 => rows[a].addr.cmp(&rows[b].addr),
            2 => {
                let ka = if rows[a].is_entry { (0, 0) } else { (1, rows[a].ordinal) };
                let kb = if rows[b].is_entry { (0, 0) } else { (1, rows[b].ordinal) };
                ka.cmp(&kb)
            }
            _ => rows[a].addr.cmp(&rows[b].addr),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
    idxs
}

/// Filtered + sorted local-type indices (Name / Size).
#[must_use]
pub fn filter_sort_types(rows: &[TypeRow], filter: &str, sort: SortSpec) -> Vec<usize> {
    let needle = normalize_filter(filter);
    let mut idxs: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || filter_matches(&r.name, &needle)
                || filter_matches(&format!("{:x}", r.size), &needle)
                || filter_matches(&format!("{:X}", r.size), &needle)
        })
        .map(|(i, _)| i)
        .collect();
    idxs.sort_by(|&a, &b| {
        let ord = match sort.col {
            0 => rows[a].name.to_ascii_lowercase().cmp(&rows[b].name.to_ascii_lowercase()),
            1 => rows[a].size.cmp(&rows[b].size),
            _ => rows[a].name.cmp(&rows[b].name),
        };
        if sort.asc { ord } else { ord.reverse() }
    });
    idxs
}

fn cmp_str(a: &str, b: &str, asc: bool) -> std::cmp::Ordering {
    let ord = a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
    if asc { ord } else { ord.reverse() }
}

fn cmp_ord<T: Ord>(a: &T, b: &T, asc: bool) -> std::cmp::Ordering {
    let ord = a.cmp(b);
    if asc { ord } else { ord.reverse() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::LocalTypeKind;

    fn imp(addr: u64, name: &str, lib: &str, ord: Option<u16>) -> ImportRow {
        ImportRow { iat_addr: addr, ordinal: ord, name: name.into(), library: lib.into() }
    }

    fn exp(name: &str, addr: u64, ordinal: u16, is_entry: bool) -> ExportRow {
        ExportRow { name: name.into(), addr, ordinal, is_entry }
    }

    fn frow(name: &str, seg: &str, rva: u64, len: Option<u64>) -> crate::view::FunctionRow {
        crate::view::FunctionRow::folded(0x1_4000_0000 + rva, 0x1_4000_0000, Some(name), None, None)
            .with_place(seg, len)
    }

    #[test]
    fn functions_sort_by_name_start_or_length_and_unknown_length_goes_last() {
        // Колонки Функций: 0 — имя, 1 — старт, 2 — длина. Сегмента в таблице
        // нет (решение владельца): по нему не сортируют и не ищут.
        let rows = vec![
            frow("b", ".text", 0x2000, Some(0x40)),
            frow("a", ".text", 0x1000, None),
            frow("c", ".aaz2", 0x9000, Some(0x10)),
        ];
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(0, true)), vec![1, 0, 2]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(1, true)), vec![1, 0, 2]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(1, false)), vec![2, 0, 1]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(2, true)), vec![2, 0, 1]);
        assert_eq!(filter_sort_functions(&rows, "", SortSpec::new(2, false)), vec![0, 2, 1]);
        assert_eq!(filter_sort_functions(&rows, "9000", SortSpec::new(0, true)), vec![2]);
        assert!(filter_sort_functions(&rows, "aaz2", SortSpec::new(0, true)).is_empty());
    }

    #[test]
    fn filter_bar_spans_the_block_and_paints_the_magnifier_inside_the_field_on_the_right() {
        // Макет: `[ Search 🔍 ]` — поле на всю ширину блока, лупа справа
        // внутри поля; счётчика в строке нет — он в заголовке блока.
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        let mut filter = String::new();
        let mut field = egui::Rect::NOTHING;
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(300.0);
            field = filter_bar(ui, "name or RVA…", &mut filter).rect;
        });
        let icons: Vec<egui::Rect> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == ICON_SEARCH.codepoint => {
                    Some(s.shape.visual_bounding_rect())
                }
                _ => None,
            })
            .collect();
        let counts = out
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text().contains('/')))
            .count();
        out.drop_without_applying_deltas();
        assert!(field.width() >= 280.0, "the field takes the block width: {field:?}");
        assert_eq!(icons.len(), 1, "one magnifier: {icons:?}");
        assert!(field.contains_rect(icons[0]), "inside the field {field:?}: {:?}", icons[0]);
        assert!(
            icons[0].center().x > field.center().x + 100.0,
            "at the right edge: {:?}",
            icons[0]
        );
        assert_eq!(counts, 0, "no `shown / total` in the bar");
    }

    #[test]
    fn table_style_puts_the_column_handle_grab_radius_back_to_the_egui_default() {
        // Каркас держит 10 для сплиттеров; ручкам колонок — умолчание egui,
        // и только в этом `Ui` (стиль copy-on-write), не у родителя.
        let ctx = egui::Context::default();
        ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.style_mut().interaction.resize_grab_radius_side = 10.0;
            let radius = ui.scope(|ui| {
                table_style(ui);
                ui.style().interaction.resize_grab_radius_side
            });
            assert_eq!(radius.inner, egui::style::Interaction::default().resize_grab_radius_side);
            assert_eq!(ui.style().interaction.resize_grab_radius_side, 10.0, "parent keeps 10");
        })
        .drop_without_applying_deltas();
    }

    #[test]
    fn sort_spec_toggles_same_column_and_resets_on_other() {
        let mut s = SortSpec::new(0, true);
        s.toggle(0);
        assert_eq!(s, SortSpec { col: 0, asc: false });
        s.toggle(1);
        assert_eq!(s, SortSpec { col: 1, asc: true });
    }

    #[test]
    fn filter_is_case_insensitive() {
        assert!(filter_matches("ExAllocatePool", "exalloc"));
        assert!(filter_matches("ntdll.dll", "NTDLL"));
        assert!(!filter_matches("ntdll.dll", "kernel"));
    }

    #[test]
    fn flatten_groups_by_library_and_hides_collapsed_children() {
        let rows = vec![
            imp(0x10, "A", "ntdll.dll", None),
            imp(0x20, "B", "KERNEL32.dll", None),
            imp(0x30, "C", "ntdll.dll", None),
        ];
        let empty = std::collections::HashSet::new();
        let (vis, shown) = flatten_imports(&rows, "", SortSpec::new(3, true), &empty);
        assert_eq!(shown, 3);
        let groups: Vec<_> = vis
            .iter()
            .filter_map(|v| match v {
                ImportVis::Group { library, count } => Some((library.as_str(), *count)),
                _ => None,
            })
            .collect();
        assert_eq!(groups, vec![("KERNEL32.dll", 1), ("ntdll.dll", 2)]);

        let collapsed = std::collections::HashSet::from(["ntdll.dll".into()]);
        let (vis, shown) = flatten_imports(&rows, "", SortSpec::new(3, true), &collapsed);
        assert_eq!(shown, 3);
        assert!(
            vis.iter()
                .any(|v| matches!(v, ImportVis::Group { library, .. } if library == "ntdll.dll"))
        );
        let ntdll_items = vis
            .iter()
            .filter(|v| matches!(v, ImportVis::Item(i) if rows[*i].library == "ntdll.dll"))
            .count();
        assert_eq!(ntdll_items, 0);
    }

    #[test]
    fn flatten_filter_keeps_matching_items_and_expands() {
        let rows = vec![
            imp(0x10, "ExAllocatePool", "ntdll.dll", None),
            imp(0x20, "CreateFileW", "KERNEL32.dll", None),
        ];
        let collapsed = std::collections::HashSet::from(["ntdll.dll".into()]);
        let (vis, shown) = flatten_imports(&rows, "exalloc", SortSpec::new(2, true), &collapsed);
        assert_eq!(shown, 1);
        assert!(vis.iter().any(|v| matches!(v, ImportVis::Item(0))));
        assert!(
            vis.iter()
                .any(|v| matches!(v, ImportVis::Group { library, .. } if library == "ntdll.dll"))
        );
        assert!(
            !vis.iter().any(
                |v| matches!(v, ImportVis::Group { library, .. } if library == "KERNEL32.dll")
            )
        );
    }

    #[test]
    fn export_filter_and_main_entry_sort_first_on_ordinal() {
        let rows = vec![
            exp("zzz", 0x2000, 2, false),
            exp("DriverEntry", 0x1000, 1, true),
            exp("aaa", 0x3000, 3, false),
        ];
        let idxs = filter_sort_exports(&rows, "", SortSpec::new(2, true));
        assert_eq!(idxs, vec![1, 0, 2]);
        let idxs = filter_sort_exports(&rows, "main", SortSpec::new(0, true));
        assert_eq!(idxs, vec![1]);
    }

    #[test]
    fn type_filter_sorts_by_size() {
        let rows = vec![
            TypeRow {
                id: 1,
                name: "big".into(),
                size: 0x30,
                kind: LocalTypeKind::Struct,
                definition: String::new(),
            },
            TypeRow {
                id: 2,
                name: "tiny".into(),
                size: 0x8,
                kind: LocalTypeKind::Struct,
                definition: String::new(),
            },
        ];
        let idxs = filter_sort_types(&rows, "", SortSpec::new(1, true));
        assert_eq!(idxs, vec![1, 0]);
        let idxs = filter_sort_types(&rows, "TIN", SortSpec::new(0, true));
        assert_eq!(idxs, vec![1]);
    }
}
