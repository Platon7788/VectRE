//! Окно «Диагностики» образца (LST-4, владелец 2026-10-02): что сказали
//! загрузка, обходы директорий, релокаций и куч — **группами** по месту и
//! коду (`vect_db::image_diagnostic_groups`), с уровнем по реестру rdex.
//! Инструментальное окно `egui-window` со встроенной `egui-vtable`, как
//! окно строк: своё у каждой вкладки образца (состояние — в
//! [`crate::vtable::ImageTables::diagnostics`]), открывается чипом
//! «Диагностики» на панели инструментов (на чипе — число строк, тон —
//! худший уровень), к нему отсылают строка консоли и баннер листинга.
//!
//! **Строки таблицы** — группа (`PE1011 ×10`, имена секций, смысл) и, если
//! группа раскрыта, её строки как есть, под ней. Раскрыть — двойной клик,
//! `Enter`, меню; «раскрыть все» — переключатель над таблицей. Фильтр —
//! подстрока без учёта регистра по всему тексту группы и её строк (группа
//! с совпавшей строкой показывается с ней), флажки уровней. Сортировка —
//! по любой колонке, строки группы остаются под ней. Копирование — `Ctrl+C`
//! (группа — все её строки, строка — она) и меню.
//!
//! Групп — десятки, строк — сотни: порядок считается сразу, на потоке UI,
//! раз на ключ `(группы, фильтр, сортировка, раскрытые)`.

mod body;
mod export;
pub(crate) use export::export_frame;
mod regions;
mod table;

use std::collections::BTreeSet;
use std::sync::Arc;

use egui_vtable::TableState;
use vect_db::{DiagGroup, DiagLevel};

use crate::i18n::Locale;
use crate::windows::{WindowSpec, tool_window};
use body::body;
use table::DiagRow;

pub(crate) const COL_LEVEL: usize = 0;
pub(crate) const COL_CODE: usize = 1;
pub(crate) const COL_COUNT: usize = 2;
pub(crate) const COL_WHERE: usize = 3;
pub(crate) const COL_TEXT: usize = 4;

pub(crate) const DIAGNOSTICS_WINDOW: WindowSpec =
    WindowSpec::sized([160.0, 110.0], [900.0, 420.0], [480.0, 220.0], [1800.0, 1200.0])
        .collapsible()
        .escape_closes();

/// Фильтр окна.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DiagFilter {
    /// Подстрока без учёта регистра.
    pub text: String,
    /// Скрытые уровни.
    pub hidden: Vec<DiagLevel>,
    /// Все группы раскрыты.
    pub expand_all: bool,
}

/// Для чего посчитан порядок показа.
#[derive(Clone)]
struct ViewKey {
    groups: Arc<[DiagGroup]>,
    filter: DiagFilter,
    sort: Option<(usize, bool)>,
    expanded: BTreeSet<u32>,
}

/// Контекстное меню строки.
struct Menu {
    row: DiagRow,
    pos: egui::Pos2,
    fresh: bool,
}

/// Состояние окна диагностик одной вкладки (живёт в `ImageTables`).
pub(crate) struct DiagnosticsWindow {
    pub open: bool,
    /// Поднять окно наверх на следующем кадре.
    pub raise: bool,
    pub filter: DiagFilter,
    pub table: TableState,
    /// Раскрытые группы — индексы в группах образа.
    expanded: BTreeSet<u32>,
    shown: Option<(ViewKey, Arc<[DiagRow]>)>,
    generation: u64,
    menu: Option<Menu>,
    /// MEM-1b: пользователь сменил решение об области (начало, решение) —
    /// App забирает и пишет в слот и проект.
    pub policy_change: Option<(u64, vect_db::RegionPolicy)>,
}

impl Default for DiagnosticsWindow {
    fn default() -> Self {
        let mut table = TableState::new();
        // Как пришли: худший уровень сверху (порядок групп `vect_db`).
        table.set_sort(None);
        Self {
            open: false,
            raise: false,
            filter: DiagFilter::default(),
            table,
            expanded: BTreeSet::new(),
            shown: None,
            generation: 0,
            menu: None,
            policy_change: None,
        }
    }
}

impl DiagnosticsWindow {
    /// Раскрыть или свернуть группу.
    pub(crate) fn toggle(&mut self, group: u32) {
        if !self.expanded.remove(&group) {
            self.expanded.insert(group);
        }
    }

    /// Порядок показа для текущих групп, фильтра, сортировки и раскрытых.
    pub(crate) fn rows(&mut self, groups: &Arc<[DiagGroup]>) -> (Arc<[DiagRow]>, u64) {
        let sort = self.table.sort();
        if let Some((key, rows)) = &self.shown
            && Arc::ptr_eq(&key.groups, groups)
            && key.filter == self.filter
            && key.sort == sort
            && key.expanded == self.expanded
        {
            return (Arc::clone(rows), self.generation);
        }
        // Новые группы образа — прежние индексы раскрытых ни о чём.
        if self.shown.as_ref().is_some_and(|(k, _)| !Arc::ptr_eq(&k.groups, groups)) {
            self.expanded.clear();
        }
        let rows: Arc<[DiagRow]> = compute_rows(groups, &self.filter, sort, &self.expanded).into();
        self.generation += 1;
        let key = ViewKey {
            groups: Arc::clone(groups),
            filter: self.filter.clone(),
            sort,
            expanded: self.expanded.clone(),
        };
        self.shown = Some((key, Arc::clone(&rows)));
        (rows, self.generation)
    }
}

/// Порядок строк таблицы: группы, прошедшие фильтр, в порядке сортировки;
/// под раскрытой — её строки (при фильтре по тексту — только совпавшие,
/// если сама группа не совпала).
pub(crate) fn compute_rows(
    groups: &[DiagGroup],
    filter: &DiagFilter,
    sort: Option<(usize, bool)>,
    expanded: &BTreeSet<u32>,
) -> Vec<DiagRow> {
    let needle = filter.text.trim().to_lowercase();
    let hit = |s: &str| needle.is_empty() || s.to_lowercase().contains(&needle);
    let mut order: Vec<(u32, Vec<u32>)> = Vec::new();
    for (gi, g) in groups.iter().enumerate() {
        if filter.hidden.contains(&g.level) {
            continue;
        }
        let head = format!("{} {} {}", g.code.as_deref().unwrap_or(""), g.context, g.detail());
        let all = hit(&head);
        let lines: Vec<u32> =
            (0..g.lines.len()).filter(|&li| all || hit(&g.lines[li])).map(|li| li as u32).collect();
        if all || !lines.is_empty() {
            order.push((gi as u32, lines));
        }
    }
    if let Some((col, asc)) = sort {
        order.sort_by(|(a, _), (b, _)| {
            let (a, b) = (&groups[*a as usize], &groups[*b as usize]);
            let o = match col {
                COL_LEVEL => a.level.cmp(&b.level),
                COL_CODE => a.code.cmp(&b.code),
                COL_COUNT => a.count().cmp(&b.count()),
                COL_WHERE => a.context.cmp(&b.context),
                _ => a.detail().cmp(&b.detail()),
            };
            if asc { o } else { o.reverse() }
        });
    }
    let mut rows = Vec::new();
    for (gi, lines) in order {
        rows.push(DiagRow { group: gi, line: None });
        let g = &groups[gi as usize];
        // Одиночную группу раскрывать незачем: её строка и есть текст.
        if g.count() > 1 && (filter.expand_all || expanded.contains(&gi)) {
            rows.extend(lines.into_iter().map(|li| DiagRow { group: gi, line: Some(li) }));
        }
    }
    rows
}

/// Что окно знает об образе за кадр.
pub(crate) struct DiagnosticsFrame<'a> {
    pub image_id: u64,
    pub title: &'a str,
    pub loc: Locale,
    /// `None` — воркер ещё не ответил.
    pub groups: Option<&'a Result<Arc<[DiagGroup]>, String>>,
    /// MEM-1b: области кода образа (`None` — ещё не посчитаны).
    pub regions: Option<&'a Result<Arc<[vect_db::RegionVerdict]>, String>>,
}

/// Id окна вкладки.
pub(crate) fn window_id(image_id: u64) -> (&'static str, u64) {
    ("vect_diagnostics_v1", image_id)
}

/// Нарисовать окно диагностик вкладки. Крестик окна опускает `win.open`.
pub(crate) fn show(ctx: &egui::Context, fr: &DiagnosticsFrame<'_>, win: &mut DiagnosticsWindow) {
    if !win.open {
        return;
    }
    if std::mem::take(&mut win.raise) {
        egui_window::WindowPanel::bring_to_front(ctx, window_id(fr.image_id));
    }
    let mut open = true;
    tool_window(
        window_id(fr.image_id),
        fr.title,
        egui_material_icons::icons::ICON_WARNING,
        &mut open,
        DIAGNOSTICS_WINDOW,
        fr.loc,
    )
    .show(ctx, |ui| body(ui, fr, win));
    if !open {
        win.open = false;
        win.menu = None;
    }
}

#[cfg(test)]
mod tests;
