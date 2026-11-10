//! Окно «Диагностики» образца (LST-4, владелец 2026-10-02): что сказали
//! загрузка, обходы директорий, релокаций и куч — **группами** по месту и
//! коду (`vect_db::image_diagnostic_groups`), с уровнем по реестру rdex.
//! Инструментальное окно `egui-window` со встроенным `egui-vtree`, как
//! окно строк: своё у каждой вкладки образца (состояние — в
//! [`crate::vtable::ImageTables::diagnostics`]), открывается чипом
//! «Диагностики» на панели инструментов (на чипе — число строк, тон —
//! худший уровень), к нему отсылают строка консоли и баннер листинга.
//!
//! **Дерево** (`egui-vtree`): группа (`PE1011 ×10`, имена секций, смысл)
//! — узел, её строки как есть — дети. Раскрыть — треугольник, двойной
//! клик, `→`, `Enter`, меню; «раскрыть все» / «свернуть все» — кнопки над
//! деревом. Фильтр — подстрока без учёта регистра по тексту группы и её
//! строк (группа с совпавшей строкой показывается с ней, раскрытой;
//! совпавшая группа — со всеми строками), флажки уровней (дерево
//! пересобирается, выделение и раскрытие переносятся по ключу узла).
//! Сортировка — по любой колонке, строки группы остаются под ней.
//! Копирование — `Ctrl+C` (группа — все её строки, строка — она) и меню.

mod body;
mod export;
pub(crate) use export::export_frame;
mod regions;
mod tree;

use std::sync::Arc;

use egui_vtree::{TreeArena, TreeState};
use vect_db::{DiagGroup, DiagLevel};

use crate::i18n::Locale;
use crate::windows::{WindowSpec, tool_window};
use body::body;
use tree::{DiagCtx, DiagRow};

pub(crate) const COL_TEXT: usize = 0;
pub(crate) const COL_LEVEL: usize = 1;
pub(crate) const COL_CODE: usize = 2;
pub(crate) const COL_COUNT: usize = 3;
pub(crate) const COL_WHERE: usize = 4;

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
}

/// Для чего построено дерево: группы (адрес `Arc`) и скрытые уровни.
type Built = (usize, Vec<DiagLevel>);

/// Контекстное меню узла.
struct Menu {
    node: egui_vtree::NodeId,
    row: DiagRow,
    pos: egui::Pos2,
    fresh: bool,
}

/// Состояние окна диагностик одной вкладки (живёт в `ImageTables`).
#[derive(Default)]
pub(crate) struct DiagnosticsWindow {
    pub open: bool,
    /// Поднять окно наверх на следующем кадре.
    pub raise: bool,
    pub filter: DiagFilter,
    pub tree: TreeState,
    arena: TreeArena<DiagRow>,
    built: Option<Built>,
    /// Групп под фильтром: (фильтр, число) — счёт «N из M».
    shown_groups: Option<(String, usize)>,
    menu: Option<Menu>,
    /// MEM-1b: пользователь сменил решение об области (начало, решение) —
    /// App забирает и пишет в слот и проект.
    pub policy_change: Option<(u64, vect_db::RegionPolicy)>,
}

impl DiagnosticsWindow {
    /// Дерево для групп `groups` и скрытых уровней: построено — как есть;
    /// сменились уровни — новое, с выделением и раскрытием прежнего (по
    /// ключу узла); пришли новые группы — новое с нуля.
    pub(crate) fn ensure(&mut self, groups: &Arc<[DiagGroup]>, loc: Locale) {
        let key: Built = (Arc::as_ptr(groups).cast::<u8>() as usize, self.filter.hidden.clone());
        if self.built.as_ref() == Some(&key) {
            return;
        }
        let same_groups = self.built.as_ref().is_some_and(|(p, _)| *p == key.0);
        let mut arena = TreeArena::new();
        for (gi, g) in groups.iter().enumerate() {
            if self.filter.hidden.contains(&g.level) {
                continue;
            }
            let group = gi as u32;
            let root = arena.add_root(DiagRow { group, line: None });
            if g.count() > 1 {
                for li in 0..g.lines.len() {
                    let _ = arena.add_child(root, DiagRow { group, line: Some(li as u32) });
                }
            }
        }
        if same_groups {
            let cx = DiagCtx { groups, loc };
            let _ = self.tree.remap_by_key_with(&self.arena, &mut arena, &cx);
        }
        self.arena = arena;
        self.built = Some(key);
        self.shown_groups = None;
    }

    /// Групп под фильтром (корней с совпавшим узлом); без фильтра — все.
    fn shown_groups(&mut self, cx: &DiagCtx<'_>) -> usize {
        let text = self.filter.text.trim();
        if text.is_empty() {
            return self.arena.roots().len();
        }
        if let Some((f, n)) = &self.shown_groups
            && f == text
        {
            return *n;
        }
        use egui_vtree::TreeNodeCtx as _;
        let hit = |id| self.arena.get(id).is_some_and(|n| n.data().matches(cx, text));
        let n = self
            .arena
            .roots()
            .iter()
            .filter(|&&r| {
                hit(r) || self.arena.get(r).is_some_and(|n| n.children().iter().any(|&c| hit(c)))
            })
            .count();
        self.shown_groups = Some((text.to_owned(), n));
        n
    }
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
        egui_icons::icons::ICON_WARNING,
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
