//! Перетаскивание семплов в хабе — родной drag & drop `egui-vtree` /
//! `egui-vtable` (`drag_rows` + `accept_drops`, payload
//! [`RowDragPayload`] в `egui::DragAndDrop`).
//!
//! Виджеты сами начинают перетаскивание (порог egui, нажатие только внутри
//! строки), подсвечивают строку-цель под указателем (рамка «внутрь») или
//! отмечают строку, куда нельзя (`NoDrop`), и отдают сброс событием. Хаб
//! только решает, **что** можно и **куда**:
//!
//! - тащат только семплы (строки проектов и заметок — нет): из дерева
//!   (сохранённые и отложенные) и из таблицы свободных;
//! - цель в дереве — проект строки (сам проект, его семпл или заметка):
//!   проект прочитан и хоть один семпл в нём сменит место (свой же
//!   проект — не цель);
//! - цель в таблице — список свободных, только для семплов из дерева
//!   (строка — рамкой строки; пустое место под строками — рамкой списка).
//!
//! Подпись у указателя («N → цель», «N — сюда нельзя») над виджетом рисует
//! сам виджет (`drag_label`, стиль его темы, рамка цели / отказа); хаб
//! рисует только короткую подсказку «нельзя», когда указатель вне обоих
//! виджетов ([`feedback`]).
//!
//! **Пересборка посреди перетаскивания** (RV-H 27). Строки пересобираются,
//! когда меняются их входы — и во время drag тоже (пришёл список семплов,
//! проба файла): арена новая, те же `NodeId` у других узлов. Поэтому:
//! что тащат, захватывается в кадр начала ([`Drag::items`]), а `NodeId`
//! payload после этого не разрешаются никогда; свои перетаскиваемые узлы
//! дерево-источник узнаёт в новой арене по ключам строк
//! (`TreeNodeCtx::key` / `TableRowCtx::key` — те же, что переносят
//! выделение).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::{DragAndDrop, Id, Rect};
use egui_vtable::{
    DropHover, DropPosition, RowDragPayload, RowStyle, TableEvents, TableRow, TableRowCtx,
};
use egui_vtree::{NodeId, TreeEvents, TreeNode, TreeNodeCtx, dragged_nodes};

use super::Open;
use super::actions::move_items;
use super::model::{self, SamplesView, View, same_path};
use super::rows::{FreeRow, TreeRow, TreeWhat};
use super::{Item, ProjectModalState, Target};
use crate::i18n::{Key, Locale};

/// `id` дерева проектов — источник и цель перетаскивания.
pub(super) const TREE_ID: &str = "vect_hub_tree";
/// `id` таблицы свободных семплов.
pub(super) const FREE_ID: &str = "vect_hub_free";

pub(super) fn tree_id() -> Id {
    Id::unique(TREE_ID)
}

pub(super) fn free_id() -> Id {
    Id::unique(FREE_ID)
}

/// Перетаскивание хаба: источник и семплы, захваченные в кадр начала.
#[derive(Debug, Clone)]
pub(super) struct Drag {
    /// `id` виджета-источника (`RowDragPayload::source`).
    pub source: Id,
    pub items: Vec<Item>,
}

impl Drag {
    /// Хоть один семпл сменит место, если бросить его в `project`.
    fn moves_into(&self, project: &Path) -> bool {
        self.items.iter().any(|it| match it {
            Item::Free { .. } => true,
            Item::Stored { project: from, .. } | Item::Pending { project: from, .. } => {
                !same_path(from, project)
            }
        })
    }

    /// Семплы из дерева — их можно вернуть в свободные.
    fn moves_to_free(&self) -> bool {
        self.source == tree_id() && self.items.iter().any(|it| !matches!(it, Item::Free { .. }))
    }
}

/// Правила сброса кадра — контекст строк виджетов
/// (`virtual_tree_with` / `virtual_table_with`).
pub(super) struct Rules<'a> {
    drag: Option<&'a Drag>,
    view: &'a View,
    locale: Locale,
}

impl<'a> Rules<'a> {
    pub(super) fn new(drag: Option<&'a Drag>, view: &'a View, locale: Locale) -> Self {
        Self { drag, view, locale }
    }

    /// Наше перетаскивание (payload от того источника, что захвачен).
    fn ours(&self, p: &RowDragPayload) -> Option<&'a Drag> {
        self.drag.filter(|d| d.source == p.source)
    }

    /// Проект `project` принимает сброс: он прочитан (как цели «Перенести
    /// в» контекстного меню) и хоть один семпл в нём сменит место.
    fn project_takes(&self, p: &RowDragPayload, project: &Path) -> bool {
        let loaded =
            self.view.project(project).is_some_and(|v| matches!(v.samples, SamplesView::Ready(_)));
        loaded && self.ours(p).is_some_and(|d| d.moves_into(project))
    }

    /// Список свободных принимает сброс (семплы из дерева).
    fn free_takes(&self, p: &RowDragPayload) -> bool {
        self.ours(p).is_some_and(Drag::moves_to_free)
    }

    /// Подпись у указателя над виджетом-целью: куда лягут `N` семплов
    /// (`into` — цель разрешена) или «сюда нельзя».
    fn label(&self, p: &RowDragPayload, into: Option<Key>, name: Option<&Path>) -> Option<String> {
        let n = self.ours(p)?.items.len().to_string();
        let text = match into {
            Some(key) => self.locale.t(key).replace("{n}", &n),
            None => self.locale.t(Key::HubDropNowhere).replace("{n}", &n),
        };
        Some(match name {
            Some(p) => text.replace("{name}", &model::project_label(p)),
            None => text,
        })
    }
}

impl TreeNodeCtx<Rules<'_>> for TreeRow {
    fn cell(&self, _: &Rules<'_>, col: usize, out: &mut String) {
        TreeNode::cell(self, col, out);
    }
    fn row_style(&self, _: &Rules<'_>) -> Option<RowStyle> {
        TreeNode::row_style(self)
    }
    fn cell_editable(&self, _: &Rules<'_>, col: usize) -> bool {
        TreeNode::cell_editable(self, col)
    }
    fn compare(&self, _: &Rules<'_>, other: &Self, col: usize) -> std::cmp::Ordering {
        TreeNode::compare(self, other, col)
    }
    fn matches(&self, _: &Rules<'_>, needle: &str) -> bool {
        TreeNode::matches(self, needle)
    }
    fn hover_text(&self, _: &Rules<'_>, col: usize) -> Option<String> {
        TreeNode::hover_text(self, col)
    }
    /// Ключ строки: дерево узнаёт свои перетаскиваемые узлы после
    /// пересборки арены посреди drag.
    fn key(&self, _: &Rules<'_>) -> Option<u64> {
        TreeNode::key(self)
    }
    /// Тащат только семплы.
    fn draggable(&self, _: &Rules<'_>) -> bool {
        matches!(self.what, TreeWhat::Sample { .. })
    }
    /// Любая строка берёт «внутрь»: семпл и заметка — за свой проект,
    /// пустой и непрочитанный проект — тоже (цель решает `accepts_drop`).
    fn accepts_children(&self, _: &Rules<'_>) -> bool {
        true
    }
    fn accepts_drop(&self, rules: &Rules<'_>, p: &RowDragPayload, _: DropPosition) -> bool {
        rules.project_takes(p, self.what.project())
    }
    /// Пустое место под деревом — не проект: цели нет (виджет рисует
    /// отметку «нельзя» и `NoDrop`, сброса не будет).
    fn accepts_drop_empty(_: &Rules<'_>, _: &RowDragPayload) -> bool {
        false
    }
    /// «N → проект» над разрешённой строкой (проект строки), иначе «сюда
    /// нельзя».
    fn drag_label(
        rules: &Rules<'_>,
        p: &RowDragPayload,
        hover: DropHover<'_, Self, NodeId>,
    ) -> Option<String> {
        match hover.row {
            Some((row, _)) if hover.allowed => {
                rules.label(p, Some(Key::HubDropInto), Some(row.what.project()))
            }
            _ => rules.label(p, None, None),
        }
    }
}

impl TableRowCtx<Rules<'_>> for FreeRow {
    fn cell(&self, _: &Rules<'_>, col: usize, out: &mut String) {
        TableRow::cell(self, col, out);
    }
    fn row_style(&self, _: &Rules<'_>) -> Option<RowStyle> {
        TableRow::row_style(self)
    }
    fn compare(&self, _: &Rules<'_>, other: &Self, col: usize) -> std::cmp::Ordering {
        TableRow::compare(self, other, col)
    }
    fn matches(&self, _: &Rules<'_>, needle: &str) -> bool {
        TableRow::matches(self, needle)
    }
    fn key(&self, _: &Rules<'_>) -> Option<u64> {
        TableRow::key(self)
    }
    fn hover_text(&self, _: &Rules<'_>, col: usize) -> Option<String> {
        TableRow::hover_text(self, col)
    }
    fn accepts_drop(&self, rules: &Rules<'_>, p: &RowDragPayload, _: DropPosition) -> bool {
        rules.free_takes(p)
    }
    /// Пустое место под строками свободных — те же свободные: цель, если
    /// тащат семплы из дерева (рамку пустой зоны рисует виджет).
    fn accepts_drop_empty(rules: &Rules<'_>, p: &RowDragPayload) -> bool {
        rules.free_takes(p)
    }
    /// «N → свободные» над списком (строка или пустое место), иначе «сюда
    /// нельзя».
    fn drag_label(
        rules: &Rules<'_>,
        p: &RowDragPayload,
        hover: DropHover<'_, Self, usize>,
    ) -> Option<String> {
        rules.label(p, hover.allowed.then_some(Key::HubDropFree), None)
    }
}

fn payload(ctx: &egui::Context) -> Option<Arc<RowDragPayload>> {
    DragAndDrop::payload::<RowDragPayload>(ctx)
}

/// Начало кадра: перетаскивание кончилось (сброс, Esc, чужой payload) —
/// забыть захваченное.
pub(super) fn sync(ctx: &egui::Context, state: &mut ProjectModalState) {
    if let Some(d) = &state.drag
        && payload(ctx).is_none_or(|p| p.source != d.source)
    {
        state.drag = None;
    }
}

/// Семпл строки дерева как перетаскиваемый элемент.
pub(super) fn item_of(what: &TreeWhat) -> Option<Item> {
    match what {
        TreeWhat::Sample { project, image_id: Some(id), pending: None, meta, .. } => {
            Some(Item::Stored { project: project.clone(), image_id: *id, meta: meta.clone() })
        }
        TreeWhat::Sample { project, pending: Some(seq), .. } => {
            Some(Item::Pending { project: project.clone(), seq: *seq })
        }
        _ => None,
    }
}

/// Захватить начатое виджетом `source` перетаскивание. Нечего тащить —
/// снять payload (подсветки целей не будет).
fn start(ctx: &egui::Context, state: &mut ProjectModalState, source: Id, items: Vec<Item>) {
    if items.is_empty() {
        DragAndDrop::clear_payload(ctx);
        state.drag = None;
    } else {
        state.drag = Some(Drag { source, items });
    }
}

/// События дерева: начало перетаскивания, сброс на проект.
pub(super) fn on_tree(
    ctx: &egui::Context,
    ev: &TreeEvents,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
) {
    if ev.drag_started.is_some()
        && let Some(p) = payload(ctx).filter(|p| p.source == tree_id())
    {
        let items = dragged_nodes(&p)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| state.arena.get(id))
            .filter_map(|n| item_of(&n.data().what))
            .collect();
        start(ctx, state, tree_id(), items);
    }
    if let (Some(node), Some(p)) = (ev.dropped_on, &ev.drop_payload)
        && let Some(project) = state.arena.get(node).map(|n| n.data().what.project().to_path_buf())
    {
        drop_into(state, current, locale, p, Target::Project(project));
    }
}

/// События таблицы свободных: начало перетаскивания, сброс в список
/// (на строку или в пустое место под строками).
pub(super) fn on_free(
    ctx: &egui::Context,
    ev: &TableEvents,
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
) {
    if ev.drag_started.is_some()
        && let Some(p) = payload(ctx).filter(|p| p.source == free_id())
    {
        let items = p
            .rows_iter()
            .into_iter()
            .flatten()
            .filter_map(|i| state.free_rows.get(i))
            .map(|r| Item::Free { meta: r.meta.clone() })
            .collect();
        start(ctx, state, free_id(), items);
    }
    if ev.dropped
        && let Some(p) = &ev.drop_payload
    {
        drop_into(state, current, locale, p, Target::Free);
    }
}

/// Сброс: правила ещё раз (пустое место виджет не проверяет) и правки
/// плана.
fn drop_into(
    state: &mut ProjectModalState,
    current: Open<'_>,
    locale: Locale,
    p: &RowDragPayload,
    target: Target,
) {
    let Some(drag) = state.drag.take_if(|d| d.source == p.source) else {
        return;
    };
    let rules = Rules::new(Some(&drag), &state.view, locale);
    let ok = match &target {
        Target::Project(project) => rules.project_takes(p, project),
        Target::Free => rules.free_takes(p),
    };
    if ok {
        move_items(state, current, locale, drag.items, &target);
    }
}

/// Во время перетаскивания, когда указатель **вне обоих виджетов**:
/// `NoDrop` и короткая подсказка «сюда нельзя» (тем же видом, что подпись
/// виджета). Над виджетом подпись и курсор — его (`drag_label`).
pub(super) fn feedback(
    ctx: &egui::Context,
    locale: Locale,
    state: &ProjectModalState,
    widgets: [Rect; 2],
) {
    let Some(drag) = &state.drag else {
        return;
    };
    let Some(pos) = ctx.pointer_latest_pos() else {
        return;
    };
    if widgets.iter().any(|r| r.contains(pos)) {
        return;
    }
    ctx.set_cursor_icon(egui::CursorIcon::NoDrop);
    let theme = crate::theme::table_theme();
    let text = locale.t(Key::HubDropNowhere).replace("{n}", &drag.items.len().to_string());
    egui_vtable::dnd::paint_drag_label(
        ctx,
        Id::unique("vect_hub_dnd"),
        pos,
        text,
        theme.font_ui.clone(),
        theme.fg,
        theme.bg,
        theme.drop_denied,
    );
}

/// Куда лягут файлы из проводника: выделенный проект дерева (проект, его
/// семпл или заметка) или свободные (`None`).
pub(super) fn os_drop_target(state: &ProjectModalState) -> Option<PathBuf> {
    match state.pane {
        super::Pane::Tree => {
            let id = state.tree.cursor().filter(|id| state.tree.is_selected(*id))?;
            state.arena.get(id).map(|n| n.data().what.project().to_path_buf())
        }
        super::Pane::Free => None,
    }
}

/// Файлы из проводника над окном: сколько их (без `.vectre` — их хаб не
/// берёт).
pub(super) fn os_hovered(ctx: &egui::Context) -> usize {
    ctx.input(|i| {
        i.raw.hovered_files.iter().filter(|f| !is_project_file(f.path.as_deref())).count()
    })
}

pub(super) fn is_project_file(path: Option<&Path>) -> bool {
    path.and_then(|p| p.extension()).and_then(|e| e.to_str()) == Some("vectre")
}
