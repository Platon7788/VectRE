//! Окно «Vftable»: таблицы виртуальных методов модуля — факты rdex
//! (`TypeInfo`: RTTI трёх ABI и таблицы без RTTI, P2), одна форма с
//! инструментом MCP `vtables` ([`vect_db::vtable_rows`]).
//!
//! **Дерево** на [`egui_vtree::virtual_tree`]: таблица → её слоты. Колонки —
//! Имя (классы таблицы; у слота — `[номер] имя цели`), Адрес (таблицы /
//! цели слота), Слоты (число), Источник (RTTI или без RTTI с ярусом; у
//! слота — вид слова rdex), Секция. Enter или двойной клик — переход:
//! таблица — к ней в листинге, слот — к его цели.
//!
//! **Модуль.** У PE — сам образ; у минидампа — модуль под позицией листинга:
//! уходит позиция в другой модуль — окно спрашивает его таблицы
//! (`Job::LoadVtables`, salsa-memo `module_types` — раз на модуль).
//!
//! Таблицы свёрнуты; раскрытые помнятся по адресу и переживают фильтр и
//! сортировку. Фильтр — по имени таблицы, её классам и символам, адресу,
//! секции и именам целей слотов (совпал только слот — таблица раскрыта).

#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::{CellKind, CellStyle, ColumnDef, RowStyle};
use egui_vtree::{NodeId, TreeArena, TreeNode, TreeState, virtual_tree};
use vect_db::{VtableRow, VtableSource};

use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;
use crate::shell::va_digits;
use crate::theme::{accent, danger, muted, warn};
use crate::vtable::{
    cmp_ignore_ascii_case, dim_cell, filter_matches, hex_column, hex_matches, normalize_filter,
};

pub(crate) const COL_NAME: usize = 0;
pub(crate) const COL_ADDR: usize = 1;
pub(crate) const COL_SLOTS: usize = 2;
pub(crate) const COL_SOURCE: usize = 3;
pub(crate) const COL_SECTION: usize = 4;

/// Слотов печатается до четырёх десятичных цифр.
const SLOT_DIGITS: usize = 4;

/// Типы модуля — ответ воркера на `Job::LoadVtables`: таблицы для окна
/// «Vftable» и классы для окна «Классы» ([`crate::classes_window`]) — одни
/// факты rdex, один запрос.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VtablesAnswer {
    /// Модуль: база, конец (не включая), имя файла.
    pub base: u64,
    pub end: u64,
    pub module: String,
    pub rows: Vec<VtableRow>,
    /// Классы модуля ([`vect_db::class_rows`]).
    pub classes: Vec<vect_db::ClassRow>,
    /// Что rdex сказал о типах модуля (не `Note`): строки окна «Диагностики».
    pub diagnostics: Vec<String>,
}

impl VtablesAnswer {
    fn covers(&self, addr: u64) -> bool {
        (self.base..self.end).contains(&addr)
    }
}

/// Состояние данных окна у образа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VtablesData {
    /// Запрошены таблицы модуля под этим адресом.
    Loading(u64),
    Ready(Arc<VtablesAnswer>),
    /// Отказ для адреса (модуля нет, rdex отказал, слот закрыт).
    Failed(u64, String),
}

/// Окно «Vftable» вкладки: данные, фильтр, дерево.
#[derive(Default)]
pub(crate) struct VftablesWindow {
    pub data: Option<VtablesData>,
    pub filter: String,
    pub tree: VftTree,
}

impl VftablesWindow {
    /// Адрес, таблицы модуля которого надо запросить, чтобы окно показало
    /// модуль позиции `pos` (`None` — уже есть или уже спрошено).
    pub(crate) fn wants(&self, pos: u64) -> Option<u64> {
        match &self.data {
            None => Some(pos),
            Some(VtablesData::Ready(a)) if a.covers(pos) => None,
            Some(VtablesData::Loading(at) | VtablesData::Failed(at, _)) if *at == pos => None,
            // Ждём ответа на прежний адрес — новый спросим после него.
            Some(VtablesData::Loading(_)) => None,
            Some(_) => Some(pos),
        }
    }

    /// Ответ воркера для адреса `addr` (устаревший — мимо).
    pub(crate) fn answer(&mut self, addr: u64, answer: Result<VtablesAnswer, String>) {
        if !matches!(self.data, Some(VtablesData::Loading(at)) if at == addr) {
            return;
        }
        self.data = Some(match answer {
            Ok(a) => VtablesData::Ready(Arc::new(a)),
            Err(e) => VtablesData::Failed(addr, e),
        });
    }
}

/// Узел дерева: таблица или её слот. Узел печатает свои ячейки сам
/// (`TreeNode::cell` контекста не получает).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VftNode {
    Table {
        addr: u64,
        name: String,
        slots: usize,
        source: String,
        section: String,
        /// Всплывающая подсказка: символы, демангл, общая, обрезана.
        tip: String,
        bits: u32,
        loc: Locale,
    },
    Slot {
        table: u64,
        index: usize,
        target: u64,
        name: String,
        kind: String,
        bits: u32,
        loc: Locale,
    },
}

impl VftNode {
    /// Куда ведёт переход по узлу.
    pub(crate) fn target(&self) -> u64 {
        match self {
            Self::Table { addr, .. } => *addr,
            Self::Slot { target, .. } => *target,
        }
    }
}

impl TreeNode for VftNode {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match self {
            Self::Table { addr, name, slots, source, section, bits, .. } => match col {
                COL_NAME => out.push_str(name),
                COL_ADDR => {
                    let _ = write!(out, "{addr:0w$X}", w = va_digits(*bits));
                }
                COL_SLOTS => {
                    let _ = write!(out, "{slots}");
                }
                COL_SOURCE => out.push_str(source),
                COL_SECTION => out.push_str(section),
                _ => {}
            },
            Self::Slot { index, target, name, kind, bits, .. } => match col {
                COL_NAME => {
                    let _ = write!(out, "[{index}] {name}");
                }
                COL_ADDR => {
                    let _ = write!(out, "{target:0w$X}", w = va_digits(*bits));
                }
                COL_SOURCE => out.push_str(kind),
                _ => {}
            },
        }
    }

    fn cell_kind(&self, _col: usize) -> CellKind {
        CellKind::Text
    }

    fn row_style(&self) -> Option<RowStyle> {
        match self {
            Self::Table { .. } => Some(RowStyle { fg: Some(accent()), ..RowStyle::default() }),
            Self::Slot { .. } => None,
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        match self {
            Self::Slot { .. } if col != COL_NAME => dim_cell(),
            _ => None,
        }
    }

    fn hover_text(&self, _col: usize) -> Option<String> {
        Some(match self {
            Self::Table { addr, tip, bits, loc, .. } => {
                let go = loc
                    .t(Key::VftTipTable)
                    .replace("{addr}", &format!("{addr:0w$X}", w = va_digits(*bits)));
                if tip.is_empty() { go } else { format!("{tip}\n{go}") }
            }
            Self::Slot { index, target, bits, loc, .. } => loc
                .t(Key::VftTipSlot)
                .replace("{index}", &index.to_string())
                .replace("{addr}", &format!("{target:0w$X}", w = va_digits(*bits))),
        })
    }

    /// Ключ переживает пересборку: таблица — по адресу, слот — по таблице и
    /// номеру.
    fn key(&self) -> Option<u64> {
        use std::hash::{Hash, Hasher};
        let mut h = std::hash::DefaultHasher::new();
        match self {
            Self::Table { addr, .. } => (0u8, addr).hash(&mut h),
            Self::Slot { table, index, .. } => (1u8, table, index).hash(&mut h),
        }
        Some(h.finish())
    }
}

/// Имя цели слота: символ PDB, иначе имя функции образа, иначе `sub_…`.
pub(crate) type NameOf<'a> = &'a dyn Fn(u64) -> Option<String>;

/// Ключ пересборки арены.
#[derive(Debug, Clone, PartialEq)]
struct TreeKey {
    rows: usize,
    names: u64,
    needle: String,
    sort: Option<(usize, bool)>,
    bits: u32,
    loc: Locale,
}

/// Дерево окна: арена, состояние виджета, раскрытые таблицы по адресу.
#[derive(Default)]
pub(crate) struct VftTree {
    pub arena: TreeArena<VftNode>,
    pub state: TreeState,
    expanded: HashSet<u64>,
    key: Option<TreeKey>,
    shown: usize,
}

/// Что дерево видит в кадре.
pub(crate) struct TreeInput<'a> {
    pub answer: &'a Arc<VtablesAnswer>,
    /// Версия имён образа (переименование меняет имена слотов).
    pub names_version: u64,
    pub name_of: NameOf<'a>,
    pub bits: u32,
    pub loc: Locale,
}

impl VftTree {
    /// Пересобрать арену, если сменились таблицы, имена, фильтр,
    /// сортировка, разрядность или язык.
    pub(crate) fn ensure(&mut self, input: &TreeInput<'_>, needle: &str) {
        let key = TreeKey {
            rows: Arc::as_ptr(input.answer) as usize,
            names: input.names_version,
            needle: needle.to_owned(),
            sort: self.state.sort(),
            bits: input.bits,
            loc: input.loc,
        };
        if self.key.as_ref() == Some(&key) {
            return;
        }
        let (mut arena, shown) = build(input, needle, key.sort, &self.expanded);
        let _ = self.state.remap_selection_by_key(&self.arena, &mut arena);
        self.arena = arena;
        self.shown = shown;
        self.key = Some(key);
    }

    /// Сколько таблиц прошло фильтр.
    pub(crate) fn shown(&self) -> usize {
        self.shown
    }

    /// Раскрытие таблицы пользователем — запомнить по адресу (вне фильтра:
    /// под фильтром раскрытие — его, не пользователя).
    fn record_expand(&mut self, id: NodeId) {
        if self.key.as_ref().is_some_and(|k| !k.needle.is_empty()) {
            return;
        }
        let Some(node) = self.arena.get(id) else { return };
        let VftNode::Table { addr, .. } = node.data() else { return };
        if node.expanded() {
            self.expanded.insert(*addr);
        } else {
            self.expanded.remove(addr);
        }
    }

    pub(crate) fn node(&self, id: NodeId) -> Option<&VftNode> {
        self.arena.get(id).map(|n| n.data())
    }
}

/// Имя таблицы: классы, иначе демангл или символ, иначе `vftable_<адрес>`.
fn table_name(r: &VtableRow) -> String {
    if !r.classes.is_empty() {
        return r.classes.join(", ");
    }
    r.demangled
        .clone()
        .or_else(|| r.symbols.first().cloned())
        .unwrap_or_else(|| format!("vftable_{:X}", r.addr))
}

fn source_text(r: &VtableRow, loc: Locale) -> String {
    match r.source {
        VtableSource::Rtti => loc.t(Key::VftSourceRtti).to_owned(),
        VtableSource::Rttiless => {
            let tier = match r.tier.as_str() {
                "proven" => loc.t(Key::TypedTierProven),
                "inferred" => loc.t(Key::TypedTierInferred),
                "candidate" => loc.t(Key::TypedTierCandidate),
                other => other,
            };
            format!("{} \u{00B7} {tier}", loc.t(Key::VftSourceRttiless))
        }
    }
}

fn table_tip(r: &VtableRow, loc: Locale) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.extend(r.symbols.iter().cloned());
    if let Some(d) = &r.demangled {
        lines.push(d.clone());
    }
    if r.classes.len() > 1 {
        lines.push(format!("{}: {}", loc.t(Key::VftShared), r.classes.join(", ")));
    }
    if r.ended_by == "not_read" {
        lines.push(loc.t(Key::VftPartial).to_owned());
    }
    lines.join("\n")
}

/// Собрать арену: таблицы под фильтром в порядке сортировки, под каждой —
/// её слоты. Ответ — арена и число таблиц.
fn build(
    input: &TreeInput<'_>,
    needle: &str,
    sort: Option<(usize, bool)>,
    expanded: &HashSet<u64>,
) -> (TreeArena<VftNode>, usize) {
    let (bits, loc) = (input.bits, input.loc);
    let rows = &input.answer.rows;
    let slot_name = |s: &vect_db::VtableSlot| {
        s.symbol
            .clone()
            .or_else(|| (input.name_of)(s.target))
            .unwrap_or_else(|| format!("sub_{:X}", s.target))
    };
    struct Pick {
        row: usize,
        name: String,
        source: String,
        /// Фильтр совпал только со слотом — таблица раскрыта.
        by_slot: bool,
    }
    let mut picks: Vec<Pick> = Vec::with_capacity(rows.len());
    for (row, r) in rows.iter().enumerate() {
        let name = table_name(r);
        let source = source_text(r, loc);
        let mut by_slot = false;
        if !needle.is_empty() {
            let own = filter_matches(&name, needle)
                || r.symbols.iter().any(|s| filter_matches(s, needle))
                || hex_matches(r.addr, needle)
                || filter_matches(&r.section, needle)
                || filter_matches(&source, needle);
            if !own {
                by_slot = r.slots.iter().any(|s| {
                    hex_matches(s.target, needle) || filter_matches(&slot_name(s), needle)
                });
                if !by_slot {
                    continue;
                }
            }
        }
        picks.push(Pick { row, name, source, by_slot });
    }
    let (col, asc) = sort.unwrap_or((COL_ADDR, true));
    picks.sort_by(|a, b| {
        let (ra, rb) = (&rows[a.row], &rows[b.row]);
        let ord = match col {
            COL_NAME => cmp_ignore_ascii_case(&a.name, &b.name),
            COL_SLOTS => ra.slots.len().cmp(&rb.slots.len()),
            COL_SOURCE => a.source.cmp(&b.source),
            COL_SECTION => ra.section.cmp(&rb.section),
            _ => Ordering::Equal,
        }
        .then(ra.addr.cmp(&rb.addr));
        if asc { ord } else { ord.reverse() }
    });
    let mut arena = TreeArena::<VftNode>::new();
    for p in &picks {
        let r = &rows[p.row];
        let root = arena.add_root(VftNode::Table {
            addr: r.addr,
            name: p.name.clone(),
            slots: r.slots.len(),
            source: p.source.clone(),
            section: r.section.clone(),
            tip: table_tip(r, loc),
            bits,
            loc,
        });
        for (index, s) in r.slots.iter().enumerate() {
            let _ = arena.add_child(
                root,
                VftNode::Slot {
                    table: r.addr,
                    index,
                    target: s.target,
                    name: slot_name(s),
                    kind: s.kind.clone(),
                    bits,
                    loc,
                },
            );
        }
        let open = if needle.is_empty() { expanded.contains(&r.addr) } else { p.by_slot };
        let _ = arena.set_expanded(root, open);
    }
    (arena, picks.len())
}

fn columns(loc: Locale, bits: u32) -> [ColumnDef; 5] {
    [
        ColumnDef::new(loc.t(Key::ColName))
            .stretch(1.0)
            .min(180.0)
            .hideable(false)
            .sort_external(true),
        hex_column(loc.t(Key::ColAddr), va_digits(bits)).sort_external(true),
        hex_column(loc.t(Key::ColSlots), SLOT_DIGITS).sort_external(true),
        ColumnDef::new(loc.t(Key::ColSource)).min(110.0).sort_external(true),
        ColumnDef::new(loc.t(Key::ColSection)).min(70.0).sort_external(true),
    ]
}

/// Что окно знает за кадр.
pub(crate) struct VftFrame<'a> {
    pub image_id: u64,
    pub loc: Locale,
    pub bits: u32,
    pub analysis_open: bool,
    pub names_version: u64,
    pub name_of: NameOf<'a>,
}

fn state_line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

/// Тело окна. Ответ — адрес перехода (таблица или цель слота).
pub(crate) fn pane(ui: &mut Ui, fr: &VftFrame<'_>, win: &mut VftablesWindow) -> Option<u64> {
    let loc = fr.loc;
    let answer = match &win.data {
        _ if !fr.analysis_open => {
            state_line(ui, loc.t(Key::SampleLockedHint), muted());
            return None;
        }
        None | Some(VtablesData::Loading(_)) => {
            state_line(ui, loc.t(Key::VftablesLoading), muted());
            return None;
        }
        Some(VtablesData::Failed(_, err)) => {
            state_line(ui, err, danger());
            return None;
        }
        Some(VtablesData::Ready(a)) => Arc::clone(a),
    };
    let header = loc
        .t(Key::VftablesHeader)
        .replace("{module}", &answer.module)
        .replace("{count}", &answer.rows.len().to_string());
    ui.horizontal(|ui| {
        ui.label(RichText::new(header).color(muted()));
        if !answer.diagnostics.is_empty() {
            let note = loc
                .t(Key::VftablesDiagnostics)
                .replace("{count}", &answer.diagnostics.len().to_string());
            let _ = ui.label(RichText::new(note).color(warn())).tip(answer.diagnostics.join("\n"));
        }
    });
    if answer.rows.is_empty() {
        state_line(ui, loc.t(Key::VftablesEmpty), muted());
        return None;
    }
    let needle = normalize_filter(&win.filter);
    let input = TreeInput {
        answer: &answer,
        names_version: fr.names_version,
        name_of: fr.name_of,
        bits: fr.bits,
        loc,
    };
    win.tree.ensure(&input, &needle);
    crate::tools::catalog_filter(
        ui,
        loc,
        &mut win.filter,
        win.tree.shown(),
        answer.rows.len(),
        None,
    );
    if win.tree.arena.is_empty() {
        state_line(ui, loc.t(Key::StateEmpty), muted());
        return None;
    }
    let cols = columns(loc, fr.bits);
    let events = virtual_tree(
        ui,
        egui::Id::unique(("vftables", fr.image_id)),
        &mut win.tree.arena,
        &cols,
        &crate::vtable::tree_config(),
        crate::theme::table_theme(),
        &mut win.tree.state,
    );
    crate::notice::tree_events(ui.ctx(), crate::notice::Surface::Vftables, &events);
    if let Some(id) = events.toggled_expand {
        win.tree.record_expand(id);
    }
    if events.sort_changed {
        win.tree.ensure(&input, &needle);
    }
    events.activated.or(events.double_clicked).and_then(|id| win.tree.node(id)).map(VftNode::target)
}
