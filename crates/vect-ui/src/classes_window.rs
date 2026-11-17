//! Окно «Классы»: классы модуля — факты rdex (`TypeInfo`: RTTI трёх ABI и
//! классы таблиц без RTTI, P2), одна форма с инструментом MCP `classes`
//! ([`vect_db::class_rows`]). Данные — тот же ответ воркера, что у окна
//! «Vftable» ([`crate::vftables_window::VtablesAnswer`]): одни факты, один
//! запрос `Job::LoadVtables`.
//!
//! **Дерево по наследованию** на [`egui_vtree::virtual_tree`]: корни —
//! классы без баз в модуле; под классом — его таблицы (у таблицы — слоты),
//! затем прямые наследники. При множественном наследовании класс стоит под
//! каждой базой, а раскрывается целиком только под первой (под остальными —
//! лист со ссылкой на первую): дерево не множит поддеревья. Под фильтром —
//! совпавшие классы плоским списком.
//!
//! Колонки — Имя, Адрес (первой таблицы класса / таблицы / цели слота),
//! Слоты, Источник (RTTI с ABI или без RTTI с ярусом; у слота — вид слова
//! rdex), Базы. Enter или двойной клик — переход: класс — к его первой
//! таблице, таблица — к себе, слот — к цели.

#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;

use egui::{RichText, Ui};
use egui_vtable::{CellKind, CellStyle, ColumnDef, RowStyle};
use egui_vtree::{NodeId, TreeArena, TreeNode, TreeState, virtual_tree};
use vect_db::{ClassRow, ClassSource, VtableRow};

use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;
use crate::shell::va_digits;
use crate::theme::{accent, danger, muted, warn};
use crate::vftables_window::{NameOf, VtablesAnswer, VtablesData};
use crate::vtable::{
    cmp_ignore_ascii_case, dim_cell, filter_matches, hex_column, hex_matches, normalize_filter,
};

pub(crate) const COL_NAME: usize = 0;
pub(crate) const COL_ADDR: usize = 1;
pub(crate) const COL_SLOTS: usize = 2;
pub(crate) const COL_SOURCE: usize = 3;
pub(crate) const COL_BASES: usize = 4;

/// Слотов печатается до четырёх десятичных цифр.
const SLOT_DIGITS: usize = 4;
/// Глубина дерева наследования, дальше которой классы не вкладываются
/// (защита от цикла в фактах; у настоящих иерархий — единицы).
const MAX_DEPTH: usize = 64;

/// Окно «Классы» вкладки: фильтр и дерево (данные — у окна «Vftable»).
#[derive(Default)]
pub(crate) struct ClassesWindow {
    pub filter: String,
    pub tree: ClsTree,
}

/// Узел дерева: класс, его таблица или слот таблицы. Узел печатает свои
/// ячейки сам (`TreeNode::cell` контекста не получает).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClsNode {
    Class {
        /// Путь от корня — ключ узла (класс стоит под каждой базой).
        path: Vec<usize>,
        name: String,
        /// Первая таблица класса — адрес перехода.
        addr: Option<u64>,
        slots: usize,
        source: String,
        bases: String,
        tip: String,
        bits: u32,
        loc: Locale,
    },
    Table {
        path: Vec<usize>,
        addr: u64,
        slots: usize,
        section: String,
        bits: u32,
        loc: Locale,
    },
    Slot {
        path: Vec<usize>,
        table: u64,
        index: usize,
        target: u64,
        name: String,
        kind: String,
        bits: u32,
        loc: Locale,
    },
}

impl ClsNode {
    /// Куда ведёт переход по узлу.
    pub(crate) fn target(&self) -> Option<u64> {
        match self {
            Self::Class { addr, .. } => *addr,
            Self::Table { addr, .. } => Some(*addr),
            Self::Slot { target, .. } => Some(*target),
        }
    }
}

fn hex(out: &mut String, v: u64, bits: u32) {
    let _ = write!(out, "{v:0w$X}", w = va_digits(bits));
}

impl TreeNode for ClsNode {
    fn cell(&self, col: usize, out: &mut String) {
        out.clear();
        match self {
            Self::Class { name, addr, slots, source, bases, bits, .. } => match col {
                COL_NAME => out.push_str(name),
                COL_ADDR => {
                    if let Some(a) = addr {
                        hex(out, *a, *bits);
                    }
                }
                COL_SLOTS if *slots > 0 => {
                    let _ = write!(out, "{slots}");
                }
                COL_SOURCE => out.push_str(source),
                COL_BASES => out.push_str(bases),
                _ => {}
            },
            Self::Table { addr, slots, section, bits, .. } => match col {
                COL_NAME => {
                    let _ = write!(out, "vftable {section}");
                }
                COL_ADDR => hex(out, *addr, *bits),
                COL_SLOTS => {
                    let _ = write!(out, "{slots}");
                }
                _ => {}
            },
            Self::Slot { index, target, name, kind, bits, .. } => match col {
                COL_NAME => {
                    let _ = write!(out, "[{index}] {name}");
                }
                COL_ADDR => hex(out, *target, *bits),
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
            Self::Class { .. } => Some(RowStyle { fg: Some(accent()), ..RowStyle::default() }),
            _ => None,
        }
    }

    fn cell_style(&self, col: usize) -> Option<CellStyle> {
        match self {
            Self::Class { .. } => None,
            _ if col != COL_NAME => dim_cell(),
            _ => None,
        }
    }

    fn hover_text(&self, _col: usize) -> Option<String> {
        Some(match self {
            Self::Class { addr, tip, bits, loc, .. } => {
                let go = match addr {
                    Some(a) => loc
                        .t(Key::ClsTipClass)
                        .replace("{addr}", &format!("{a:0w$X}", w = va_digits(*bits))),
                    None => loc.t(Key::ClsTipNoTable).to_owned(),
                };
                if tip.is_empty() { go } else { format!("{tip}\n{go}") }
            }
            Self::Table { addr, bits, loc, .. } => loc
                .t(Key::VftTipTable)
                .replace("{addr}", &format!("{addr:0w$X}", w = va_digits(*bits))),
            Self::Slot { index, target, bits, loc, .. } => loc
                .t(Key::VftTipSlot)
                .replace("{index}", &index.to_string())
                .replace("{addr}", &format!("{target:0w$X}", w = va_digits(*bits))),
        })
    }

    /// Ключ переживает пересборку: путь от корня и вид узла.
    fn key(&self) -> Option<u64> {
        Some(node_key(self))
    }
}

fn node_key(n: &ClsNode) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    match n {
        ClsNode::Class { path, .. } => (0u8, path).hash(&mut h),
        ClsNode::Table { path, addr, .. } => (1u8, path, addr).hash(&mut h),
        ClsNode::Slot { path, table, index, .. } => (2u8, path, table, index).hash(&mut h),
    }
    h.finish()
}

/// Ключ пересборки арены.
#[derive(Debug, Clone, PartialEq)]
struct TreeKey {
    answer: usize,
    names: u64,
    needle: String,
    sort: Option<(usize, bool)>,
    bits: u32,
    loc: Locale,
}

/// Дерево окна: арена, состояние виджета, раскрытые узлы по ключу.
#[derive(Default)]
pub(crate) struct ClsTree {
    pub arena: TreeArena<ClsNode>,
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

impl ClsTree {
    /// Пересобрать арену, если сменились факты, имена, фильтр, сортировка,
    /// разрядность или язык.
    pub(crate) fn ensure(&mut self, input: &TreeInput<'_>, needle: &str) {
        let key = TreeKey {
            answer: Arc::as_ptr(input.answer) as usize,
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

    /// Сколько классов прошло фильтр.
    pub(crate) fn shown(&self) -> usize {
        self.shown
    }

    /// Раскрытие узла пользователем — запомнить по ключу (вне фильтра: под
    /// фильтром дерево плоское).
    fn record_expand(&mut self, id: NodeId) {
        if self.key.as_ref().is_some_and(|k| !k.needle.is_empty()) {
            return;
        }
        let Some(node) = self.arena.get(id) else { return };
        let key = node_key(node.data());
        if node.expanded() {
            self.expanded.insert(key);
        } else {
            self.expanded.remove(&key);
        }
    }

    pub(crate) fn node(&self, id: NodeId) -> Option<&ClsNode> {
        self.arena.get(id).map(|n| n.data())
    }
}

/// Имя для показа: демангл rdex без ключевого слова (`class std::exception`
/// → `std::exception`); полное имя — в данных и у MCP.
fn display_name(name: &str) -> &str {
    ["class ", "struct ", "union "].iter().find_map(|k| name.strip_prefix(k)).unwrap_or(name)
}

fn tier_text(tier: &str, loc: Locale) -> &str {
    match tier {
        "proven" => loc.t(Key::TypedTierProven),
        "inferred" => loc.t(Key::TypedTierInferred),
        "candidate" => loc.t(Key::TypedTierCandidate),
        other => other,
    }
}

fn source_text(c: &ClassRow, loc: Locale) -> String {
    let rtti = || {
        let abi = c.abi.as_deref().unwrap_or("");
        if abi.is_empty() {
            loc.t(Key::VftSourceRtti).to_owned()
        } else {
            format!("{} \u{00B7} {abi}", loc.t(Key::VftSourceRtti))
        }
    };
    match c.source {
        ClassSource::Rtti => rtti(),
        ClassSource::Rttiless => {
            format!("{} \u{00B7} {}", loc.t(Key::VftSourceRttiless), tier_text(&c.tier, loc))
        }
        ClassSource::Both => format!("{} + {}", rtti(), loc.t(Key::VftSourceRttiless)),
    }
}

/// Сборка арены: ряды классов, таблицы по адресу, имена целей слотов.
struct Builder<'a> {
    classes: &'a [ClassRow],
    tables: &'a [VtableRow],
    name_of: NameOf<'a>,
    expanded: &'a HashSet<u64>,
    sort: (usize, bool),
    bits: u32,
    loc: Locale,
    /// Имя, источник и базы класса — один раз на ряд.
    names: Vec<String>,
    sources: Vec<String>,
    bases: Vec<String>,
}

impl Builder<'_> {
    fn table(&self, addr: u64) -> Option<&VtableRow> {
        let i = self.tables.binary_search_by(|t| t.addr.cmp(&addr)).ok()?;
        self.tables.get(i)
    }

    fn slots_of(&self, c: &ClassRow) -> usize {
        c.vtables.first().and_then(|&a| self.table(a)).map_or(0, |t| t.slots.len())
    }

    fn slot_name(&self, s: &vect_db::VtableSlot) -> String {
        s.symbol
            .clone()
            .or_else(|| (self.name_of)(s.target))
            .unwrap_or_else(|| format!("sub_{:X}", s.target))
    }

    /// Порядок классов среди соседей по колонке сортировки.
    fn sort_rows(&self, rows: &mut [usize]) {
        let (col, asc) = self.sort;
        let first = |i: usize| self.classes[i].vtables.first().copied().unwrap_or(u64::MAX);
        rows.sort_by(|&a, &b| {
            let ord = match col {
                COL_ADDR => first(a).cmp(&first(b)),
                COL_SLOTS => self.slots_of(&self.classes[a]).cmp(&self.slots_of(&self.classes[b])),
                COL_SOURCE => self.sources[a].cmp(&self.sources[b]),
                COL_BASES => self.bases[a].cmp(&self.bases[b]),
                _ => Ordering::Equal,
            }
            .then_with(|| cmp_ignore_ascii_case(&self.names[a], &self.names[b]))
            .then(a.cmp(&b));
            if asc { ord } else { ord.reverse() }
        });
    }

    fn class_node(&self, row: usize, path: Vec<usize>, also: Option<&str>) -> ClsNode {
        let c = &self.classes[row];
        let mut tip: Vec<String> = Vec::new();
        tip.extend(c.raw_name.iter().cloned());
        if let Some(first) = also {
            tip.push(self.loc.t(Key::ClsAlsoUnder).replace("{base}", first));
        }
        if c.vtables.len() > 1 {
            tip.push(self.loc.t(Key::ClsTables).replace("{count}", &c.vtables.len().to_string()));
        }
        if !c.derived.is_empty() {
            tip.push(self.loc.t(Key::ClsDerived).replace("{count}", &c.derived.len().to_string()));
        }
        ClsNode::Class {
            path,
            name: self.names[row].clone(),
            addr: c.vtables.first().copied(),
            slots: self.slots_of(c),
            source: self.sources[row].clone(),
            bases: self.bases[row].clone(),
            tip: tip.join("\n"),
            bits: self.bits,
            loc: self.loc,
        }
    }

    /// Таблицы класса и слоты под узлом `parent`.
    fn add_tables(
        &self,
        arena: &mut TreeArena<ClsNode>,
        parent: NodeId,
        row: usize,
        path: &[usize],
    ) {
        for &addr in &self.classes[row].vtables {
            let Some(t) = self.table(addr) else { continue };
            let node = ClsNode::Table {
                path: path.to_vec(),
                addr,
                slots: t.slots.len(),
                section: t.section.clone(),
                bits: self.bits,
                loc: self.loc,
            };
            let key = node_key(&node);
            let Some(id) = arena.add_child(parent, node) else { continue };
            for (index, s) in t.slots.iter().enumerate() {
                let _ = arena.add_child(
                    id,
                    ClsNode::Slot {
                        path: path.to_vec(),
                        table: addr,
                        index,
                        target: s.target,
                        name: self.slot_name(s),
                        kind: s.kind.clone(),
                        bits: self.bits,
                        loc: self.loc,
                    },
                );
            }
            let _ = arena.set_expanded(id, self.expanded.contains(&key));
        }
    }

    /// Класс `row` под `parent` (или корнем) с таблицами и наследниками:
    /// целиком — под первой базой, под прочими — лист.
    fn add_class(
        &self,
        arena: &mut TreeArena<ClsNode>,
        parent: Option<NodeId>,
        row: usize,
        path: &[usize],
    ) {
        let mut path = path.to_vec();
        path.push(row);
        let primary = match path.len().checked_sub(2).map(|i| path[i]) {
            None => true,
            Some(up) => self.classes[row].bases.first() == Some(&up),
        };
        let also = (!primary)
            .then(|| self.classes[row].bases.first().map(|&b| self.names[b].as_str()))
            .flatten();
        let node = self.class_node(row, path.clone(), also);
        let key = node_key(&node);
        let id = match parent {
            None => arena.add_root(node),
            Some(p) => match arena.add_child(p, node) {
                Some(id) => id,
                None => return,
            },
        };
        let on_path = path[..path.len() - 1].contains(&row);
        if !primary || on_path || path.len() > MAX_DEPTH {
            return;
        }
        self.add_tables(arena, id, row, &path);
        let mut kids = self.classes[row].derived.clone();
        kids.retain(|&k| k < self.classes.len());
        self.sort_rows(&mut kids);
        for k in kids {
            self.add_class(arena, Some(id), k, &path);
        }
        let _ = arena.set_expanded(id, self.expanded.contains(&key));
    }
}

/// Собрать арену. Без фильтра — лес наследования; с фильтром — совпавшие
/// классы корнями (с таблицами). Ответ — арена и число классов в ней на
/// верхнем уровне.
fn build(
    input: &TreeInput<'_>,
    needle: &str,
    sort: Option<(usize, bool)>,
    expanded: &HashSet<u64>,
) -> (TreeArena<ClsNode>, usize) {
    let answer = input.answer;
    let classes = &answer.classes;
    let names: Vec<String> = classes.iter().map(|c| display_name(&c.name).to_owned()).collect();
    let sources: Vec<String> = classes.iter().map(|c| source_text(c, input.loc)).collect();
    let bases: Vec<String> = classes
        .iter()
        .map(|c| {
            c.bases.iter().filter_map(|&b| names.get(b).cloned()).collect::<Vec<_>>().join(", ")
        })
        .collect();
    let b = Builder {
        classes,
        tables: &answer.rows,
        name_of: input.name_of,
        expanded,
        sort: sort.unwrap_or((COL_NAME, true)),
        bits: input.bits,
        loc: input.loc,
        names,
        sources,
        bases,
    };
    let mut arena = TreeArena::<ClsNode>::new();
    if needle.is_empty() {
        let mut roots: Vec<usize> = (0..classes.len())
            .filter(|&i| classes[i].bases.iter().all(|&p| p >= classes.len()))
            .collect();
        b.sort_rows(&mut roots);
        let shown = roots.len();
        for r in roots {
            b.add_class(&mut arena, None, r, &[]);
        }
        return (arena, shown);
    }
    let mut hits: Vec<usize> = (0..classes.len())
        .filter(|&i| {
            let c = &classes[i];
            filter_matches(&b.names[i], needle)
                || c.raw_name.as_deref().is_some_and(|r| filter_matches(r, needle))
                || filter_matches(&b.bases[i], needle)
                || filter_matches(&b.sources[i], needle)
                || c.vtables.iter().any(|&a| hex_matches(a, needle))
        })
        .collect();
    b.sort_rows(&mut hits);
    for &r in &hits {
        let node = b.class_node(r, vec![r], None);
        let id = arena.add_root(node);
        b.add_tables(&mut arena, id, r, &[r]);
    }
    (arena, hits.len())
}

fn columns(loc: Locale, bits: u32) -> [ColumnDef; 5] {
    [
        ColumnDef::new(loc.t(Key::ColName))
            .stretch(1.0)
            .min(200.0)
            .hideable(false)
            .sort_external(true),
        hex_column(loc.t(Key::ColAddr), va_digits(bits)).sort_external(true),
        hex_column(loc.t(Key::ColSlots), SLOT_DIGITS).sort_external(true),
        ColumnDef::new(loc.t(Key::ColSource)).min(110.0).sort_external(true),
        ColumnDef::new(loc.t(Key::ColBases)).min(140.0).sort_external(true),
    ]
}

/// Что окно знает за кадр.
pub(crate) struct ClsFrame<'a> {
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

/// Тело окна над данными окна «Vftable». Ответ — адрес перехода.
pub(crate) fn pane(
    ui: &mut Ui,
    fr: &ClsFrame<'_>,
    data: Option<&VtablesData>,
    win: &mut ClassesWindow,
) -> Option<u64> {
    let loc = fr.loc;
    let answer = match data {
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
        .t(Key::ClassesHeader)
        .replace("{module}", &answer.module)
        .replace("{count}", &answer.classes.len().to_string());
    ui.horizontal(|ui| {
        ui.label(RichText::new(header).color(muted()));
        if !answer.diagnostics.is_empty() {
            let note = loc
                .t(Key::VftablesDiagnostics)
                .replace("{count}", &answer.diagnostics.len().to_string());
            let _ = ui.label(RichText::new(note).color(warn())).tip(answer.diagnostics.join("\n"));
        }
    });
    if answer.classes.is_empty() {
        state_line(ui, loc.t(Key::ClassesEmpty), muted());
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
        answer.classes.len(),
        None,
    );
    if win.tree.arena.is_empty() {
        state_line(ui, loc.t(Key::StateEmpty), muted());
        return None;
    }
    let cols = columns(loc, fr.bits);
    let events = virtual_tree(
        ui,
        egui::Id::unique(("classes", fr.image_id)),
        &mut win.tree.arena,
        &cols,
        &crate::vtable::tree_config(),
        crate::theme::table_theme(),
        &mut win.tree.state,
    );
    crate::notice::tree_events(ui.ctx(), crate::notice::Surface::Classes, &events);
    if let Some(id) = events.toggled_expand {
        win.tree.record_expand(id);
    }
    if events.sort_changed {
        win.tree.ensure(&input, &needle);
    }
    events
        .activated
        .or(events.double_clicked)
        .and_then(|id| win.tree.node(id))
        .and_then(ClsNode::target)
}
