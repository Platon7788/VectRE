//! «Все строки» — каждая строка отчёта (`Report::rows`, те же, что у MCP и
//! CLI) деревом `egui-vtree`: раздел → строки, одни колонки на все
//! разделы. Подпись строки — на языке интерфейса, стабильный ключ — во
//! всплывающей подсказке. «Скрыть нули» убирает счётчики со значением 0 из
//! дерева, но не из отчёта.

use std::fmt::Write as _;

use egui_vtable::{Align, CellStyle, ColumnDef};
use egui_vtree::{TreeArena, TreeNodeCtx, TreeState};
use vect_image::emulate::report::{Quality, Row, Section, Value};

use crate::i18n::{Key, Locale};
use crate::vtable::{dim_cell, filter_matches};

const COL_NAME: usize = 0;
const COL_VALUE: usize = 1;
const COL_QUALITY: usize = 2;

/// Узел: раздел или строка (индекс в `rows`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Node {
    Section(Section),
    Row(u32),
}

pub(super) struct Cx<'a> {
    pub rows: &'a [Row],
    pub loc: Locale,
}

/// Дерево и его состояние; строится заново при смене «Скрыть нули».
#[derive(Default)]
pub(super) struct AllRows {
    pub arena: TreeArena<Node>,
    pub state: TreeState,
    pub filter: String,
    pub hide_zeros: bool,
    built: Option<bool>,
}

impl AllRows {
    pub(super) fn new() -> Self {
        Self { hide_zeros: true, ..Self::default() }
    }

    /// Построить дерево, если ещё нет или сменилось «Скрыть нули».
    pub(super) fn ensure(&mut self, rows: &[Row]) {
        if self.built == Some(self.hide_zeros) {
            return;
        }
        let mut arena = TreeArena::new();
        for section in Section::ALL {
            let mut root = None;
            for (i, row) in rows.iter().enumerate() {
                if row.section != section || (self.hide_zeros && is_zero(row)) {
                    continue;
                }
                let parent = *root.get_or_insert_with(|| arena.add_root(Node::Section(section)));
                let _ = arena.add_child(parent, Node::Row(i as u32));
            }
        }
        arena.expand_all();
        self.arena = arena;
        self.built = Some(self.hide_zeros);
    }
}

/// Пустой счётчик: `0`, в том числе «усечено: 0».
fn is_zero(row: &Row) -> bool {
    row.value == Value::Count(0)
}

pub(super) fn columns(loc: Locale) -> [ColumnDef; 3] {
    [
        ColumnDef::new(loc.t(Key::EmuColParam)).min(220.0).hideable(false),
        ColumnDef::new(loc.t(Key::EmuColValue)).stretch(1.0).min(200.0).mono(true),
        ColumnDef::new(loc.t(Key::EmuColQuality)).min(80.0).align(Align::Left),
    ]
}

pub(super) fn section_title(loc: Locale, section: Section) -> &'static str {
    loc.t(match section {
        Section::Verdict => Key::EmulateSectionVerdict,
        Section::Diagnosis => Key::EmulateSectionDiagnosis,
        Section::Steps => Key::EmulateSectionSteps,
        Section::Limits => Key::EmulateSectionLimits,
        Section::Speed => Key::EmulateSectionSpeed,
        Section::Coverage => Key::EmulateSectionCoverage,
        Section::Calls => Key::EmulateSectionCalls,
        Section::Writes => Key::EmulateSectionWrites,
        Section::Exceptions => Key::EmulateSectionExceptions,
        Section::Registers => Key::EmulateSectionRegisters,
        Section::Stamp => Key::EmulateSectionStamp,
    })
}

fn quality_label(loc: Locale, quality: Quality) -> &'static str {
    match quality {
        Quality::Exact => "",
        Quality::Measured => loc.t(Key::EmulateQualityMeasured),
        Quality::Truncated => loc.t(Key::EmulateQualityTruncated),
        Quality::Unknown => loc.t(Key::EmulateQualityUnknown),
    }
}

/// Подписи строк: ключ → (ru, en). Ключа нет — показывается он сам
/// (регистры и ключи новее этой таблицы).
const LABELS: &[(&str, &str, &str)] = &[
    ("stop.reason", "причина", "reason"),
    ("stop.at", "где", "where"),
    ("stop.exit_code", "код выхода", "exit code"),
    ("stop.import", "импорт", "import"),
    ("stop.libraries", "библиотеки", "libraries"),
    ("stop.by_dispatcher", "через диспетчер", "through the dispatcher"),
    ("stop.iat_slot", "слот IAT", "IAT slot"),
    ("stop.original_target", "исходная цель", "original target"),
    ("stop.detail", "подробность", "detail"),
    ("stop.entry_sp", "стек на входе", "stack at entry"),
    ("stop.requested_sp", "запрошенный стек", "requested stack"),
    ("stop.address", "адрес обращения", "accessed address"),
    ("stop.access", "обращение", "access"),
    ("stop.steps", "инструкций", "instructions"),
    ("stop.bound", "предел", "bound"),
    ("stop.count", "счёт", "count"),
    ("stop.budget", "бюджет", "budget"),
    ("stop.unit", "единица", "unit"),
    ("stop.code", "код", "code"),
    ("stop.depth", "глубина", "depth"),
    ("stop.mnemonic", "инструкция", "instruction"),
    ("stop.handler", "обработчик", "handler"),
    ("stop.repeats", "повторов подряд", "times in a row"),
    ("stop.number", "номер системного вызова", "system service number"),
    ("stop.gate", "вход в систему", "system call gate"),
    ("stop.service", "системный вызов", "system service"),
    ("stop.class", "класс информации", "information class"),
    ("process.thread", "нить", "thread"),
    ("process.teb", "TEB", "TEB"),
    ("process.teb_proof", "как доказан TEB", "how the TEB is proven"),
    ("process.module", "модуль функции", "the function's module"),
    ("process.heaps", "куч дампа", "dump heaps"),
    ("diagnosis.cause", "причина", "cause"),
    ("diagnosis.address", "адрес", "address"),
    ("diagnosis.access", "обращение", "access"),
    ("diagnosis.slot", "незаданный слот", "unset slot"),
    ("diagnosis.offset", "смещение от метки", "offset from the marker"),
    ("diagnosis.via", "через регистр", "through register"),
    ("diagnosis.argument", "аргумент", "argument"),
    ("diagnosis.evidence", "основание", "evidence"),
    ("diagnosis.limit", "лимит", "limit"),
    ("diagnosis.limit_ms", "лимит, мс", "limit, ms"),
    ("diagnosis.code", "код", "code"),
    ("diagnosis.exception", "исключение", "exception"),
    ("diagnosis.entry_sp", "стек на входе", "stack at entry"),
    ("diagnosis.requested_sp", "запрошенный стек", "requested stack"),
    ("diagnosis.handler", "обработчик", "handler"),
    ("diagnosis.repeats", "повторов подряд", "times in a row"),
    ("diagnosis.summary", "кратко", "summary"),
    ("diagnosis.hint", "что сделать", "what to do"),
    ("steps.total", "всего", "total"),
    ("steps.guest", "своих", "the guest's own"),
    ("steps.api", "в API", "in APIs"),
    ("limits.steps", "инструкции", "instructions"),
    ("limits.accesses", "обращения к данным", "data accesses"),
    ("limits.bytes_written", "записано байт", "bytes written"),
    ("limits.commit_peak", "пик выделенной памяти", "commit peak"),
    ("limits.written_list", "список записей", "written list"),
    ("limits.calls_listed", "вызовов в журнале", "calls listed"),
    ("speed.setup", "подготовка", "setup"),
    ("speed.run", "прогон", "run"),
    ("speed.steps_per_second", "инструкций в секунду", "instructions per second"),
    ("speed.decodes", "декодирований", "decodes"),
    ("speed.slow_fetches", "медленных выборок", "slow fetches"),
    ("speed.env_instructions", "бюджет: инструкции", "budget: instructions"),
    ("speed.env_wall", "бюджет: время", "budget: time"),
    ("speed.env_calls", "бюджет: вызовы", "budget: calls"),
    ("speed.env_host_bytes", "бюджет: память", "budget: memory"),
    ("speed.env_budget", "бюджет среды", "environment budget"),
    ("coverage.distinct", "разных адресов", "distinct addresses"),
    ("coverage.in_code", "в коде образа", "in the image's code"),
    ("coverage.hot", "частый адрес", "hot address"),
    ("calls.total", "всего", "total"),
    ("calls.listed", "в журнале", "listed"),
    ("calls.cut", "не попало в журнал", "not listed"),
    ("calls.placeholder", "ответила заглушка", "answered by a placeholder"),
    ("calls.by_model", "кто отвечал", "answered by"),
    ("calls.import", "импорт", "import"),
    ("calls.imports_cut", "импортов сверх списка", "imports past the list"),
    ("calls.last_listed", "последний в журнале", "last listed"),
    ("calls.call", "вызов", "call"),
    ("calls.log_cut", "вызовов сверх журнала", "calls past the log"),
    ("writes.ranges", "диапазонов", "ranges"),
    ("writes.bytes", "байт", "bytes"),
    ("writes.code_bytes", "байт в коде", "bytes in code"),
    ("writes.cut", "диапазонов сверх лимита", "ranges past the limit"),
    ("writes.range", "диапазон", "range"),
    ("writes.list_cut", "диапазонов сверх списка", "ranges past the list"),
    ("exceptions.handler_calls", "запусков обработчиков", "handler runs"),
    ("exceptions.handler", "обработчик", "handler"),
    ("exceptions.cut", "сверх списка", "past the list"),
    ("stamp.vectre", "VectRE", "VectRE"),
    ("stamp.facts", "факты rdex", "rdex facts"),
    ("stamp.remu64", "remu64", "remu64"),
];

/// Подпись строки с ключом `key`.
pub(super) fn row_label(loc: Locale, key: &'static str) -> &'static str {
    LABELS.iter().find(|(k, _, _)| *k == key).map_or(key, |(_, ru, en)| match loc {
        Locale::Ru => ru,
        Locale::En => en,
    })
}

impl<'a> TreeNodeCtx<Cx<'a>> for Node {
    fn cell(&self, cx: &Cx<'a>, col: usize, out: &mut String) {
        out.clear();
        match *self {
            Node::Section(section) => {
                if col == COL_NAME {
                    out.push_str(section_title(cx.loc, section));
                }
            }
            Node::Row(i) => {
                let Some(row) = cx.rows.get(i as usize) else { return };
                match col {
                    COL_NAME => out.push_str(row_label(cx.loc, row.key)),
                    COL_VALUE => {
                        let _ = write!(out, "{}", row.value.display());
                    }
                    COL_QUALITY => out.push_str(quality_label(cx.loc, row.quality)),
                    _ => {}
                }
            }
        }
    }

    fn cell_style(&self, _cx: &Cx<'a>, col: usize) -> Option<CellStyle> {
        match (self, col) {
            (Node::Row(_), COL_QUALITY) => dim_cell(),
            _ => None,
        }
    }

    fn matches(&self, cx: &Cx<'a>, needle: &str) -> bool {
        let mut text = String::new();
        let hit = (0..3).any(|col| {
            self.cell(cx, col, &mut text);
            filter_matches(&text, needle)
        });
        hit || matches!(self, Node::Row(i) if cx.rows.get(*i as usize).is_some_and(|r| filter_matches(r.key, needle)))
    }

    fn key(&self, _cx: &Cx<'a>) -> Option<u64> {
        Some(match *self {
            Node::Section(s) => {
                1 << 32 | Section::ALL.iter().position(|x| *x == s).unwrap_or(0) as u64
            }
            Node::Row(i) => u64::from(i),
        })
    }

    fn hover_text(&self, cx: &Cx<'a>, col: usize) -> Option<String> {
        let Node::Row(i) = *self else { return None };
        let row = cx.rows.get(i as usize)?;
        let mut tip = cx.loc.t(Key::EmuRowKeyTip).replace("{key}", row.key);
        if col == COL_VALUE {
            let _ = write!(tip, "\n{}", row.value.display());
        }
        Some(tip)
    }
}

#[cfg(test)]
mod tests {
    use vect_image::emulate::{Report, Stop};

    use super::*;

    /// Строки-узлы дерева по порядку: дети каждого корня.
    fn row_nodes(all: &AllRows) -> Vec<u32> {
        let mut out = Vec::new();
        for &root in all.arena.roots() {
            for &child in all.arena.get(root).map_or(&[][..], |n| n.children()) {
                if let Some(Node::Row(i)) = all.arena.get(child).map(|n| *n.data()) {
                    out.push(i);
                }
            }
        }
        out
    }

    /// Каждая строка отчёта — узел дерева (без «Скрыть нули»); со скрытием
    /// уходят только нулевые счётчики.
    #[test]
    fn every_report_row_is_a_node_and_hiding_drops_only_zero_counts() {
        let report =
            Report::sample(Stop::GuestException { code: 0xc000_0005, at: 0x401030, depth: 1 }, 20);
        let rows = report.rows();
        let mut all = AllRows::new();
        all.hide_zeros = false;
        all.ensure(&rows);
        let mut shown = row_nodes(&all);
        shown.sort_unstable();
        assert_eq!(shown, (0..rows.len() as u32).collect::<Vec<_>>());

        all.hide_zeros = true;
        all.ensure(&rows);
        let kept = row_nodes(&all).len();
        let zeros = rows.iter().filter(|r| is_zero(r)).count();
        assert!(zeros > 0, "the sample has zero counters");
        assert_eq!(kept, rows.len() - zeros);
    }

    #[test]
    fn rows_of_the_sample_have_labels_in_both_languages() {
        let report = Report::sample(Stop::Returned, 3);
        for row in report.rows() {
            if row.section == Section::Registers {
                continue;
            }
            assert_ne!(row_label(Locale::Ru, row.key), row.key, "no Russian label for {}", row.key);
            assert_ne!(row_label(Locale::En, row.key), row.key, "no English label for {}", row.key);
        }
    }
}
