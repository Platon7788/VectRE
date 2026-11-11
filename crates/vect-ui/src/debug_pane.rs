//! Debug-context tool window: exception, threads, handles, unloaded,
//! hidden and header-less modules of a minidump. Данные приходят из
//! [`vect_image::DumpMeta`] (снимок в момент открытия образа); Enter или
//! двойной клик по адресу исключения, кадру стека или базе модуля зовёт
//! `jump` → `App` переводит листинг. Пусто — раздел говорит об этом словом,
//! не пропадая с глаз (аналитику важно знать, что данных нет, а не что
//! фича не работает).
//!
//! UI-4 (UIB-6): разделы — переключателем со счётом строк над одной
//! таблицей на всю высоту окна, а не стопкой `egui::Grid` в общей прокрутке:
//! таблицы `egui-vtable` ([`tables`]) и дерево нитей `egui-vtree`
//! ([`threads`]) виртуализуют (дескрипторов бывает 10⁴+), сортируют,
//! фильтруют (общий счёт «N из M») и копируют с пределом; заголовки — RU/EN.
//! Выбор раздела вместо стопки: у виртуальной таблицы своя прокрутка, и
//! таблица в общей прокрутке окна — это колесо, которое крутит то одно, то
//! другое; счёт в подписи раздела сохраняет обзор «что есть в дампе».

mod tables;
#[cfg(test)]
mod tests_ui4;
mod threads;

use std::collections::BTreeMap;

use egui::{RichText, Sense, Ui};
use egui_vtable::TableState;
use vect_image::{DumpMeta, HiddenEvidence, HiddenModuleInfo, LdrList};

use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;
use crate::shell::format_va;
use crate::theme::{danger, muted};
use tables::{DbgCtx, Ix, Section};

const HEADER_SIZE: f32 = 12.5;
const BODY_SIZE: f32 = 12.0;

/// Индекс `function_start_va → name` по функциям текущего образа
/// (discovery + PDB overlay). `frame_symbol` подставляет имя вместо
/// `sub_XXX`, когда `frame.function.0` совпадает с функцией из
/// индекса. Пустой мап работает — просто печатается `sub_XXX+off`.
pub(crate) type SymbolIndex = BTreeMap<u64, String>;

/// События окна за кадр. `jump` — «пойти по адресу листингом»;
/// `copied_stacks` — пользователь нажал Copy stacks (App подкинет toast).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DebugPaneEvents {
    pub jump: Option<u64>,
    pub copied_stacks: bool,
}

/// Состояние окна у вкладки: раздел, таблицы, фильтры, дерево нитей.
#[derive(Default)]
pub(crate) struct DebugTables {
    /// `None` — ещё не выбран: исключение, если есть, иначе нити.
    section: Option<Section>,
    tables: [TableState; 8],
    filters: [String; 8],
    /// Строки-индексы `0..n` — общий срез для всех таблиц (растёт до
    /// наибольшего раздела, не пересобирается каждый кадр).
    idx: Vec<Ix>,
    threads: threads::ThreadsTree,
    /// Колонка атрибутов дескрипторов скрыта, если у всех 0 (Windows 11
    /// пишет 0 всегда) — решено один раз; пользователь может вернуть её
    /// меню заголовка.
    attrs_decided: bool,
}

impl DebugTables {
    /// Сцены снимков: раздел окна (0 — исключение, 1 — нити, 2 —
    /// дескрипторы, …).
    #[cfg(feature = "test-harness")]
    pub(crate) fn select_for_shots(&mut self, section: usize) {
        self.section = Section::ALL.get(section).copied();
    }
}

/// UI-6: экспортируемые разделы окна — таблицы (нити — дерево, его нет).
pub(crate) fn export_section(slot: u8) -> Option<Key> {
    let s = Section::ALL.get(usize::from(slot)).copied()?;
    (s != Section::Threads).then(|| s.title())
}

/// Раздел-таблица на экране (`None` — нити или ещё не выбран).
pub(crate) fn current_export_slot(st: &DebugTables) -> Option<u8> {
    let s = st.section?;
    (s != Section::Threads).then(|| u8::try_from(s.slot()).unwrap_or(0))
}

/// UI-6: кадр экспорта раздела-таблицы `slot` окна «Отладка» — тот же
/// фильтр, сортировка и ячейки, что у таблицы. Данные дампа неизменны,
/// отметка — число строк раздела.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_frame(
    st: &mut DebugTables,
    slot: u8,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
    bits: u32,
    loc: Locale,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn crate::export::RowSource, crate::export::Frame<'_>),
) -> Option<Option<crate::export::Plan>> {
    let section =
        Section::ALL.get(usize::from(slot)).copied().filter(|s| *s != Section::Threads)?;
    let total = section.len(meta);
    if st.idx.len() < total {
        st.idx = (0..total as u32).map(Ix).collect();
    }
    let cx = DbgCtx { meta, section, bits, loc, symbols };
    let cols = tables::columns(section, loc);
    let table = &mut st.tables[section.slot()];
    let rows = &st.idx[..total];
    // Строки раздела — неизменный дамп (версия 0), их число — данные крейта.
    Some(crate::export::table_frame(table, rows, &cx, 0, &cols, 0, what, plan, f))
}

pub(crate) fn show(
    ui: &mut Ui,
    image_id: u64,
    loc: Locale,
    bits: u32,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
    st: &mut DebugTables,
) -> DebugPaneEvents {
    let mut ev = DebugPaneEvents::default();
    crash_summary_banner(ui, loc, bits, meta, symbols, &mut ev.jump);
    let section = *st.section.get_or_insert(if meta.exception.is_some() {
        Section::Exception
    } else {
        Section::Threads
    });
    let mut chosen = section;
    ui.horizontal_wrapped(|ui| {
        for s in Section::ALL {
            let label = format!("{} · {}", loc.t(s.title()), s.len(meta));
            ui.selectable_value(&mut chosen, s, label);
        }
        // UI-6: раздел-таблица целиком — в файл (у нитей дерево, его нет).
        if let Some(slot) = (section != Section::Threads && section.len(meta) > 0)
            .then(|| u8::try_from(section.slot()).unwrap_or(0))
        {
            let table = crate::export::Table::Debug(slot);
            crate::export::ui::button(ui, loc, crate::export::Target { image_id, table });
        }
        if section == Section::Threads
            && !meta.call_stacks.is_empty()
            && ui.small_button(loc.t(Key::DebugCopyStacks)).clicked()
        {
            // WinDbg-like текст всех стеков — в баг-репорт.
            ui.ctx().copy_text(format_stacks_windbg(meta, symbols));
            ev.copied_stacks = true;
        }
    });
    st.section = Some(chosen);
    ui.separator();
    let total = chosen.len(meta);
    if total == 0 {
        ui.label(RichText::new(loc.t(chosen.empty())).size(BODY_SIZE).color(muted()));
        return ev;
    }
    let cx = DbgCtx { meta, section: chosen, bits, loc, symbols };
    let jump = if chosen == Section::Threads {
        threads_body(ui, &cx, st)
    } else {
        table_body(ui, &cx, st, total)
    };
    ev.jump = ev.jump.or(jump);
    ev
}

/// Раздел-таблица: фильтр со счётом и таблица на всю оставшуюся высоту.
fn table_body(ui: &mut Ui, cx: &DbgCtx<'_>, st: &mut DebugTables, total: usize) -> Option<u64> {
    let slot = cx.section.slot();
    if st.idx.len() < total {
        st.idx = (0..total as u32).map(Ix).collect();
    }
    if cx.section == Section::Handles && !st.attrs_decided {
        let any = cx.meta.handles.iter().any(|h| h.attributes != 0);
        // `false` — колонки нет в хранилище состояния: H_ATTRS — колонка
        // раздела «Дескрипторы», так быть не может.
        let known = st.tables[slot].set_column_hidden(tables::H_ATTRS, !any);
        debug_assert!(known, "H_ATTRS is a Handles column");
        st.attrs_decided = true;
    }
    let rows = &st.idx[..total];
    let cols = tables::columns(cx.section, cx.loc);
    let table = &mut st.tables[slot];
    let needle = crate::vtable::normalize_filter(&st.filters[slot]);
    table.set_filter(&needle);
    let shown = table.filtered_len_with(rows, cx, 0, &cols);
    crate::vtable::filter_bar_counted(
        ui,
        cx.loc,
        cx.loc.t(Key::TableFilterHint),
        &mut st.filters[slot],
        shown,
        total,
    );
    let mut cfg = crate::vtable::table_config();
    cfg.selection = egui_vtable::Selection::Multi;
    let theme = crate::theme::table_theme();
    let events = egui_vtable::virtual_table_with(
        ui,
        egui::Id::unique(("vect_debug_table", slot)),
        rows,
        cx,
        0,
        &cols,
        &cfg,
        theme,
        table,
    );
    crate::notice::table_events(ui.ctx(), crate::notice::Surface::Debug, &events);
    let row = events.double_clicked.or(events.activated)?;
    cx.jump_of(*rows.get(row)?)
}

/// Нити: дерево «нить → кадры» на всю оставшуюся высоту.
fn threads_body(ui: &mut Ui, cx: &DbgCtx<'_>, st: &mut DebugTables) -> Option<u64> {
    let slot = Section::Threads.slot();
    let tree = &mut st.threads;
    tree.ensure(cx.meta);
    let cols = threads::columns(cx.loc);
    let needle = crate::vtable::normalize_filter(&st.filters[slot]);
    tree.state.set_filter(&needle);
    // «N из M» — совпавшие узлы из всех, без предков, показанных ради
    // совпавших потомков, и независимо от раскрытия (`matched_len`).
    let total = tree.arena.len();
    let shown = tree.state.matched_len_with(&tree.arena, cx);
    crate::vtable::filter_bar_counted(
        ui,
        cx.loc,
        cx.loc.t(Key::TableFilterHint),
        &mut st.filters[slot],
        shown,
        total,
    );
    let mut cfg = crate::vtable::tree_config();
    cfg.selection = egui_vtable::Selection::Multi;
    let theme = crate::theme::table_theme();
    let events = egui_vtree::virtual_tree_with(
        ui,
        egui::Id::unique("vect_debug_threads"),
        &mut tree.arena,
        cx,
        &cols,
        &cfg,
        theme,
        &mut tree.state,
    );
    crate::notice::tree_events(ui.ctx(), crate::notice::Surface::Debug, &events);
    let id = events.double_clicked.or(events.activated)?;
    tree.arena.get(id).and_then(|n| n.data().rip(cx.meta))
}

/// Выделенная плашка «Crashed in module!func+off at thread N with
/// EXCEPTION_CODE» — читается за секунду и говорит аналитику, куда
/// смотреть. Ничего не рисует, если у дампа нет `crash_summary`
/// (running-process snapshot).
fn crash_summary_banner(
    ui: &mut Ui,
    loc: Locale,
    bits: u32,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
    jump: &mut Option<u64>,
) {
    let Some(summary) = &meta.crash_summary else {
        return;
    };
    let code = crate::worker::exception_code_label(summary.record.code);
    let sem = crate::theme::sem();
    let where_str = crash_location(summary, symbols);
    let thread_name = meta
        .thread_names
        .iter()
        .find(|(t, _)| *t == summary.thread_id)
        .map(|(_, n)| format!(" \"{n}\""))
        .unwrap_or_default();
    egui::Frame::new()
        .fill(sem.exception_fill)
        .stroke(egui::Stroke::new(1.0, danger()))
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(loc.t(Key::DebugCrashedIn))
                        .strong()
                        .size(HEADER_SIZE)
                        .color(sem.exception_title),
                );
                let resp = ui.add(
                    egui::Label::new(
                        RichText::new(&where_str)
                            .monospace()
                            .size(HEADER_SIZE)
                            .color(sem.exception_ink),
                    )
                    .sense(Sense::click()),
                );
                if resp.clicked() {
                    *jump = Some(summary.record.address);
                }
                resp.tip(format_va(summary.record.address, bits));
                ui.label(
                    RichText::new(format!(
                        " · {} {}{} · {}",
                        loc.t(Key::DebugFieldThread).to_lowercase(),
                        summary.thread_id,
                        thread_name,
                        code
                    ))
                    .size(BODY_SIZE)
                    .color(sem.exception_dim),
                );
            });
        });
    ui.add_space(8.0);
}

/// `module!func+off` для faulting-адреса — если есть модуль и
/// функция. Иначе fallback на голый адрес.
fn crash_location(summary: &rdex::facts::CrashSummary, symbols: &SymbolIndex) -> String {
    let module_name = summary
        .faulting_module
        .as_ref()
        .and_then(|m| std::path::Path::new(&m.name).file_name().and_then(|n| n.to_str()))
        .unwrap_or("?");
    let Some((begin, _)) = summary.faulting_function else {
        return format!("{module_name}+{:#x}", summary.record.address);
    };
    let off = summary.record.address.saturating_sub(begin);
    let named = symbols.get(&begin).map(|s| s.as_str()).unwrap_or("");
    if named.is_empty() {
        format!("{module_name}!sub_{begin:X}+{off:#x}")
    } else {
        format!("{module_name}!{named}+{off:#x}")
    }
}

/// WinDbg-подобный дамп всех стеков — вставляется в баг-репорт как
/// вывод `~*k`. Формат:
/// ```text
/// Thread 42 "worker" (faulting)
///   00 00007ffaa8ce0c80  ntdll!NtWaitForSingleObject+0x14
///   01 …
///
/// Thread 100
///   …
/// ```
pub(crate) fn format_stacks_windbg(meta: &DumpMeta, symbols: &SymbolIndex) -> String {
    use std::fmt::Write;
    let fault_tid = meta.exception.as_ref().map(|e| e.thread_id);
    let mut out = String::new();
    for (tid, frames) in &meta.call_stacks {
        let name = meta
            .thread_names
            .iter()
            .find(|(t, _)| *t == *tid)
            .map(|(_, n)| format!(" \"{n}\""))
            .unwrap_or_default();
        let mark = if fault_tid == Some(*tid) { " (faulting)" } else { "" };
        let _ = writeln!(out, "Thread {tid}{name}{mark}");
        for (i, f) in frames.iter().enumerate() {
            let _ = writeln!(out, "  {i:>2}  {:016x}  {}", f.rip, frame_symbol(f, symbols));
        }
        out.push('\n');
    }
    out
}

/// `module!func+off` — имя функции из `symbols` (PDB / discovery
/// overlay), либо `sub_{begin}+off` если функция ещё не названа, либо
/// `module+off` для листовой (без RUNTIME_FUNCTION), либо
/// `<no module>+VA` для кода вне любого модуля. WinDbg-подобный
/// формат: аналитик читает как `~*k`.
pub(super) fn frame_symbol(frame: &rdex::facts::Frame, symbols: &SymbolIndex) -> String {
    let Some(module) = &frame.module else {
        return format!("<no module>+{:#x}", frame.rip);
    };
    let module_name = std::path::Path::new(&module.name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&module.name);
    match frame.function {
        Some((begin, _end)) => {
            let off = frame.rip.saturating_sub(begin);
            let named = symbols.get(&begin).map(|s| s.as_str()).unwrap_or("");
            if named.is_empty() {
                format!("{module_name}!sub_{begin:X}+{off:#x}")
            } else {
                format!("{module_name}!{named}+{off:#x}")
            }
        }
        None => format!("{module_name}+{:#x}", module.offset),
    }
}

/// Короткий i18n-ярлык для колонки Evidence.
pub(super) fn hidden_evidence_key(ev: HiddenEvidence) -> Key {
    match ev {
        HiddenEvidence::InLdrNotInList => Key::HiddenEvInLdrNotInList,
        HiddenEvidence::InListNotInLdr => Key::HiddenEvInListNotInLdr,
        HiddenEvidence::UnlinkedFromLdrList { which } => match which {
            LdrList::InLoadOrder => Key::HiddenEvUnlinkedInLoad,
            LdrList::InMemoryOrder => Key::HiddenEvUnlinkedInMemory,
            LdrList::InInitializationOrder => Key::HiddenEvUnlinkedInInit,
        },
        HiddenEvidence::PeHeaderInRegionNotInList { .. } => Key::HiddenEvPeHeader,
        HiddenEvidence::ImageRegionNotInList { .. } => Key::HiddenEvImageRegion,
        HiddenEvidence::Other => Key::HiddenEvOther,
    }
}

/// Full-detail для hover: разворачиваем поля evidence-варианта. Пока
/// не через i18n — эти детали смотрит уже подготовленный аналитик,
/// keeping the terms of art (section_count, MEM_IMAGE, region) —
/// как в WinDbg и rdex.
pub(crate) fn hidden_module_tooltip(m: &HiddenModuleInfo) -> String {
    let mut s = String::new();
    s.push_str(&format!("base={:#x} size={:#x}\n", m.base, m.size));
    if let Some(name) = &m.name {
        s.push_str(&format!("name={name}\n"));
    }
    match m.evidence {
        HiddenEvidence::InLdrNotInList => {
            s.push_str("evidence: PEB.Ldr has it, module list does not")
        }
        HiddenEvidence::InListNotInLdr => {
            s.push_str("evidence: module list has it, no Ldr list does")
        }
        HiddenEvidence::UnlinkedFromLdrList { which } => {
            s.push_str(&format!("evidence: unlinked from {which:?}"));
        }
        HiddenEvidence::PeHeaderInRegionNotInList { section_count } => {
            s.push_str(&format!(
                "evidence: page-aligned MZ/PE header in an executable region, no listed module covers it (section_count={section_count})"
            ));
        }
        HiddenEvidence::ImageRegionNotInList { section_count } => {
            let sc = section_count.map(|c| format!("{c}")).unwrap_or_else(|| "?".into());
            s.push_str(&format!(
                "evidence: MEM_IMAGE region no listed module covers (section_count={sc})"
            ));
        }
        HiddenEvidence::Other => s.push_str("evidence: rdex added a kind we do not know yet"),
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_evidence_maps_to_a_locale_string_for_every_variant() {
        // Смысл — не сломать `hidden_evidence_key` на добавлении новых
        // evidence-вариантов: пять текущих + `Other` = шесть mapping'ов,
        // каждый — non-empty локализованная строка (RU + EN).
        let cases = [
            HiddenEvidence::InLdrNotInList,
            HiddenEvidence::InListNotInLdr,
            HiddenEvidence::UnlinkedFromLdrList { which: LdrList::InLoadOrder },
            HiddenEvidence::UnlinkedFromLdrList { which: LdrList::InMemoryOrder },
            HiddenEvidence::UnlinkedFromLdrList { which: LdrList::InInitializationOrder },
            HiddenEvidence::PeHeaderInRegionNotInList { section_count: 5 },
            HiddenEvidence::ImageRegionNotInList { section_count: Some(3) },
            HiddenEvidence::ImageRegionNotInList { section_count: None },
            HiddenEvidence::Other,
        ];
        for ev in cases {
            let key = hidden_evidence_key(ev);
            assert!(!Locale::Ru.t(key).is_empty(), "{ev:?} ru");
            assert!(!Locale::En.t(key).is_empty(), "{ev:?} en");
        }
    }

    #[test]
    fn hidden_module_tooltip_includes_base_size_evidence_and_optional_name() {
        // С именем: name-строка присутствует; base/size — hex.
        let m = HiddenModuleInfo {
            base: 0x1234_5678,
            size: 0xA000,
            name: Some("evil.dll".into()),
            evidence: HiddenEvidence::UnlinkedFromLdrList { which: LdrList::InLoadOrder },
        };
        let s = hidden_module_tooltip(&m);
        assert!(s.contains("0x12345678"), "base hex: {s}");
        assert!(s.contains("0xa000") || s.contains("0xA000"), "size hex: {s}");
        assert!(s.contains("evil.dll"), "name in tooltip: {s}");
        assert!(s.contains("InLoadOrder"), "which-list in tooltip: {s}");
        // Без имени (memory-shape evidence): строка name пропущена.
        let m = HiddenModuleInfo {
            base: 0x1000,
            size: 0x2000,
            name: None,
            evidence: HiddenEvidence::PeHeaderInRegionNotInList { section_count: 7 },
        };
        let s = hidden_module_tooltip(&m);
        assert!(!s.contains("name="), "no name line without a name: {s}");
        assert!(s.contains("section_count=7"), "section_count printed: {s}");
    }
}
