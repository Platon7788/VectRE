//! Debug-context tool window: exception, threads, handles, unloaded
//! modules — четыре секции для минидампа. Данные приходят из
//! [`vect_image::DumpMeta`] (снимок в момент открытия образа); клик
//! по exception-адресу или по TID зовёт `jump` → `App` переводит
//! листинг. Пусто — соответствующая секция говорит об этом словом,
//! не пропадая с глаз (аналитику важно знать, что данных нет, а не
//! что фича не работает).

use std::collections::BTreeMap;

use egui::{RichText, ScrollArea, Sense, Ui};
use vect_image::{DumpMeta, HiddenEvidence, HiddenModuleInfo, LdrList};

use crate::i18n::{Key, Locale};
use crate::shell::format_va;
use crate::theme::{danger, ink, muted, warn};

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

pub(crate) fn show(
    ui: &mut Ui,
    loc: Locale,
    bits: u32,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
) -> DebugPaneEvents {
    let mut ev = DebugPaneEvents::default();
    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        crash_summary_banner(ui, loc, bits, meta, symbols, &mut ev.jump);
        exception_section(ui, loc, bits, meta, &mut ev.jump);
        ui.add_space(8.0);
        threads_section(ui, loc, bits, meta, symbols, &mut ev);
        ui.add_space(8.0);
        handles_section(ui, loc, meta);
        ui.add_space(8.0);
        unloaded_section(ui, loc, bits, meta);
        ui.add_space(8.0);
        hidden_section(ui, loc, bits, meta);
        ui.add_space(8.0);
        headerless_section(ui, loc, bits, meta);
    });
    ev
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
    let where_str = crash_location(summary, symbols);
    let thread_name = meta
        .thread_names
        .iter()
        .find(|(t, _)| *t == summary.thread_id)
        .map(|(_, n)| format!(" \"{n}\""))
        .unwrap_or_default();
    egui::Frame::new()
        .fill(egui::Color32::from_rgba_premultiplied(0x50, 0x18, 0x18, 0xB0))
        .stroke(egui::Stroke::new(1.0, danger()))
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(loc.t(Key::DebugCrashedIn))
                        .strong()
                        .size(HEADER_SIZE)
                        .color(danger()),
                );
                let resp = ui.add(
                    egui::Label::new(
                        RichText::new(&where_str).monospace().size(HEADER_SIZE).color(ink()),
                    )
                    .sense(Sense::click()),
                );
                if resp.clicked() {
                    *jump = Some(summary.record.address);
                }
                resp.on_hover_text(format_va(summary.record.address, bits));
                ui.label(
                    RichText::new(format!(
                        " · thread {}{} · {}",
                        summary.thread_id, thread_name, code
                    ))
                    .size(BODY_SIZE)
                    .color(muted()),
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

fn section_header(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).strong().size(HEADER_SIZE).color(ink()));
    ui.separator();
}

fn empty_line(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(BODY_SIZE).color(muted()));
}

fn exception_section(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta, jump: &mut Option<u64>) {
    section_header(ui, loc.t(Key::DebugExceptionHeader));
    let Some(ex) = &meta.exception else {
        empty_line(ui, loc.t(Key::DebugNoException));
        return;
    };
    let thread_name = meta
        .thread_names
        .iter()
        .find(|(tid, _)| *tid == ex.thread_id)
        .map(|(_, name)| name.as_str())
        .unwrap_or("");
    egui::Grid::new("debug_exception_grid").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
        grid_cell(ui, "Code");
        let label = crate::worker::exception_code_label(ex.code);
        let severe = ex.flags & 0x1 != 0; // EXCEPTION_NONCONTINUABLE
        let color = if severe { danger() } else { warn() };
        ui.label(RichText::new(label).color(color).monospace().size(BODY_SIZE));
        ui.end_row();

        grid_cell(ui, "Address");
        let va = format_va(ex.address, bits);
        let resp = ui.add(
            egui::Label::new(RichText::new(&va).monospace().size(BODY_SIZE).color(ink()))
                .sense(Sense::click()),
        );
        if resp.clicked() {
            *jump = Some(ex.address);
        }
        resp.on_hover_text("jump to listing");
        ui.end_row();

        grid_cell(ui, "Thread");
        let text = if thread_name.is_empty() {
            format!("{}", ex.thread_id)
        } else {
            format!("{} \"{}\"", ex.thread_id, thread_name)
        };
        ui.label(RichText::new(text).monospace().size(BODY_SIZE).color(ink()));
        ui.end_row();

        grid_cell(ui, "Flags");
        let cont = if severe { "noncontinuable" } else { "continuable" };
        ui.label(
            RichText::new(format!("0x{:X} ({cont})", ex.flags))
                .monospace()
                .size(BODY_SIZE)
                .color(ink()),
        );
        ui.end_row();

        if !ex.parameters.is_empty() {
            grid_cell(ui, "Params");
            let text =
                ex.parameters.iter().map(|p| format!("0x{p:X}")).collect::<Vec<_>>().join(", ");
            ui.label(RichText::new(text).monospace().size(BODY_SIZE).color(ink()));
            ui.end_row();
        }
    });
}

fn threads_section(
    ui: &mut Ui,
    loc: Locale,
    bits: u32,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
    ev: &mut DebugPaneEvents,
) {
    let count = meta.thread_ids.len();
    let named = meta.thread_names.len();
    // Заголовок + кнопка Copy stacks справа. Копия — WinDbg-like
    // текст всех стеков, чтобы аналитик мог вставить в баг-репорт.
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("{} · {count} ({named} named)", loc.t(Key::DebugThreadsHeader)))
                .strong()
                .size(HEADER_SIZE)
                .color(ink()),
        );
        if !meta.call_stacks.is_empty() && ui.small_button(loc.t(Key::DebugCopyStacks)).clicked() {
            let text = format_stacks_windbg(meta, symbols);
            ui.ctx().copy_text(text);
            ev.copied_stacks = true;
        }
    });
    ui.separator();
    if meta.thread_ids.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoThreads));
        return;
    }
    let fault_tid = meta.exception.as_ref().map(|e| e.thread_id);
    for &tid in &meta.thread_ids {
        thread_row(ui, loc, bits, tid, meta, symbols, fault_tid, &mut ev.jump);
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

/// Одна нить: раскрывающаяся плашка `[TID] name  <RIP top-frame>`;
/// разворачивание — стек рамками `#N  rip  module!func` (RIP кликабелен
/// → `jump`). Клик на топовый RIP работает и без разворачивания. У
/// faulting-нити (по `Exception.thread_id`) марка `†` в заголовке.
#[allow(clippy::too_many_arguments)]
fn thread_row(
    ui: &mut Ui,
    loc: Locale,
    bits: u32,
    tid: u32,
    meta: &DumpMeta,
    symbols: &SymbolIndex,
    fault_tid: Option<u32>,
    jump: &mut Option<u64>,
) {
    let name =
        meta.thread_names.iter().find(|(t, _)| *t == tid).map(|(_, n)| n.as_str()).unwrap_or("");
    let stack = meta.call_stacks.iter().find(|(t, _)| *t == tid).map(|(_, s)| s.as_slice());
    let mark = if fault_tid == Some(tid) { "† " } else { "  " };
    let name_part = if name.is_empty() { String::new() } else { format!(" \"{name}\"") };
    let top = stack
        .and_then(|s| s.first())
        .map(|f| format!("  RIP {}", format_va(f.rip, bits)))
        .unwrap_or_else(|| "  RIP —".to_string());
    let header = format!("{mark}TID {tid}{name_part}{top}");
    let color = if fault_tid == Some(tid) { danger() } else { ink() };
    egui::CollapsingHeader::new(RichText::new(header).size(BODY_SIZE).color(color).monospace())
        .id_salt(("debug_thread", tid))
        .default_open(fault_tid == Some(tid))
        .show(ui, |ui| {
            let Some(frames) = stack else {
                empty_line(ui, loc.t(Key::DebugNoStack));
                return;
            };
            if frames.is_empty() {
                empty_line(ui, loc.t(Key::DebugNoStack));
                return;
            }
            egui::Grid::new(("debug_stack_grid", tid))
                .num_columns(3)
                .striped(true)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    for h in &["#", "RIP", "Module!Function"] {
                        ui.label(RichText::new(*h).strong().size(BODY_SIZE).color(muted()));
                    }
                    ui.end_row();
                    for (i, f) in frames.iter().enumerate() {
                        ui.label(
                            RichText::new(format!("{i:>2}"))
                                .monospace()
                                .size(BODY_SIZE)
                                .color(muted()),
                        );
                        let rip = format_va(f.rip, bits);
                        let resp = ui.add(
                            egui::Label::new(
                                RichText::new(&rip).monospace().size(BODY_SIZE).color(ink()),
                            )
                            .sense(Sense::click()),
                        );
                        if resp.clicked() {
                            *jump = Some(f.rip);
                        }
                        resp.on_hover_text("jump to listing");
                        ui.label(
                            RichText::new(frame_symbol(f, symbols)).size(BODY_SIZE).color(ink()),
                        );
                        ui.end_row();
                    }
                });
        });
}

/// `module!func+off` — имя функции из `symbols` (PDB / discovery
/// overlay), либо `sub_{begin}+off` если функция ещё не названа, либо
/// `module+off` для листовой (без RUNTIME_FUNCTION), либо
/// `<no module>+VA` для кода вне любого модуля. WinDbg-подобный
/// формат: аналитик читает как `~*k`.
fn frame_symbol(frame: &rdex::facts::Frame, symbols: &SymbolIndex) -> String {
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

fn handles_section(ui: &mut Ui, loc: Locale, meta: &DumpMeta) {
    section_header(ui, &format!("{} · {}", loc.t(Key::DebugHandlesHeader), meta.handles.len()));
    if meta.handles.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoHandles));
        return;
    }
    // `Attributes` на Windows 11 всегда 0 (rdex host-oracle это
    // фиксирует), но Windows Server и старые дампы могут писать
    // OBJ_INHERIT/OBJ_PERMANENT. Показываем колонку только когда
    // хоть у одного handle attribute ненулевой — иначе она пустая
    // и просто шумит.
    let show_attrs = meta.handles.iter().any(|h| h.attributes != 0);
    let cols = if show_attrs { 5 } else { 4 };
    egui::Grid::new("debug_handles_grid")
        .num_columns(cols)
        .striped(true)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            ui.label(RichText::new("Handle").strong().size(BODY_SIZE).color(muted()));
            ui.label(RichText::new("Type").strong().size(BODY_SIZE).color(muted()));
            ui.label(RichText::new("Access").strong().size(BODY_SIZE).color(muted()));
            if show_attrs {
                ui.label(RichText::new("Attrs").strong().size(BODY_SIZE).color(muted()));
            }
            ui.label(RichText::new("Name").strong().size(BODY_SIZE).color(muted()));
            ui.end_row();
            for h in &meta.handles {
                ui.label(
                    RichText::new(format!("0x{:X}", h.handle))
                        .monospace()
                        .size(BODY_SIZE)
                        .color(ink()),
                );
                ui.label(RichText::new(&h.type_name).size(BODY_SIZE).color(ink()));
                ui.label(
                    RichText::new(format!("0x{:X}", h.granted_access))
                        .monospace()
                        .size(BODY_SIZE)
                        .color(ink()),
                );
                if show_attrs {
                    ui.label(
                        RichText::new(format!("0x{:X}", h.attributes))
                            .monospace()
                            .size(BODY_SIZE)
                            .color(ink()),
                    );
                }
                ui.label(RichText::new(&h.object_name).size(BODY_SIZE).color(muted()));
                ui.end_row();
            }
        });
}

fn unloaded_section(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta) {
    section_header(
        ui,
        &format!("{} · {}", loc.t(Key::DebugUnloadedHeader), meta.unloaded_modules.len()),
    );
    if meta.unloaded_modules.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoUnloaded));
        return;
    }
    egui::Grid::new("debug_unloaded_grid").num_columns(3).striped(true).spacing([12.0, 2.0]).show(
        ui,
        |ui| {
            for h in &["Base", "Size", "Name"] {
                ui.label(RichText::new(*h).strong().size(BODY_SIZE).color(muted()));
            }
            ui.end_row();
            for m in &meta.unloaded_modules {
                ui.label(
                    RichText::new(format_va(m.base, bits)).monospace().size(BODY_SIZE).color(ink()),
                );
                ui.label(
                    RichText::new(format!("0x{:X}", m.size))
                        .monospace()
                        .size(BODY_SIZE)
                        .color(ink()),
                );
                let name = std::path::Path::new(&m.name)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&m.name);
                ui.label(RichText::new(name).size(BODY_SIZE).color(ink()));
                ui.end_row();
            }
        },
    );
}

/// EXT-1: модули, чьих заголовков нет в дампе (`MiniDumpNormal` — все), и
/// откуда их байты: образ с диска (rdex сверил файл с записью дампа) или
/// ниоткуда — тогда модуль не читается. Пусто у полного дампа.
fn headerless_section(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta) {
    section_header(
        ui,
        &format!("{} · {}", loc.t(Key::DebugHeaderlessHeader), meta.headerless_modules.len()),
    );
    if meta.headerless_modules.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoHeaderless));
        return;
    }
    egui::Grid::new("debug_headerless_grid")
        .num_columns(4)
        .striped(true)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            for h in &["Base", "Size", "Bytes", "Name"] {
                ui.label(RichText::new(*h).strong().size(BODY_SIZE).color(muted()));
            }
            ui.end_row();
            for m in &meta.headerless_modules {
                ui.label(
                    RichText::new(format_va(m.base, bits)).monospace().size(BODY_SIZE).color(ink()),
                );
                ui.label(
                    RichText::new(format!("0x{:X}", m.size))
                        .monospace()
                        .size(BODY_SIZE)
                        .color(ink()),
                );
                let (key, color) = if m.from_disk {
                    (Key::DebugImageFromDisk, ink())
                } else {
                    (Key::DebugImageMissing, warn())
                };
                ui.label(RichText::new(loc.t(key)).size(BODY_SIZE).color(color));
                ui.label(RichText::new(&m.name).size(BODY_SIZE).color(ink()))
                    .on_hover_text(&m.name);
                ui.end_row();
            }
        });
}

fn grid_cell(ui: &mut Ui, label: &str) {
    ui.label(RichText::new(label).size(BODY_SIZE).color(muted()));
}

/// T8: секция «Hidden modules» — модули, которых нет в стандартном
/// списке дампа (`lm v` в WinDbg). Пусто — сообщаем словом, не молчим.
/// Каждая строка: Base | Size | Evidence (короткий ярлык) | Name или
/// «(no name)» для memory-shape-evidence. `on_hover_text` каждой
/// строки показывает full-detail: `section_count`, `region`, kind
/// подсписка Ldr — то, что аналитик хочет прочесть перед тем, как
/// делать вывод об анти-дампе.
fn hidden_section(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta) {
    section_header(
        ui,
        &format!("{} · {}", loc.t(Key::DebugHiddenHeader), meta.hidden_modules.len()),
    );
    if meta.hidden_modules.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoHidden));
        return;
    }
    egui::Grid::new("debug_hidden_grid").num_columns(4).striped(true).spacing([12.0, 2.0]).show(
        ui,
        |ui| {
            for h in &["Base", "Size", "Evidence", "Name"] {
                ui.label(RichText::new(*h).strong().size(BODY_SIZE).color(muted()));
            }
            ui.end_row();
            for m in &meta.hidden_modules {
                // Base + Size — моноширинные VA / hex-len, как в
                // unloaded-section: одинаковые визуальные пропорции.
                let base_lbl = ui.label(
                    RichText::new(format_va(m.base, bits)).monospace().size(BODY_SIZE).color(ink()),
                );
                base_lbl.on_hover_text(hidden_module_tooltip(m));
                ui.label(
                    RichText::new(format!("0x{:X}", m.size))
                        .monospace()
                        .size(BODY_SIZE)
                        .color(ink()),
                );
                ui.label(
                    RichText::new(loc.t(hidden_evidence_key(m.evidence)))
                        .size(BODY_SIZE)
                        // warn-цвет: hidden module — это сигнал (либо
                        // анти-дамп, либо mid-unload); текст неchoked-
                        // muted, чтобы аналитик заметил.
                        .color(warn()),
                );
                let name = m.name.as_deref().unwrap_or("(no name)");
                ui.label(RichText::new(name).size(BODY_SIZE).color(ink()));
                ui.end_row();
            }
        },
    );
}

/// Короткий i18n-ярлык для колонки Evidence.
fn hidden_evidence_key(ev: HiddenEvidence) -> Key {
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
