//! Debug-context tool window: exception, threads, handles, unloaded
//! modules — четыре секции для минидампа. Данные приходят из
//! [`vect_image::DumpMeta`] (снимок в момент открытия образа); клик
//! по exception-адресу или по TID зовёт `jump` → `App` переводит
//! листинг. Пусто — соответствующая секция говорит об этом словом,
//! не пропадая с глаз (аналитику важно знать, что данных нет, а не
//! что фича не работает).

use egui::{RichText, ScrollArea, Sense, Ui};
use vect_image::DumpMeta;

use crate::i18n::{Key, Locale};
use crate::shell::format_va;
use crate::theme::{danger, ink, muted, warn};

const HEADER_SIZE: f32 = 12.5;
const BODY_SIZE: f32 = 12.0;

/// Отрисовать окно. `jump` — «пойти по адресу листингом»; ставится в
/// `Some(va)`, если пользователь кликнул по exception-адресу или по
/// RIP нити (последнее — TODO, требует `get_thread_context`).
pub(crate) fn show(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta, jump: &mut Option<u64>) {
    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        exception_section(ui, loc, bits, meta, jump);
        ui.add_space(8.0);
        threads_section(ui, loc, bits, meta, jump);
        ui.add_space(8.0);
        handles_section(ui, loc, meta);
        ui.add_space(8.0);
        unloaded_section(ui, loc, bits, meta);
    });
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

fn threads_section(ui: &mut Ui, loc: Locale, bits: u32, meta: &DumpMeta, jump: &mut Option<u64>) {
    let count = meta.thread_ids.len();
    let named = meta.thread_names.len();
    section_header(ui, &format!("{} · {count} ({named} named)", loc.t(Key::DebugThreadsHeader)));
    if meta.thread_ids.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoThreads));
        return;
    }
    let fault_tid = meta.exception.as_ref().map(|e| e.thread_id);
    for &tid in &meta.thread_ids {
        thread_row(ui, loc, bits, tid, meta, fault_tid, jump);
    }
}

/// Одна нить: раскрывающаяся плашка `[TID] name  <RIP top-frame>`;
/// разворачивание — стек рамками `#N  rip  module!func` (RIP кликабелен
/// → `jump`). Клик на топовый RIP работает и без разворачивания. У
/// faulting-нити (по `Exception.thread_id`) марка `†` в заголовке.
fn thread_row(
    ui: &mut Ui,
    loc: Locale,
    bits: u32,
    tid: u32,
    meta: &DumpMeta,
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
                        ui.label(RichText::new(frame_symbol(f)).size(BODY_SIZE).color(ink()));
                        ui.end_row();
                    }
                });
        });
}

/// `module!func+off` / `module+off` / `<no module>` — WinDbg-подобный
/// стенд-ин, пока нет символов через PDB. `f.function` из rdex — это
/// пара `(begin, end)` RUNTIME_FUNCTION; имени функции здесь нет,
/// поэтому печатаем `sub_{begin}+off`.
fn frame_symbol(frame: &rdex::Frame) -> String {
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
            format!("{module_name}!sub_{begin:X}+{off:#x}")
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

fn grid_cell(ui: &mut Ui, label: &str) {
    ui.label(RichText::new(label).size(BODY_SIZE).color(muted()));
}
