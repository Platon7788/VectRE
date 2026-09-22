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
        threads_section(ui, loc, meta);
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

fn threads_section(ui: &mut Ui, loc: Locale, meta: &DumpMeta) {
    let count = meta.thread_ids.len();
    let named = meta.thread_names.len();
    section_header(ui, &format!("{} · {count} ({named} named)", loc.t(Key::DebugThreadsHeader)));
    if meta.thread_ids.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoThreads));
        return;
    }
    egui::Grid::new("debug_threads_grid").num_columns(2).striped(true).spacing([12.0, 2.0]).show(
        ui,
        |ui| {
            ui.label(RichText::new("TID").strong().size(BODY_SIZE).color(muted()));
            ui.label(RichText::new("Name").strong().size(BODY_SIZE).color(muted()));
            ui.end_row();
            for &tid in &meta.thread_ids {
                ui.label(RichText::new(format!("{tid}")).monospace().size(BODY_SIZE).color(ink()));
                let name = meta
                    .thread_names
                    .iter()
                    .find(|(t, _)| *t == tid)
                    .map(|(_, n)| n.as_str())
                    .unwrap_or("");
                ui.label(RichText::new(name).size(BODY_SIZE).color(ink()));
                ui.end_row();
            }
        },
    );
}

fn handles_section(ui: &mut Ui, loc: Locale, meta: &DumpMeta) {
    section_header(ui, &format!("{} · {}", loc.t(Key::DebugHandlesHeader), meta.handles.len()));
    if meta.handles.is_empty() {
        empty_line(ui, loc.t(Key::DebugNoHandles));
        return;
    }
    egui::Grid::new("debug_handles_grid").num_columns(4).striped(true).spacing([12.0, 2.0]).show(
        ui,
        |ui| {
            for h in &["Handle", "Type", "Access", "Name"] {
                ui.label(RichText::new(*h).strong().size(BODY_SIZE).color(muted()));
            }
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
                ui.label(RichText::new(&h.object_name).size(BODY_SIZE).color(muted()));
                ui.end_row();
            }
        },
    );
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
