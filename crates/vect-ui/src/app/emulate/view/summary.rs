//! «Сводка»: итог крупно, что запускали, процесс дампа, возврат в разных
//! видах, буферы-аргументы (`egui-hex`), место остановки с инструкциями,
//! регистры в момент остановки, диагноз с кнопками повтора.

use std::fmt::Write as _;

use egui::{RichText, Ui};
use egui_hex::{BytesPerRow, BytesSource, HexRegions, HexState, NoView, OverviewMode};
use vect_image::Image;
use vect_image::emulate::Returned;
use vect_image::emulate::report::Diagnosis;

use super::super::explain::{self, Retry, place};
use super::tables::{Cx, Table};
use super::{RunView, ViewAction};
use crate::i18n::{Key, Locale};
use crate::overlay::Tip as _;

/// Инструкций, показанных от места остановки.
const STOP_LISTING: usize = 6;
/// Строк hex у буфера-аргумента, не больше.
const BUFFER_ROWS: usize = 8;

/// Буфер-аргумент после возврата: байты для `egui-hex` и его состояние.
pub(super) struct BufferHex {
    pub(super) argument: usize,
    pub(super) len: usize,
    source: BytesSource,
    rows: usize,
    state: HexState,
}

impl BufferHex {
    pub(super) fn of(returned: Option<&Returned>) -> Vec<Self> {
        returned.map_or_else(Vec::new, |r| {
            r.buffers
                .iter()
                .map(|b| Self {
                    argument: b.argument,
                    len: b.len,
                    rows: b.bytes.len().div_ceil(16).clamp(1, BUFFER_ROWS),
                    source: BytesSource::new(b.bytes.clone(), 0),
                    state: HexState::default(),
                })
                .collect()
        })
    }
}

impl RunView {
    pub(super) fn summary(
        &mut self,
        ui: &mut Ui,
        loc: Locale,
        current: bool,
    ) -> Option<ViewAction> {
        let mut action = None;
        egui::ScrollArea::vertical().id_salt(("emu-summary", self.id)).show(ui, |ui| {
            self.banner(ui, loc);
            ui.add_space(6.0);
            if let Some(returned) = &self.outcome.returned {
                return_value(ui, loc, returned, &self.target.image);
            }
            self.buffers(ui, loc);
            if let Some(at) = self.outcome.report.exact.stop.at() {
                action = action.or(self.stop_place(ui, loc, at, current));
            }
            if self.outcome.returned.is_none() {
                self.registers_at_stop(ui, loc);
            }
            if let Some(d) = &self.outcome.report.exact.diagnosis {
                action = action.or(diagnosis(ui, loc, d, self.bits()));
            }
            let placeholder = self.outcome.report.exact.calls.placeholder;
            if placeholder > 0 {
                ui.add_space(6.0);
                ui.colored_label(
                    crate::theme::warn(),
                    loc.t(Key::EmuPlaceholderWarn).replace("{n}", &placeholder.to_string()),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(loc.t(Key::EmuRetry)).tip(loc.t(Key::EmuRetryTip)).clicked() {
                    action = Some(ViewAction::Retry(Retry::Edit));
                }
                if ui.button(loc.t(Key::EmuCopyReport)).clicked() {
                    ui.ctx().copy_text(self.report_text(loc));
                    action = Some(ViewAction::Copied);
                }
            });
        });
        action
    }

    /// Итог крупно, цветом по исходу; счётчики; что запускали; процесс.
    fn banner(&self, ui: &mut Ui, loc: Locale) {
        let x = &self.outcome.report.exact;
        let (title, color) = match &self.outcome.returned {
            Some(_) => (loc.t(Key::EmuReturnedTitle).to_owned(), crate::theme::ok()),
            None => {
                let why = explain::stop_label(loc, &x.stop);
                let color = match x.stop {
                    vect_image::emulate::Stop::GuestException { .. }
                    | vect_image::emulate::Stop::FastFail { .. } => crate::theme::danger(),
                    _ => crate::theme::warn(),
                };
                (loc.t(Key::EmuStoppedTitle).replace("{why}", &why), color)
            }
        };
        let mut stats = loc
            .t(Key::EmuStats)
            .replace("{steps}", &explain::group(x.steps.total))
            .replace("{calls}", &explain::group(x.calls.total))
            .replace("{bytes}", &explain::group(x.writes.bytes))
            .replace("{ranges}", &explain::group(x.writes.ranges));
        if let Some(t) = &self.outcome.report.timing {
            let ms = t.run.as_secs_f64() * 1000.0;
            stats.push_str(&loc.t(Key::EmuStatsTime).replace("{ms}", &format!("{ms:.1}")));
        }
        egui::Frame::new()
            .stroke(egui::Stroke::new(1.0, color))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(title).strong().size(15.0).color(color));
                ui.label(RichText::new(stats).color(crate::theme::muted()));
                ui.label(RichText::new(self.run_line(loc)).color(crate::theme::muted()));
                if let Some(p) = &x.process {
                    let line = loc
                        .t(Key::EmuProcessLine)
                        .replace("{thread}", &format!("{:#x}", p.thread))
                        .replace("{teb}", &crate::shell::format_va(p.teb, self.bits()))
                        .replace("{proof}", p.teb_proof)
                        .replace("{heaps}", &p.heaps.to_string());
                    ui.label(RichText::new(line).color(crate::theme::muted()));
                }
            });
    }

    /// `Вход 1501FE80 (.text+0xfe80) · thiscall · аргументы: …`.
    fn run_line(&self, loc: Locale) -> String {
        let r = &self.request;
        let image = &self.target.image;
        let place = place(image, r.entry).map(|p| format!(" ({p})")).unwrap_or_default();
        let abi = r.abi.map_or_else(|| "auto".to_owned(), |a| format!("{a:?}").to_lowercase());
        let args: Vec<String> = r.args.iter().map(vect_image::emulate::format_argument).collect();
        let args = if args.is_empty() { loc.t(Key::EmuNoArgs).to_owned() } else { args.join(", ") };
        loc.t(Key::EmuRunLine)
            .replace("{entry}", &crate::shell::format_va(r.entry, self.bits()))
            .replace("{place}", &place)
            .replace("{abi}", &abi)
            .replace("{args}", &args)
    }

    /// Буферы-аргументы после возврата — в `egui-hex`, по 16 байт.
    fn buffers(&mut self, ui: &mut Ui, loc: Locale) {
        if self.buffers.is_empty() {
            return;
        }
        ui.add_space(8.0);
        ui.strong(loc.t(Key::EmuBuffers));
        let mut cfg = crate::hex_pane::config(32, loc);
        cfg.bytes_per_row = BytesPerRow::Fixed(16);
        cfg.overview = OverviewMode::Off;
        cfg.gutter = false;
        cfg.address_width = egui_hex::AddressWidth::Digits(4);
        let row_h = cfg.font_size * 1.5;
        for (i, b) in self.buffers.iter_mut().enumerate() {
            ui.label(
                loc.t(Key::EmuBufferLine)
                    .replace("{n}", &b.argument.to_string())
                    .replace("{len}", &b.len.to_string()),
            );
            let height = row_h * (b.rows as f32 + 1.5);
            ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                let _ = egui_hex::hex_view(
                    ui,
                    egui::Id::unique(("vect_emulate_buffer", self.id, i)),
                    &b.source,
                    &HexRegions::default(),
                    &cfg,
                    crate::theme::hex_theme(),
                    &egui_hex::KeyMap::default(),
                    &mut b.state,
                    &NoView,
                );
            });
        }
    }

    /// Место остановки: адрес, где лежит, переход в листинг, инструкции.
    fn stop_place(&self, ui: &mut Ui, loc: Locale, at: u64, current: bool) -> Option<ViewAction> {
        let mut action = None;
        let bits = self.bits();
        let image = &self.target.image;
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.strong(loc.t(Key::EmuStopAt).replace("{at}", &crate::shell::format_va(at, bits)));
            if let Some(p) = place(image, at) {
                ui.label(RichText::new(p).monospace().color(crate::theme::muted()));
            }
            if ui
                .add_enabled(current, egui::Button::new(loc.t(Key::EmuGoTo)).small())
                .tip(loc.t(Key::EmuGoToTip))
                .clicked()
            {
                action = Some(ViewAction::Jump(at));
            }
        });
        let lines = instructions(image, at, STOP_LISTING);
        if lines.is_empty() {
            return action;
        }
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(egui::CornerRadius::same(3))
            .inner_margin(egui::Margin::symmetric(8, 4))
            .show(ui, |ui| {
                egui::Grid::new(("emu-stop-listing", self.id)).spacing([14.0, 2.0]).show(
                    ui,
                    |ui| {
                        for (i, (va, bytes, text)) in lines.iter().enumerate() {
                            let paint = |t: RichText| {
                                if i == 0 { t.strong().color(crate::theme::accent()) } else { t }
                            };
                            ui.label(paint(
                                RichText::new(crate::shell::format_va(*va, bits)).monospace(),
                            ));
                            ui.label(RichText::new(bytes).monospace().color(crate::theme::muted()));
                            ui.label(paint(RichText::new(text).monospace()));
                            ui.end_row();
                        }
                    },
                );
            });
        action
    }

    /// Регистры, где прогон встал: имя, значение, что это.
    fn registers_at_stop(&self, ui: &mut Ui, loc: Locale) {
        let cx = Cx {
            report: &self.outcome.report,
            table: Table::Registers,
            loc,
            bits: self.bits(),
            image: &self.target.image,
        };
        ui.add_space(8.0);
        ui.strong(loc.t(Key::EmuRegsAtStop));
        egui::Grid::new(("emu-stop-regs", self.id)).spacing([14.0, 1.0]).striped(true).show(
            ui,
            |ui| {
                for i in 0..cx.len() {
                    let Some((name, value)) = cx.register(i) else { continue };
                    ui.monospace(name);
                    ui.monospace(crate::shell::format_va(value, cx.bits));
                    ui.label(
                        RichText::new(cx.register_meaning(i, value)).color(crate::theme::muted()),
                    );
                    ui.end_row();
                }
            },
        );
    }
}

/// Значение возврата в нескольких видах.
fn return_value(ui: &mut Ui, loc: Locale, returned: &Returned, image: &Image) {
    let v = returned.value;
    let bits = image.bits();
    egui::Grid::new(("emu-return", v)).num_columns(2).spacing([16.0, 2.0]).show(ui, |ui| {
        let mut row = |label: &str, text: String| {
            ui.label(RichText::new(label).color(crate::theme::muted()));
            ui.monospace(text);
            ui.end_row();
        };
        row(returned.register, format!("{v:#x}"));
        row(loc.t(Key::EmuValueUnsigned), v.to_string());
        let signed = if bits == 32 { i64::from(v as u32 as i32) } else { v as i64 };
        if signed < 0 {
            row(loc.t(Key::EmuValueSigned), signed.to_string());
        }
        if v <= 1 {
            row(loc.t(Key::EmuValueBool), (v == 1).to_string());
        }
        if let Some(p) = place(image, v) {
            row(loc.t(Key::EmuValuePointer), p);
            if let Some(text) = image.bytes_at(v, 96).and_then(|b| printable(&b)) {
                row(loc.t(Key::EmuValueText), format!("\"{text}\""));
            }
        }
    });
}

/// ASCII-строка с начала байтов, от четырёх символов до нуля.
fn printable(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|b| *b == 0)?;
    let text = &bytes[..end];
    (text.len() >= 4 && text.iter().all(|b| *b == b' ' || b.is_ascii_graphic()))
        .then(|| text.iter().map(|&b| char::from(b)).collect())
}

/// До `n` инструкций образа от `at`: адрес, байты, текст.
pub(super) fn instructions(image: &Image, at: u64, n: usize) -> Vec<(u64, String, String)> {
    let Ok(disasm) = vect_disasm::Disassembler::new(image.bits()) else { return Vec::new() };
    let mut out = Vec::new();
    let mut va = at;
    while out.len() < n {
        let Some(bytes) = image.bytes_at(va, disasm.max_insn_len()) else { break };
        let decoded = disasm.decode_at(&bytes, va);
        if decoded.len == 0 {
            break;
        }
        let mut hex = String::new();
        for b in &bytes[..usize::from(decoded.len).min(bytes.len())] {
            let _ = write!(hex, "{b:02X} ");
        }
        out.push((va, hex.trim_end().to_owned(), decoded.text.to_string()));
        va += u64::from(decoded.len);
    }
    out
}

/// Причина, её достоверность и подсказки с кнопками.
fn diagnosis(ui: &mut Ui, loc: Locale, d: &Diagnosis, bits: u32) -> Option<ViewAction> {
    let mut action = None;
    ui.add_space(8.0);
    ui.strong(loc.t(Key::EmuWhy));
    let (text, certain) = explain::cause_text(loc, &d.cause, bits);
    ui.horizontal_wrapped(|ui| {
        ui.label(text);
        if let Some(certain) = certain {
            let (label, tip, color) = if certain {
                (Key::EmuFact, Key::EmuFactTip, crate::theme::ok())
            } else {
                (Key::EmuInferred, Key::EmuInferredTip, crate::theme::warn())
            };
            ui.label(RichText::new(loc.t(label)).small().color(color)).tip(loc.t(tip));
        }
    });
    if d.hints.is_empty() {
        return None;
    }
    ui.add_space(6.0);
    ui.strong(loc.t(Key::EmuWhatNext));
    for hint in &d.hints {
        let (text, button) = explain::hint(loc, *hint, bits);
        ui.horizontal_wrapped(|ui| {
            if !text.is_empty() {
                ui.label(text);
            }
            if let Some((label, retry)) = button
                && ui.button(label).clicked()
            {
                action = Some(ViewAction::Retry(retry));
            }
        });
    }
    action
}
