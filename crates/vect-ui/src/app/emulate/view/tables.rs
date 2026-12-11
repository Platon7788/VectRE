//! Таблицы окна результата на `egui-vtable`: вызовы API, записанные
//! диапазоны, исключения, регистры. Строка — индекс в списке отчёта
//! ([`Ix`]): ничего не копируется, ячейки читают отчёт через [`Cx`].
//! Сортировка, фильтр, выделение и копирование — виджета.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{Align, CellStyle, ColumnDef, TableRowCtx};
use vect_image::Image;
use vect_image::emulate::Report;
use vect_image::emulate::report::{Slot, marker};

use super::super::explain::{offset_text, place, slot_text};
use crate::i18n::{Key, Locale};
use crate::vtable::{dim_cell, filter_matches};

/// Строка таблицы — индекс в списке отчёта.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ix(pub u32);

/// Какая таблица.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Table {
    Calls,
    Writes,
    Exceptions,
    Registers,
}

/// Контекст ячеек: отчёт, таблица, язык, образ (секции по адресу).
pub(super) struct Cx<'a> {
    pub report: &'a Report,
    pub table: Table,
    pub loc: Locale,
    pub bits: u32,
    pub image: &'a Image,
}

impl Cx<'_> {
    /// Строк в таблице.
    pub(super) fn len(&self) -> usize {
        let x = &self.report.exact;
        match self.table {
            Table::Calls => x.calls.log.len(),
            Table::Writes => x.writes.list.len(),
            Table::Exceptions => x.exceptions.handlers.len(),
            Table::Registers => x.registers.gpr.len() + 2,
        }
    }

    /// Куда ведёт строка (двойной клик, Enter): место вызова, начало
    /// диапазона, адрес исключения, значение регистра — если у образа
    /// есть байт по нему (листинг его покажет).
    pub(super) fn jump_of(&self, ix: Ix) -> Option<u64> {
        let i = ix.0 as usize;
        let x = &self.report.exact;
        let va = match self.table {
            Table::Calls => x.calls.log.get(i)?.call_site,
            Table::Writes => x.writes.list.get(i)?.va,
            Table::Exceptions => x.exceptions.handlers.get(i)?.fault,
            Table::Registers => self.register(i)?.1,
        };
        self.image.bytes_at(va, 1).is_some().then_some(va)
    }

    /// Адрес по разрядности образа, как в листинге и таблицах приложения.
    fn va(&self, va: u64) -> String {
        crate::shell::format_va(va, self.bits)
    }

    /// Регистр строки `i`: имя и значение (`rip`, `rflags` — последние).
    pub(super) fn register(&self, i: usize) -> Option<(&'static str, u64)> {
        let r = &self.report.exact.registers;
        let n = r.gpr.len();
        match i {
            _ if i < n => Some((
                vect_image::emulate::report::gpr_name(self.bits, u8::try_from(i).ok()?),
                r.gpr[i],
            )),
            _ if i == n => Some((if self.bits == 32 { "eip" } else { "rip" }, r.rip)),
            _ if i == n + 1 => Some((if self.bits == 32 { "eflags" } else { "rflags" }, r.rflags)),
            _ => None,
        }
    }

    /// Что значит значение регистра строки `i`.
    pub(super) fn register_meaning(&self, i: usize, value: u64) -> String {
        let r = &self.report.exact.registers;
        let loc = self.loc;
        if i == r.gpr.len() + 1 {
            return format!("{}: {}", loc.t(Key::EmuRegFlags), flags(value));
        }
        if i == 4 {
            return loc.t(Key::EmuRegStack).to_owned();
        }
        if let Some((slot, d)) = marker(value, self.bits, r.sentinel_base) {
            if slot == Slot::Register(u8::try_from(i).unwrap_or(u8::MAX)) && d == 0 {
                return loc.t(Key::EmuRegUnset).to_owned();
            }
            let offset = offset_text(i64::try_from(d).unwrap_or(0));
            return loc
                .t(Key::EmuRegMarker)
                .replace("{slot}", &slot_text(loc, slot, None, self.bits))
                .replace("{offset}", &offset);
        }
        let mut out = String::new();
        if i == r.gpr.len() {
            out.push_str(loc.t(Key::EmuRegInstruction));
        }
        if let Some(place) = place(self.image, value) {
            if !out.is_empty() {
                out.push_str(" · ");
            }
            out.push_str(&loc.t(Key::EmuRegInImage).replace("{section}", &place));
        }
        out
    }
}

/// `ZF PF IF` — поднятые флаги (без зарезервированного бита 1).
fn flags(value: u64) -> String {
    const NAMES: [(u32, &str); 9] = [
        (0, "CF"),
        (2, "PF"),
        (4, "AF"),
        (6, "ZF"),
        (7, "SF"),
        (8, "TF"),
        (9, "IF"),
        (10, "DF"),
        (11, "OF"),
    ];
    let set: Vec<&str> =
        NAMES.iter().filter(|(bit, _)| value >> bit & 1 == 1).map(|(_, name)| *name).collect();
    if set.is_empty() { "—".to_owned() } else { set.join(" ") }
}

fn model_label(loc: Locale, model: &str) -> &'static str {
    loc.t(match model {
        "shim" => Key::EmuModelShim,
        "world" => Key::EmuModelWorld,
        "dispatcher" => Key::EmuModelDispatcher,
        "crt_contract" => Key::EmuModelCrt,
        "unchecked" => Key::EmuModelUnchecked,
        "captured" => Key::EmuModelCaptured,
        _ => Key::EmuModelUnmodelled,
    })
}

pub(super) fn region_label(loc: Locale, region: &str) -> &'static str {
    loc.t(match region {
        "heap" => Key::EmuRegionHeap,
        "image" => Key::EmuRegionImage,
        "own_frame" => Key::EmuRegionOwnFrame,
        "argument_area" => Key::EmuRegionArguments,
        "teb" => Key::EmuRegionTeb,
        "peb" => Key::EmuRegionPeb,
        "scratch" => Key::EmuRegionScratch,
        "buffer" => Key::EmuRegionBuffer,
        _ => Key::EmuEndOther,
    })
}

fn end_label(loc: Locale, end: &str) -> &'static str {
    loc.t(match end {
        "continue_execution" => Key::EmuEndContinue,
        "continue_search" => Key::EmuEndSearch,
        "execute_handler" => Key::EmuEndExecute,
        "unwound" => Key::EmuEndUnwound,
        "nested_exception" => Key::EmuEndNested,
        _ => Key::EmuEndOther,
    })
}

// Колонки по таблицам.
const C_STEP: usize = 0;
const C_SITE: usize = 1;
const C_API: usize = 2;
const C_ARGS: usize = 3;
const C_RESULT: usize = 4;
const C_MODEL: usize = 5;

const W_ADDR: usize = 0;
const W_LEN: usize = 1;
const W_WHERE: usize = 2;
const W_WHO: usize = 3;
const W_TEXT: usize = 4;

const E_CODE: usize = 0;
const E_NAME: usize = 1;
const E_AT: usize = 2;
const E_HANDLER: usize = 3;
const E_END: usize = 4;

const R_NAME: usize = 0;
const R_VALUE: usize = 1;
const R_MEANING: usize = 2;

/// Колонки таблицы.
pub(super) fn columns(table: Table, loc: Locale, bits: u32) -> Vec<ColumnDef> {
    let digits = crate::shell::va_digits(bits);
    let hex = |key| crate::vtable::hex_column(loc.t(key), digits);
    let num = |key| ColumnDef::new(loc.t(key)).min(48.0).align(Align::Right).mono(true);
    match table {
        Table::Calls => vec![
            num(Key::EmuColStep),
            hex(Key::EmuColSite),
            ColumnDef::new(loc.t(Key::EmuColApi)).min(160.0).mono(true).hideable(false),
            ColumnDef::new(loc.t(Key::EmuColArgs)).stretch(1.0).min(160.0).mono(true),
            ColumnDef::new(loc.t(Key::EmuColResult)).min(90.0).mono(true),
            ColumnDef::new(loc.t(Key::EmuColModel)).min(90.0),
        ],
        Table::Writes => vec![
            hex(Key::EmuColAddress),
            num(Key::EmuColLength),
            ColumnDef::new(loc.t(Key::EmuColWhere)).min(220.0),
            ColumnDef::new(loc.t(Key::EmuColWho)).min(70.0),
            ColumnDef::new(loc.t(Key::EmuColString)).stretch(1.0).min(160.0).mono(true),
        ],
        Table::Exceptions => vec![
            ColumnDef::new(loc.t(Key::EmuColCode)).min(96.0).mono(true),
            ColumnDef::new(loc.t(Key::EmuColName)).min(150.0),
            hex(Key::EmuColFault),
            hex(Key::EmuColHandler),
            ColumnDef::new(loc.t(Key::EmuColEnd)).stretch(1.0).min(120.0),
        ],
        Table::Registers => vec![
            ColumnDef::new(loc.t(Key::EmuColRegister)).min(70.0).mono(true).hideable(false),
            crate::vtable::hex_column(loc.t(Key::EmuColValue), digits),
            ColumnDef::new(loc.t(Key::EmuColMeaning)).stretch(1.0).min(160.0),
        ],
    }
}

impl TableRowCtx<Cx<'_>> for Ix {
    fn cell(&self, cx: &Cx<'_>, col: usize, out: &mut String) {
        out.clear();
        let i = self.0 as usize;
        let x = &cx.report.exact;
        let loc = cx.loc;
        match cx.table {
            Table::Calls => {
                let Some(c) = x.calls.log.get(i) else { return };
                let _ = match col {
                    C_STEP => write!(out, "{}", c.step),
                    C_SITE => write!(out, "{}", cx.va(c.call_site)),
                    C_API => match &c.library {
                        Some(lib) => write!(out, "{}!{}", lib.display(), c.name.display()),
                        None => write!(out, "{}", c.name.display()),
                    },
                    C_ARGS => {
                        let args: Vec<String> = c.args.iter().map(|a| format!("{a:#x}")).collect();
                        write!(out, "{}", args.join(", "))
                    }
                    C_RESULT => match (c.returned, c.captured) {
                        (Some(v), _) => write!(out, "{v:#x}"),
                        (None, Some(target)) => {
                            write!(
                                out,
                                "{}",
                                loc.t(Key::EmuCapturedRuns).replace("{target}", &cx.va(target))
                            )
                        }
                        (None, None) => write!(out, "—"),
                    },
                    C_MODEL => write!(out, "{}", model_label(loc, c.model)),
                    _ => Ok(()),
                };
            }
            Table::Writes => {
                let Some(w) = x.writes.list.get(i) else { return };
                let _ = match col {
                    W_ADDR => write!(out, "{}", cx.va(w.va)),
                    W_LEN => write!(out, "{}", w.len),
                    W_WHERE => {
                        out.push_str(region_label(loc, w.region));
                        if let Some(place) = place(cx.image, w.va) {
                            let _ = write!(out, " · {place}");
                        } else if let Some(section) = &w.section {
                            let _ = write!(out, " · {section}");
                        }
                        if let Some(n) = w.buffer {
                            let _ = write!(out, " #{}", u32::from(n) + 1);
                        }
                        if w.freed {
                            let _ = write!(out, " · {}", loc.t(Key::EmuFreed));
                        }
                        if w.rewritten {
                            let _ = write!(out, " · {}", loc.t(Key::EmuRewritten));
                        }
                        Ok(())
                    }
                    W_WHO => {
                        let key = match w.by {
                            "api" => Key::EmuByApi,
                            "exception" => Key::EmuByException,
                            _ => Key::EmuByGuest,
                        };
                        write!(out, "{}", loc.t(key))
                    }
                    W_TEXT => match &w.text {
                        Some(t) => write!(out, "{}", t.display()),
                        None => Ok(()),
                    },
                    _ => Ok(()),
                };
            }
            Table::Exceptions => {
                let Some(h) = x.exceptions.handlers.get(i) else { return };
                let _ = match col {
                    E_CODE => write!(out, "0x{:08X}", h.code),
                    E_NAME => write!(out, "{}", vect_image::exception_name(h.code).unwrap_or("—")),
                    E_AT => write!(out, "{}", cx.va(h.fault)),
                    E_HANDLER => write!(out, "{}", cx.va(h.handler)),
                    E_END => write!(out, "{}", end_label(loc, h.end)),
                    _ => Ok(()),
                };
            }
            Table::Registers => {
                let Some((name, value)) = cx.register(i) else { return };
                match col {
                    R_NAME => out.push_str(name),
                    R_VALUE => out.push_str(&cx.va(value)),
                    R_MEANING => out.push_str(&cx.register_meaning(i, value)),
                    _ => {}
                }
            }
        }
    }

    fn cell_style(&self, cx: &Cx<'_>, col: usize) -> Option<CellStyle> {
        match (cx.table, col) {
            (Table::Calls, C_STEP | C_MODEL)
            | (Table::Writes, W_WHO)
            | (Table::Exceptions, E_END)
            | (Table::Registers, R_MEANING) => dim_cell(),
            _ => None,
        }
    }

    fn compare(&self, cx: &Cx<'_>, other: &Self, col: usize) -> Ordering {
        let (a, b) = (self.0 as usize, other.0 as usize);
        let x = &cx.report.exact;
        let numeric = match (cx.table, col) {
            (Table::Calls, C_STEP) => {
                x.calls.log.get(a).zip(x.calls.log.get(b)).map(|(p, q)| p.step.cmp(&q.step))
            }
            (Table::Calls, C_SITE) => x
                .calls
                .log
                .get(a)
                .zip(x.calls.log.get(b))
                .map(|(p, q)| p.call_site.cmp(&q.call_site)),
            (Table::Writes, W_ADDR) => {
                x.writes.list.get(a).zip(x.writes.list.get(b)).map(|(p, q)| p.va.cmp(&q.va))
            }
            (Table::Writes, W_LEN) => {
                x.writes.list.get(a).zip(x.writes.list.get(b)).map(|(p, q)| p.len.cmp(&q.len))
            }
            (Table::Exceptions, E_AT) => x
                .exceptions
                .handlers
                .get(a)
                .zip(x.exceptions.handlers.get(b))
                .map(|(p, q)| p.fault.cmp(&q.fault)),
            (Table::Registers, _) => Some(a.cmp(&b)),
            _ => None,
        };
        numeric.unwrap_or_else(|| {
            let (mut p, mut q) = (String::new(), String::new());
            self.cell(cx, col, &mut p);
            other.cell(cx, col, &mut q);
            crate::vtable::cmp_ignore_ascii_case(&p, &q)
        })
    }

    fn matches(&self, cx: &Cx<'_>, needle: &str) -> bool {
        let mut text = String::new();
        let count = match cx.table {
            Table::Calls => C_MODEL + 1,
            Table::Writes => W_TEXT + 1,
            Table::Exceptions => E_END + 1,
            Table::Registers => R_MEANING + 1,
        };
        (0..count).any(|col| {
            self.cell(cx, col, &mut text);
            filter_matches(&text, needle)
        })
    }

    fn key(&self, _cx: &Cx<'_>) -> Option<u64> {
        Some(u64::from(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::flags;

    #[test]
    fn flags_name_the_set_bits() {
        assert_eq!(flags(0x246), "PF ZF IF");
        assert_eq!(flags(0x2), "—");
    }
}
