//! Таблицы окна «Отладка» на `egui-vtable` (UI-4, UIB-6): исключение
//! (поле — значение), дескрипторы, выгруженные, скрытые модули и модули без
//! страниц. Строка — индекс в списке [`DumpMeta`] ([`Ix`]): ничего не
//! копируется, ячейки читают дамп через контекст ([`DbgCtx`]); виджет
//! виртуализует (дескрипторов в дампе бывает 10⁴+), сортирует, фильтрует и
//! копирует выделение TSV с пределом. До UI-4 — `egui::Grid` на каждую
//! строку каждый кадр и английские заголовки.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{Align, CellStyle, ColumnDef, TableRowCtx};
use vect_image::DumpMeta;

use super::{SymbolIndex, hidden_evidence_key, hidden_module_tooltip};
use crate::i18n::{Key, Locale};
use crate::shell::format_va;
use crate::theme::{danger, warn};

/// Раздел окна.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Section {
    #[default]
    Exception,
    Threads,
    Handles,
    Unloaded,
    Hidden,
    Headerless,
    /// RGN-1: регионы папки дампа — права (факт дампера), категория и
    /// подсказки (подсказки, не факты), сколько отображено.
    Regions,
    /// RGN-1: модули папки, которых нет в адресном пространстве.
    Skipped,
}

impl Section {
    pub(super) const ALL: [Section; 8] = [
        Self::Exception,
        Self::Threads,
        Self::Handles,
        Self::Unloaded,
        Self::Hidden,
        Self::Headerless,
        Self::Regions,
        Self::Skipped,
    ];

    pub(super) fn title(self) -> Key {
        match self {
            Self::Exception => Key::DebugExceptionHeader,
            Self::Threads => Key::DebugThreadsHeader,
            Self::Handles => Key::DebugHandlesHeader,
            Self::Unloaded => Key::DebugUnloadedHeader,
            Self::Hidden => Key::DebugHiddenHeader,
            Self::Headerless => Key::DebugHeaderlessHeader,
            Self::Regions => Key::DebugRegionsHeader,
            Self::Skipped => Key::DebugSkippedHeader,
        }
    }

    /// Пустой раздел — словом, почему (данных нет, а не «фича не работает»).
    pub(super) fn empty(self) -> Key {
        match self {
            Self::Exception => Key::DebugNoException,
            Self::Threads => Key::DebugNoThreads,
            Self::Handles => Key::DebugNoHandles,
            Self::Unloaded => Key::DebugNoUnloaded,
            Self::Hidden => Key::DebugNoHidden,
            Self::Headerless => Key::DebugNoHeaderless,
            Self::Regions => Key::DebugNoRegions,
            Self::Skipped => Key::DebugNoSkipped,
        }
    }

    /// Строк раздела в дампе.
    pub(super) fn len(self, meta: &DumpMeta) -> usize {
        match self {
            Self::Exception => meta
                .exception
                .as_ref()
                .map_or(0, |e| EX_FIELDS + usize::from(!e.parameters.is_empty())),
            Self::Threads => meta.thread_ids.len(),
            Self::Handles => meta.handles.len(),
            Self::Unloaded => meta.unloaded_modules.len(),
            Self::Hidden => meta.hidden_modules.len(),
            Self::Headerless => meta.headerless_modules.len(),
            Self::Regions => meta.snapshot.as_ref().map_or(0, |s| s.regions.len()),
            Self::Skipped => meta.snapshot.as_ref().map_or(0, |s| s.skipped_modules.len()),
        }
    }

    /// Индекс таблицы раздела в `DebugTables::tables` (у нитей — дерево).
    pub(super) fn slot(self) -> usize {
        match self {
            Self::Exception => 0,
            Self::Threads => 1,
            Self::Handles => 2,
            Self::Unloaded => 3,
            Self::Hidden => 4,
            Self::Headerless => 5,
            Self::Regions => 6,
            Self::Skipped => 7,
        }
    }
}

/// Поля исключения без параметров: код, адрес, нить, флаги.
const EX_FIELDS: usize = 4;
const EX_ADDRESS: u32 = 1;

pub(super) const H_ATTRS: usize = 3;

/// Строка таблицы — индекс в списке раздела.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ix(pub u32);

/// Контекст ячеек: дамп, раздел, разрядность, язык, имена функций.
pub(super) struct DbgCtx<'a> {
    pub meta: &'a DumpMeta,
    pub section: Section,
    pub bits: u32,
    pub loc: Locale,
    pub symbols: &'a SymbolIndex,
}

impl DbgCtx<'_> {
    /// Имя нити, если дамп его сказал.
    pub(super) fn thread_name(&self, tid: u32) -> Option<&str> {
        self.meta.thread_names.iter().find(|(t, _)| *t == tid).map(|(_, n)| n.as_str())
    }

    /// Куда ведёт строка (Enter, двойной клик): адрес исключения, база
    /// скрытого модуля или модуля без страниц; `None` — некуда.
    pub(super) fn jump_of(&self, ix: Ix) -> Option<u64> {
        let i = ix.0 as usize;
        match self.section {
            Section::Exception if ix.0 == EX_ADDRESS => {
                self.meta.exception.as_ref().map(|e| e.address)
            }
            Section::Hidden => self.meta.hidden_modules.get(i).map(|m| m.base),
            Section::Headerless => self.meta.headerless_modules.get(i).map(|m| m.base),
            Section::Regions => self.region(i).map(|r| r.base),
            _ => None,
        }
    }

    /// Регион папки дампа `i`.
    fn region(&self, i: usize) -> Option<&vect_image::SnapshotRegion> {
        self.meta.snapshot.as_ref()?.regions.get(i)
    }
}

fn file_name(path: &str) -> &str {
    std::path::Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or(path)
}

impl<'a> TableRowCtx<DbgCtx<'a>> for Ix {
    fn cell(&self, cx: &DbgCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let i = self.0 as usize;
        let (m, bits, loc) = (cx.meta, cx.bits, cx.loc);
        match cx.section {
            Section::Exception => exception_cell(cx, self.0, col, out),
            Section::Threads => {}
            Section::Handles => {
                let Some(h) = m.handles.get(i) else { return };
                match col {
                    0 => {
                        let _ = write!(out, "0x{:X}", h.handle);
                    }
                    1 => out.push_str(&h.type_name),
                    2 => {
                        let _ = write!(out, "0x{:X}", h.granted_access);
                    }
                    H_ATTRS => {
                        let _ = write!(out, "0x{:X}", h.attributes);
                    }
                    4 => out.push_str(&h.object_name),
                    _ => {}
                }
            }
            Section::Unloaded => {
                let Some(u) = m.unloaded_modules.get(i) else { return };
                match col {
                    0 => out.push_str(&format_va(u.base, bits)),
                    1 => {
                        let _ = write!(out, "0x{:X}", u.size);
                    }
                    2 => out.push_str(file_name(&u.name)),
                    _ => {}
                }
            }
            Section::Hidden => {
                let Some(h) = m.hidden_modules.get(i) else { return };
                match col {
                    0 => out.push_str(&format_va(h.base, bits)),
                    1 => {
                        let _ = write!(out, "0x{:X}", h.size);
                    }
                    2 => out.push_str(loc.t(hidden_evidence_key(h.evidence))),
                    3 => out.push_str(h.name.as_deref().unwrap_or(loc.t(Key::DebugNoName))),
                    _ => {}
                }
            }
            Section::Headerless => {
                let Some(h) = m.headerless_modules.get(i) else { return };
                match col {
                    0 => out.push_str(&format_va(h.base, bits)),
                    1 => {
                        let _ = write!(out, "0x{:X}", h.size);
                    }
                    2 => out.push_str(loc.t(if h.from_disk {
                        Key::DebugImageFromDisk
                    } else {
                        Key::DebugImageMissing
                    })),
                    3 => out.push_str(&h.name),
                    _ => {}
                }
            }
            Section::Regions => {
                let Some(r) = cx.region(i) else { return };
                match col {
                    0 => out.push_str(&format_va(r.base, bits)),
                    1 => {
                        let _ = write!(out, "0x{:X}", r.size);
                    }
                    2 => out.push_str(&r.protection),
                    3 => out.push_str(r.category.as_deref().unwrap_or("")),
                    4 => out.push_str(&r.hints.join("; ")),
                    5 => {
                        let _ = write!(out, "0x{:X}", r.mapped);
                    }
                    6 => out.push_str(r.file.as_deref().unwrap_or("—")),
                    _ => {}
                }
            }
            Section::Skipped => {
                let Some(s) = m.snapshot.as_ref().and_then(|s| s.skipped_modules.get(i)) else {
                    return;
                };
                match col {
                    0 => out.push_str(&s.name),
                    1 => out.push_str(&s.reason),
                    _ => {}
                }
            }
        }
    }

    fn cell_style(&self, cx: &DbgCtx<'a>, col: usize) -> Option<CellStyle> {
        let fg = |c| Some(CellStyle { fg: Some(c), bg: None });
        let i = self.0 as usize;
        match cx.section {
            Section::Exception if col == 1 && self.0 == 0 => {
                let severe = cx.meta.exception.as_ref().is_some_and(|e| e.flags & 0x1 != 0);
                fg(if severe { danger() } else { warn() })
            }
            Section::Exception if col == 0 => crate::vtable::dim_cell(),
            // Скрытый модуль — сигнал (анти-дамп или выгрузка на ходу).
            Section::Hidden if col == 2 => fg(warn()),
            Section::Headerless
                if col == 2 && cx.meta.headerless_modules.get(i).is_some_and(|h| !h.from_disk) =>
            {
                fg(warn())
            }
            Section::Handles if col == 4 => crate::vtable::dim_cell(),
            // Категория и подсказки дампера — подсказки, не факты.
            Section::Regions if col == 3 || col == 4 => crate::vtable::dim_cell(),
            Section::Regions if col == 5 && cx.region(i).is_some_and(|r| r.mapped < r.size) => {
                fg(warn())
            }
            _ => None,
        }
    }

    fn compare(&self, cx: &DbgCtx<'a>, other: &Self, col: usize) -> Ordering {
        let (a, b) = (self.0 as usize, other.0 as usize);
        let m = cx.meta;
        let num = match (cx.section, col) {
            (Section::Handles, 0) => Some((m.handles[a].handle, m.handles[b].handle)),
            (Section::Handles, 2) => Some((
                u64::from(m.handles[a].granted_access),
                u64::from(m.handles[b].granted_access),
            )),
            (Section::Unloaded, 0) => {
                Some((m.unloaded_modules[a].base, m.unloaded_modules[b].base))
            }
            (Section::Unloaded, 1) => {
                Some((m.unloaded_modules[a].size, m.unloaded_modules[b].size))
            }
            (Section::Hidden, 0) => Some((m.hidden_modules[a].base, m.hidden_modules[b].base)),
            (Section::Hidden, 1) => Some((m.hidden_modules[a].size, m.hidden_modules[b].size)),
            (Section::Headerless, 0) => {
                Some((m.headerless_modules[a].base, m.headerless_modules[b].base))
            }
            (Section::Headerless, 1) => {
                Some((m.headerless_modules[a].size, m.headerless_modules[b].size))
            }
            (Section::Regions, 0 | 1 | 5) => {
                let key = |i| {
                    cx.region(i).map_or(0, |r| match col {
                        0 => r.base,
                        1 => r.size,
                        _ => r.mapped,
                    })
                };
                Some((key(a), key(b)))
            }
            (Section::Exception, _) => Some((a as u64, b as u64)),
            _ => None,
        };
        let o = match num {
            Some((x, y)) => x.cmp(&y),
            None => {
                let (mut x, mut y) = (String::new(), String::new());
                self.cell(cx, col, &mut x);
                other.cell(cx, col, &mut y);
                x.to_lowercase().cmp(&y.to_lowercase())
            }
        };
        o.then(a.cmp(&b))
    }

    fn matches(&self, cx: &DbgCtx<'a>, needle: &str) -> bool {
        let mut cell = String::new();
        (0..7).any(|c| {
            self.cell(cx, c, &mut cell);
            crate::vtable::filter_matches(&cell, needle)
        })
    }

    fn key(&self, _cx: &DbgCtx<'a>) -> Option<u64> {
        Some(u64::from(self.0))
    }

    fn hover_text(&self, cx: &DbgCtx<'a>, col: usize) -> Option<String> {
        let i = self.0 as usize;
        match cx.section {
            Section::Exception if self.0 == EX_ADDRESS => {
                Some(cx.loc.t(Key::DebugJumpTip).to_owned())
            }
            Section::Hidden => {
                cx.meta.hidden_modules.get(i).map(|m| {
                    format!("{}\n{}", hidden_module_tooltip(m), cx.loc.t(Key::DebugJumpTip))
                })
            }
            Section::Unloaded if col == 2 => {
                cx.meta.unloaded_modules.get(i).map(|u| u.name.clone())
            }
            Section::Headerless => cx
                .meta
                .headerless_modules
                .get(i)
                .map(|h| format!("{}\n{}", h.name, cx.loc.t(Key::DebugJumpTip))),
            Section::Regions if col == 3 || col == 4 => cx
                .region(i)
                .map(|r| format!("{}\n{}", r.hints.join("\n"), cx.loc.t(Key::DebugHintTip))),
            Section::Regions => Some(cx.loc.t(Key::DebugJumpTip).to_owned()),
            _ => None,
        }
    }
}

/// Поле исключения: `col` 0 — подпись, 1 — значение.
fn exception_cell(cx: &DbgCtx<'_>, field: u32, col: usize, out: &mut String) {
    let Some(ex) = &cx.meta.exception else { return };
    let loc = cx.loc;
    if col == 0 {
        out.push_str(loc.t(match field {
            0 => Key::DebugFieldCode,
            EX_ADDRESS => Key::DebugFieldAddress,
            2 => Key::DebugFieldThread,
            3 => Key::DebugFieldFlags,
            _ => Key::DebugFieldParams,
        }));
        return;
    }
    if col != 1 {
        return;
    }
    match field {
        0 => out.push_str(&crate::worker::exception_code_label(ex.code)),
        EX_ADDRESS => out.push_str(&format_va(ex.address, cx.bits)),
        2 => {
            let _ = write!(out, "{}", ex.thread_id);
            if let Some(name) = cx.thread_name(ex.thread_id) {
                let _ = write!(out, " \"{name}\"");
            }
        }
        3 => {
            let severe = ex.flags & 0x1 != 0; // EXCEPTION_NONCONTINUABLE
            let how = loc.t(if severe { Key::DebugNoncontinuable } else { Key::DebugContinuable });
            let _ = write!(out, "0x{:X} ({how})", ex.flags);
        }
        _ => {
            for (k, p) in ex.parameters.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "0x{p:X}");
            }
        }
    }
}

/// Колонки раздела (у нитей — в `threads`).
pub(super) fn columns(section: Section, loc: Locale) -> Vec<ColumnDef> {
    let t = |k| loc.t(k);
    let hex = |k, w: f32| ColumnDef::new(t(k)).min(w).mono(true).align(Align::Right).sortable(true);
    let text = |k| ColumnDef::new(t(k)).min(90.0).sortable(true);
    match section {
        Section::Exception => vec![
            ColumnDef::new(t(Key::DebugColField)).min(100.0).sortable(true),
            ColumnDef::new(t(Key::DebugColValue)).stretch(1.0).min(160.0).mono(true).sortable(true),
        ],
        Section::Threads => Vec::new(),
        Section::Handles => vec![
            hex(Key::DebugColHandle, 70.0),
            text(Key::ColKind),
            hex(Key::DebugColAccess, 90.0),
            hex(Key::DebugColAttrs, 60.0).hideable(true),
            ColumnDef::new(t(Key::DebugColName)).stretch(1.0).min(120.0).sortable(true),
        ],
        Section::Unloaded => vec![
            hex(Key::DebugColBase, 120.0),
            hex(Key::DebugColSize, 80.0),
            ColumnDef::new(t(Key::DebugColName)).stretch(1.0).min(120.0).sortable(true),
        ],
        Section::Hidden => vec![
            hex(Key::DebugColBase, 120.0),
            hex(Key::DebugColSize, 80.0),
            text(Key::DebugColEvidence).min(170.0),
            ColumnDef::new(t(Key::DebugColName)).stretch(1.0).min(120.0).sortable(true),
        ],
        Section::Headerless => vec![
            hex(Key::DebugColBase, 120.0),
            hex(Key::DebugColSize, 80.0),
            text(Key::DebugColBytes).min(170.0),
            ColumnDef::new(t(Key::DebugColName)).stretch(1.0).min(120.0).sortable(true),
        ],
        Section::Regions => vec![
            hex(Key::DebugColBase, 120.0),
            hex(Key::DebugColSize, 80.0),
            text(Key::DebugColProt).min(60.0),
            text(Key::DebugColCategory).min(150.0),
            ColumnDef::new(t(Key::DebugColHints)).stretch(1.0).min(160.0).sortable(true),
            hex(Key::DebugColMapped, 80.0),
            text(Key::DebugColFile).min(200.0).hideable(true),
        ],
        Section::Skipped => vec![
            text(Key::DebugColName).min(160.0),
            ColumnDef::new(t(Key::DebugColReason)).stretch(1.0).min(200.0).sortable(true),
        ],
    }
}
