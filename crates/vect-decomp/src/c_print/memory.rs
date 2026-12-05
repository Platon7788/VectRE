//! Coherent byte storage for overlapping and addressable frame accesses.
use super::*;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
pub(super) struct Area {
    pub start: i64,
    pub size: u64,
    /// The area holds an escaped local address and reaches up to this frame
    /// offset, the top of the local area above it ([`Memory::escape_tops`]).
    /// Of several escaped addresses in one area, the lowest top: the check
    /// defines the bytes up to it after a call ([`crate::c_check::FRAME_TOP`]),
    /// and no byte past a lower escape's top may be claimed written. With
    /// any extent-only escape in the area, none.
    pub top: Option<i64>,
    /// The area holds an escaped address without a known top and reaches the
    /// highest byte the function accesses above it ([`Top::Extent`]).
    pub extent: bool,
}

/// How far the C object of an escaped frame address reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Top {
    /// The top of the local area above it: no object reaches past it, so
    /// the check defines the array's bytes up to it after a call that gets
    /// the address ([`crate::c_check::FRAME_TOP`]).
    Frame(i64),
    /// No top is known (a realigned frame, an incoming argument): the end of
    /// the highest slot the function itself accesses above the address in
    /// its region. Every byte the function touches there is in the array,
    /// but the callee may write past it, so the check defines nothing after
    /// the call.
    Extent(i64),
}

impl Top {
    pub(super) fn offset(self) -> i64 {
        match self {
            Top::Frame(t) | Top::Extent(t) => t,
        }
    }
}

impl Area {
    pub(super) fn name(&self) -> String {
        format!("__vect_frame_{}", slot_c_name(self.start))
    }
}

#[derive(Default)]
pub(super) struct Memory {
    widths: BTreeMap<i64, BTreeSet<u16>>,
    snapshots: BTreeSet<i64>,
    /// Escaped offset → how far its object reaches.
    tops: BTreeMap<i64, Top>,
    pub areas: Vec<Area>,
}

impl Memory {
    pub(super) fn snapshot(&mut self, offset: i64) {
        self.snapshots.insert(offset);
    }
    pub(super) fn access(&mut self, offset: i64, size: u16) {
        if size > 0 {
            self.widths.entry(offset).or_default().insert(size);
        }
    }

    /// A local whose address escapes (`&слот` passed to a call, stored,
    /// returned; not one only computed with, `cookie ^ rsp`) is a C object
    /// the callee may write past every byte
    /// this function touches: `lua_getinfo(L, "Sl", &ar)` fills the whole
    /// `lua_Debug`, while the function reads two fields. Its storage then
    /// spans from the escaped offset up to `top` — the return address, or
    /// the nearest callee-saved save slot above it — so the callee's writes
    /// stay inside the one C array. Without a known top the storage reaches
    /// the highest byte the function accesses above it ([`Top::Extent`]).
    /// Set before [`Memory::build`].
    pub(super) fn escape_tops(&mut self, tops: BTreeMap<i64, Top>) {
        self.tops = tops;
    }

    pub(super) fn build(&mut self, slots: &BTreeMap<i64, u16>, taken: &BTreeSet<i64>) {
        // (start, end, backed, lowest real top, highest real top,
        // extent-widened)
        type Group = (i64, i128, bool, Option<i64>, Option<i64>, bool);
        let close = |group: Option<Group>, areas: &mut Vec<Area>| {
            if let Some((a, b, true, top, _, extent)) = group {
                let size = (b - i128::from(a)) as u64;
                // A callee getting an extent-only address may write past any
                // top: the area claims none.
                let top = top.filter(|_| !extent);
                areas.push(Area { start: a, size, top, extent });
            }
        };
        let mut group: Option<Group> = None;
        for (&start, &size) in slots {
            let reach = self.tops.get(&start).copied().filter(|t| t.offset() > start);
            let top = reach.and_then(|t| match t {
                Top::Frame(t) => Some(t),
                Top::Extent(_) => None,
            });
            let extent = matches!(reach, Some(Top::Extent(_)));
            let end = (i128::from(start) + i128::from(size))
                .max(reach.map_or(i128::MIN, |t| i128::from(t.offset())));
            let backed = size > 8
                || taken.contains(&start)
                || self.snapshots.contains(&start)
                || self.widths.get(&start).is_some_and(|w| w.len() > 1);
            match &mut group {
                // A slot that starts right at an escaped object's top (the
                // save slot it stops under) is not part of it.
                Some((_, last, needed, low_top, high_top, group_extent))
                    if i128::from(start) < *last
                        || (i128::from(start) == *last && *high_top != Some(start)) =>
                {
                    *needed |= backed || i128::from(start) < *last;
                    *last = (*last).max(end);
                    *low_top = match (*low_top, top) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    *high_top = (*high_top).max(top);
                    *group_extent |= extent;
                }
                _ => {
                    close(group.take(), &mut self.areas);
                    group = Some((start, end, backed, top, top, extent));
                }
            }
        }
        close(group, &mut self.areas);
    }

    fn at(&self, offset: i64, size: u16) -> Option<(&Area, u64)> {
        let index = self.areas.partition_point(|a| a.start <= offset).checked_sub(1)?;
        let area = &self.areas[index];
        if offset as i128 - area.start as i128 + i128::from(size) > i128::from(area.size) {
            return None;
        }
        Some((area, (i128::from(offset) - i128::from(area.start)) as u64))
    }

    /// The area named `name` (`__vect_frame_s_m24`).
    pub(super) fn area_named(&self, name: &str) -> Option<&Area> {
        self.areas.iter().find(|a| a.name() == name)
    }

    /// Every byte of `offsets` lies in one area.
    pub(super) fn same_area(&self, offsets: &[i64]) -> bool {
        let mut starts = offsets.iter().map(|&o| self.at(o, 1).map(|(a, _)| a.start));
        let first = starts.next().flatten();
        first.is_some() && starts.all(|s| s == first)
    }

    pub(super) fn backed(&self, offset: i64) -> bool {
        self.at(offset, 1).is_some()
    }

    pub(super) fn escaped(&self, offset: i64, taken: &BTreeSet<i64>) -> bool {
        self.at(offset, 1).is_some_and(|(area, _)| {
            taken.iter().any(|&k| {
                k >= area.start && (k as i128 - area.start as i128) < i128::from(area.size)
            })
        })
    }
}

pub(super) fn declare_helpers(p: &mut Printer, sig: &Signature) {
    if p.frame.memory.areas.is_empty() {
        return;
    }
    let mut sizes: BTreeSet<u16> = p
        .frame
        .memory
        .widths
        .iter()
        .filter(|(offset, _)| p.frame.memory.backed(**offset))
        .flat_map(|(_, widths)| widths.iter().copied())
        .collect();
    for &offset in p.frame.slots.keys().filter(|&&k| p.frame.memory.backed(k)) {
        if offset == 0 {
            sizes.insert(p.abi.ptr);
        } else if let Some(param) = stack_param_at(offset, sig) {
            sizes.insert(param.size);
        }
    }
    callees::declare_library(p, "memcpy");
    if sizes.contains(&16) {
        callees::declare_library(p, "memset");
    }
    let integers = [1, 2, 4, 8].map(|n| (n, String::new(), int_name(false, n)));
    let floats = [(4, "float"), (8, "double")].map(|(n, ty)| (n, "f".to_owned(), ty));
    for (size, f, ty) in integers.into_iter().chain(floats).filter(|(n, ..)| sizes.contains(n)) {
        let guard = f.to_uppercase();
        p.write(&format!(
            "#ifndef __VECT_FRAME_ACCESS_{guard}{size}\n#define __VECT_FRAME_ACCESS_{guard}{size}\n\
             static {ty} __vect_frame_load{f}{size}(const uint8_t *b, uintptr_t o) {{\n    \
             {ty} v; memcpy(&v, b + o, {size}); return v;\n}}\n\
             static void __vect_frame_store{f}{size}(uint8_t *b, uintptr_t o, {ty} v) {{\n    \
             memcpy(b + o, &v, {size});\n}}\n#endif\n"
        ));
    }
    for size in sizes.into_iter().filter(|s| !matches!(s, 1 | 2 | 4 | 8)) {
        p.write(&format!(
            "uint64_t __vect_unknown_frame_load{size}(const uint8_t *, uintptr_t);\n\
             void __vect_unknown_frame_store{size}(uint8_t *, uintptr_t, uint64_t);\n"
        ));
    }
}

/// Note on a frame array widened only up to the highest byte the function
/// accesses ([`Top::Extent`]); unlike [`crate::c_check::FRAME_TOP`] the
/// check reads nothing from it.
pub(super) const EXTENT_NOTE: &str = "/* extent: highest accessed byte */";

pub(super) fn declarations(p: &mut Printer) {
    if let Some(k) = p.frame.va_start {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: format!(
                "печать C: адрес входных аргументов за именованными (смещение {k}) уходит, как \
                 у va_start: вызываемый читает и аргументы стека вызывающего, которых нет в C"
            ),
        });
    }
    if let Some(base) = p.frame.unbounded_index {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: format!(
                "печать C: доступ к кадру с неизвестным индексом (база {base}): массив C не \
                 держит его объект, границы не доказаны"
            ),
        });
    }
    let areas = p.frame.memory.areas.clone();
    for area in areas {
        // The top an escaped address's object reaches: the check defines the
        // bytes up to it after a call that gets the address, and only if the
        // array covers it (`crate::c_check::FRAME_TOP`).
        // An extent-only widening ([`Top::Extent`]) names no top: the check
        // must not define its bytes after the call.
        let top = match area.top {
            Some(t) => format!(" {}{t} */", crate::c_check::FRAME_TOP),
            None if area.extent => format!(" {EXTENT_NOTE}"),
            None => String::new(),
        };
        p.write(&format!("    uint8_t {}[{}];{top}\n", area.name(), area.size));
    }
}

/// A loaded frame value is a snapshot, not an alias of later stores.
pub(super) fn snapshots(high: &mut HighFunc, memory: &Memory) {
    for var in &mut high.vars {
        if let VarOrigin::Frame { offset } = var.origin
            && memory.backed(offset)
        {
            var.origin = VarOrigin::Scratch;
            var.name = format!("v_frame_{}", var.id.index());
        }
    }
}

pub(super) fn initializers(p: &mut Printer, sig: &Signature) {
    let slots: Vec<(i64, u16)> = p.frame.slots.iter().map(|(&k, &s)| (k, s)).collect();
    for (offset, slot_size) in slots {
        let initial = if offset == 0 {
            Some((p.abi.ptr.min(slot_size), format!("{RETURN_ADDRESS}()")))
        } else {
            // Only an incoming stack argument holds the parameter at entry;
            // a Win64 home slot holds nothing until the callee spills.
            stack_param_at(offset, sig).map(|q| (q.size.min(slot_size), format!("a{}", q.index)))
        };
        if let Some((size, value)) = initial.filter(|(s, _)| matches!(s, 1 | 2 | 4 | 8))
            && let Some((area, displacement)) = p.frame.memory.at(offset, size)
        {
            let name = area.name();
            p.write(&format!("    __vect_frame_store{size}({name}, {displacement}, "));
            let param = stack_param_at(offset, sig).map(|q| q.index).filter(|_| offset != 0);
            if !emit_struct_param(p, &value, param) && !fp::emit_name_bits(p, &value) {
                p.write(&value);
            }
            p.write(");\n");
        }
    }
}

pub(super) fn emit_load(p: &mut Printer, offset: i64, size: u16) -> bool {
    let Some((area, displacement)) = p.frame.memory.at(offset, size) else { return false };
    let name = area.name();
    if !matches!(size, 1 | 2 | 4 | 8) {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: format!("печать C: чтение слота кадра шириной {size} байт не поддержано"),
        });
        p.write(&format!("__vect_unknown_frame_load{size}({name}, {displacement})"));
    } else {
        p.write(&format!("__vect_frame_load{size}({name}, {displacement})"));
    }
    true
}

/// [`emit_load`] of a floating value.
pub(super) fn emit_float_load(p: &mut Printer, offset: i64, size: u16) -> bool {
    let Some((area, displacement)) = p.frame.memory.at(offset, size) else { return false };
    let name = area.name();
    p.write(&format!("__vect_frame_loadf{size}({name}, {displacement})"));
    true
}

pub(super) fn emit_address(p: &mut Printer, offset: i64) -> bool {
    let Some((area, displacement)) = p.frame.memory.at(offset, 1) else { return false };
    let name = area.name();
    p.write(&format!("&{name}[{displacement}]"));
    true
}

pub(super) fn emit_store(
    p: &mut Printer,
    high: &HighFunc,
    offset: i64,
    size: u16,
    val: ExprId,
    zero16: bool,
) -> bool {
    let Some((area, displacement)) = p.frame.memory.at(offset, size) else { return false };
    let name = area.name();
    if size == 16 && zero16 {
        // Only an exact-width, locally proven zero has a 16-byte C spelling.
        // Nonzero/unknown wide stores retain their explicit boundary.
        p.write(&format!("memset({name} + {displacement}, 0, 16)"));
        return true;
    }
    if !matches!(size, 1 | 2 | 4 | 8) {
        p.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: p.func_addr,
            message: format!("печать C: запись слота кадра шириной {size} байт не поддержана"),
        });
        p.write(&format!("__vect_unknown_frame_store{size}({name}, {displacement}, "));
        emit_expr(p, high, val);
        p.write(")");
    } else if fp::is_value(p, high, val, size) {
        p.write(&format!("__vect_frame_storef{size}({name}, {displacement}, "));
        fp::emit_moved(p, high, val, size);
        p.write(")");
    } else {
        p.write(&format!("__vect_frame_store{size}({name}, {displacement}, "));
        emit_expr(p, high, val);
        p.write(")");
    }
    true
}
