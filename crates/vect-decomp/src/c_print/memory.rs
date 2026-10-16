//! Coherent byte storage for overlapping and addressable frame accesses.
use super::*;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
pub(super) struct Area {
    pub start: i64,
    pub size: u64,
}

impl Area {
    fn name(&self) -> String {
        format!("__vect_frame_{}", slot_c_name(self.start))
    }
}

#[derive(Default)]
pub(super) struct Memory {
    widths: BTreeMap<i64, BTreeSet<u16>>,
    snapshots: BTreeSet<i64>,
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

    pub(super) fn build(&mut self, slots: &BTreeMap<i64, u16>, taken: &BTreeSet<i64>) {
        let mut group: Option<(i64, i128, bool)> = None;
        for (&start, &size) in slots {
            let end = i128::from(start) + i128::from(size);
            let backed = size > 8
                || taken.contains(&start)
                || self.snapshots.contains(&start)
                || self.widths.get(&start).is_some_and(|w| w.len() > 1);
            match &mut group {
                Some((_, last, needed)) if i128::from(start) <= *last => {
                    *needed |= backed || i128::from(start) < *last;
                    *last = (*last).max(end);
                }
                _ => {
                    if let Some((a, b, true)) = group.take() {
                        self.areas.push(Area { start: a, size: (b - i128::from(a)) as u64 });
                    }
                    group = Some((start, end, backed));
                }
            }
        }
        if let Some((a, b, true)) = group {
            self.areas.push(Area { start: a, size: (b - i128::from(a)) as u64 });
        }
    }

    fn at(&self, offset: i64, size: u16) -> Option<(&Area, u64)> {
        let index = self.areas.partition_point(|a| a.start <= offset).checked_sub(1)?;
        let area = &self.areas[index];
        if offset as i128 - area.start as i128 + i128::from(size) > i128::from(area.size) {
            return None;
        }
        Some((area, (i128::from(offset) - i128::from(area.start)) as u64))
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
    p.write("#include <string.h>\n");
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
        } else if let Some(i) = param_index_at(offset, &p.abi, sig)
            && let Some(param) = sig.params.iter().find(|p| p.index == i)
        {
            sizes.insert(param.size);
        }
    }
    for size in sizes.iter().copied().filter(|s| matches!(s, 1 | 2 | 4 | 8)) {
        let ty = int_name(false, size);
        p.write(&format!(
            "#ifndef __VECT_FRAME_ACCESS_{size}\n#define __VECT_FRAME_ACCESS_{size}\n\
             static {ty} __vect_frame_load{size}(const uint8_t *b, uintptr_t o) {{\n    \
             {ty} v; memcpy(&v, b + o, {size}); return v;\n}}\n\
             static void __vect_frame_store{size}(uint8_t *b, uintptr_t o, {ty} v) {{\n    \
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

pub(super) fn declarations(p: &mut Printer) {
    let areas = p.frame.memory.areas.clone();
    for area in areas {
        p.write(&format!("    uint8_t {}[{}];\n", area.name(), area.size));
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
            param_index_at(offset, &p.abi, sig).and_then(|i| {
                sig.params
                    .iter()
                    .find(|p| p.index == i)
                    .map(|p| (p.size.min(slot_size), format!("a{i}")))
            })
        };
        if let Some((size, value)) = initial.filter(|(s, _)| matches!(s, 1 | 2 | 4 | 8))
            && let Some((area, displacement)) = p.frame.memory.at(offset, size)
        {
            let name = area.name();
            p.write(&format!("    __vect_frame_store{size}({name}, {displacement}, {value});\n"));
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
    } else {
        p.write(&format!("__vect_frame_store{size}({name}, {displacement}, "));
        emit_expr(p, high, val);
        p.write(")");
    }
    true
}
