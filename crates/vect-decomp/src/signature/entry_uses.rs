//! Which entry values the function reads: φ and slot assemblies count only
//! when their result reaches a real operation (R15, R16).
use super::*;

/// По индексу значения: слот, чьё это входное значение.
pub(super) fn entry_slots(ssa: &SsaFunc) -> Vec<Option<Varnode>> {
    ssa.values
        .iter()
        .map(|d| match (d.origin, d.location) {
            (Origin::Entry, Location::Slot(slot)) => Some(slot),
            _ => None,
        })
        .collect()
}

/// Ширина слота общего регистра в обоих режимах. В 32-битном режиме
/// называемы только младшие `abi.ptr` его байт: восьмибайтовое имя есть
/// лишь у `R`-регистров, а их не декодировать в 32 битах.
pub(super) const GP_SLOT: u16 = 8;

/// Читает ли операция байты слота **выше** ширины регистра (R15, задача 5b).
///
/// Построитель держит общий регистр в восьмибайтовом слоте и в 32-битном
/// режиме тоже, а 32-битному имени даёт ширину четыре; поэтому
/// `Builder::write_operand`, записывая `ecx`, обязан достроить слот целиком
/// — `SubPiece(старое, 4)` для старшей половины и `Piece`. Это не чтение
/// регистра, а бухгалтерия ширины слота, и на x86-корпусе она была
/// единственным «чтением» входных `ecx`/`edx` у 14 функций из 19.
///
/// Правило точное, а не эвристическое: назвать байты `[ptr, 8)` в 32-битном
/// режиме нечем. На 64 битах оно молчит — в восьмибайтовом слоте смещения
/// `>= 8` не бывает; слоты шире восьми (xmm) не трогаются вовсе: у них
/// называема вся ширина.
/// Слот, в котором живёт значение; `None` у временных (`Location::Scratch`).
pub(super) fn slot_of(ssa: &SsaFunc, v: ValueId) -> Option<Varnode> {
    match ssa.values.get(v.index())?.location {
        Location::Slot(s) => Some(s),
        _ => None,
    }
}

pub(super) fn reads_above_the_register(abi: &Abi, slot: Varnode, op: &SsaOp, input: usize) -> bool {
    if op.code != OpCode::SubPiece || input != 0 || slot.size != GP_SLOT {
        return false;
    }
    matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(abi.ptr))
}

/// Bytes of each value whose content reaches a real operation (R16, R19,
/// задача 5b), as a mask (bit `i` — byte `i`; slots wider than 64 bytes do
/// not occur).
///
/// Demand flows **backwards from real operations**: every input of a non-φ,
/// non-assembly op is demanded whole; a φ hands its demand to every argument
/// (φ here are not made by reads — the builder snapshots every slot of every
/// block, so a φ appears at joins where nobody needs the register); an
/// assembly ([`assembles_slot`]) hands each input exactly the bytes it supplies —
/// `SubPiece(x, k)` shifts the demand up by `k`, `Piece(hi, lo)` splits it at
/// `lo`'s width. A loop rewriting `dl` (`mov dl, [m]; and dl, 0FCh`) joins
/// whole register versions in φs; read through them only `dl` is demanded,
/// and `edx`'s upper bytes — up to its entry value — are not (a false
/// `fastcall` before this).
///
/// Worklist: a value is revisited only when its mask grows, at most once per
/// byte.
pub(super) fn demanded_bytes(
    ssa: &SsaFunc,
    meter: &mut Meter,
    ignored: &dead_inputs::Ignored,
) -> Result<Vec<u64>, Exhausted> {
    let mut demand = vec![0u64; ssa.values.len()];
    let mut work: Vec<ValueId> = Vec::new();
    let add = |v: ValueId, m: u64, demand: &mut Vec<u64>, work: &mut Vec<ValueId>| {
        if let Some(d) = demand.get_mut(v.index())
            && *d | m != *d
        {
            *d |= m;
            work.push(v);
        }
    };
    let carry = Carry::of(ssa);
    // Each bookkeeping op's inputs, by its output, with how its bytes map.
    let mut assembled: FxHashMap<ValueId, Vec<(ValueId, Part)>> = FxHashMap::default();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if let Some(out) = op.output.filter(|_| carry.transparent(ssa, op)) {
                assembled.insert(out, parts(ssa, ignored, bi, oi, op));
                continue;
            }
            // A real slice reads exactly its bytes of the source.
            if let Some((x, read)) = real_slice(ssa, ignored, bi, oi, op) {
                add(x, read, &mut demand, &mut work);
                continue;
            }
            for (i, input) in op.inputs.iter().enumerate() {
                if ignored.input(bi, oi, i) {
                    continue;
                }
                let Operand::Value(v) = *input else { continue };
                add(v, whole(value_size(ssa, v)), &mut demand, &mut work);
            }
        }
    }
    let mut args_of: FxHashMap<ValueId, &[(BlockId, ValueId)]> = FxHashMap::default();
    for b in &ssa.blocks {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            args_of.insert(phi.output, &phi.args);
        }
    }
    // Перенос: своей платы не берёт — значение возвращается в список только
    // с выросшей маской, не больше раза на байт, а появление значений уже
    // оплачено обходами выше.
    while let Some(v) = work.pop() {
        let m = demand[v.index()];
        if let Some(args) = args_of.get(&v).copied() {
            for &(_, a) in args {
                add(a, m, &mut demand, &mut work);
            }
        }
        if let Some(parts) = assembled.get(&v) {
            for &(a, part) in parts {
                let into = part.carry(m) & whole(value_size(ssa, a));
                if into != 0 {
                    add(a, into, &mut demand, &mut work);
                }
            }
        }
    }
    Ok(demand)
}

/// An assembly's value inputs and how their bytes sit in its output.
fn parts(
    ssa: &SsaFunc,
    ignored: &dead_inputs::Ignored,
    bi: usize,
    oi: usize,
    op: &SsaOp,
) -> Vec<(ValueId, Part)> {
    match (op.code, op.inputs.as_slice()) {
        (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value, .. }])
            if !ignored.input(bi, oi, 0) =>
        {
            vec![(*x, Part::Slice(*value))]
        }
        (OpCode::Piece, [hi, Operand::Value(lo)]) => {
            let lo_w = u64::from(value_size(ssa, *lo));
            let mut parts = Vec::new();
            if !ignored.input(bi, oi, 1) {
                parts.push((*lo, Part::Low(lo_w)));
            }
            if let Operand::Value(hi) = hi
                && !ignored.input(bi, oi, 0)
            {
                parts.push((*hi, Part::High(lo_w)));
            }
            parts
        }
        _ => Vec::new(),
    }
}

/// How an assembly input's bytes sit in the output.
#[derive(Clone, Copy)]
enum Part {
    /// `SubPiece(x, k)`: output byte `i` is `x`'s byte `i + k`.
    Slice(u64),
    /// `Piece(_, lo)`: `lo` (this many bytes) is the output's low bytes.
    Low(u64),
    /// `Piece(hi, _)`: `hi` starts above this many low bytes.
    High(u64),
}

impl Part {
    /// The input's bytes demanded when the output's bytes `m` are.
    fn carry(self, m: u64) -> u64 {
        let shift = |k: u64| u32::try_from(k).unwrap_or(u32::MAX);
        match self {
            Part::Slice(k) => m.checked_shl(shift(k)).unwrap_or(0),
            Part::Low(w) => m & whole(u16::try_from(w).unwrap_or(u16::MAX)),
            Part::High(w) => m.checked_shr(shift(w)).unwrap_or(0),
        }
    }
}

fn value_size(ssa: &SsaFunc, v: ValueId) -> u16 {
    ssa.values.get(v.index()).map_or(0, |d| d.size)
}

/// Mask of all `size` bytes.
fn whole(size: u16) -> u64 {
    if size >= 64 { u64::MAX } else { (1u64 << size) - 1 }
}

/// Bytes of slot `slot` that name the register: in 32-bit mode only the low
/// `abi.ptr` bytes of an eight-byte general register slot (R15); otherwise
/// all of them.
fn named_bytes(abi: &Abi, slot: Varnode) -> u64 {
    if slot.size == GP_SLOT { whole(abi.ptr) } else { whole(slot.size) }
}

/// The builder's slot bookkeeping, which moves bytes and reads nothing by
/// itself: a `Piece` assembling a register slot version and a `SubPiece`
/// whose every use is the untouched upper edge of such a `Piece`
/// (`rcx#1 = Piece(SubPiece(rcx#0, 1), cl)` for `mov cl, x`). Its inputs are
/// read only for the bytes a real operation demands of its output
/// ([`demanded_bytes`]). Any other slice is a real read of its own bytes
/// (`mov eax, ecx`: `SubPiece(rcx#0, 0)` reads bytes 0..4).
struct Carry {
    /// By value index: every use keeps the value where it was in the slot —
    /// input 0 (`hi`) of a slot-assembling `Piece`, or input 1 of the inner
    /// `Piece` of a write to `ah`.
    edge_only: Vec<bool>,
    /// By value index: every use is input 1 (`lo`) of a slot-assembling
    /// `Piece`: a write to `ah` is `Piece(upper, Piece(ah, al))`.
    low_only: Vec<bool>,
}

impl Carry {
    fn of(ssa: &SsaFunc) -> Carry {
        let mut carry = Carry {
            edge_only: vec![true; ssa.values.len()],
            low_only: vec![true; ssa.values.len()],
        };
        let ops = || ssa.blocks.iter().flat_map(|b| &b.ops);
        for &(_, a) in ssa.blocks.iter().flat_map(|b| &b.phis).flat_map(|phi| &phi.args) {
            carry.edge_only[a.index()] = false;
            carry.low_only[a.index()] = false;
        }
        for op in ops() {
            let slot_piece = assembles_slot(ssa, op);
            for (i, input) in op.inputs.iter().enumerate() {
                if let Operand::Value(v) = input {
                    carry.low_only[v.index()] &= slot_piece && i == 1;
                }
            }
        }
        for op in ops() {
            let kept = match (assembles_slot(ssa, op), carry.transparent_piece(ssa, op)) {
                (true, _) => Some(0),
                (false, true) => Some(1),
                (false, false) => None,
            };
            for (i, input) in op.inputs.iter().enumerate() {
                if let Operand::Value(v) = input {
                    carry.edge_only[v.index()] &= kept == Some(i);
                }
            }
        }
        carry
    }

    fn transparent_piece(&self, ssa: &SsaFunc, op: &SsaOp) -> bool {
        op.code == OpCode::Piece
            && (assembles_slot(ssa, op) || op.output.is_some_and(|o| self.low_only[o.index()]))
    }

    fn transparent(&self, ssa: &SsaFunc, op: &SsaOp) -> bool {
        self.transparent_piece(ssa, op)
            || (op.code == OpCode::SubPiece && op.output.is_some_and(|o| self.edge_only[o.index()]))
    }
}

/// `Piece` whose output is a register slot version.
fn assembles_slot(ssa: &SsaFunc, op: &SsaOp) -> bool {
    op.code == OpCode::Piece
        && op.output.is_some_and(|o| {
            matches!(ssa.values.get(o.index()).map(|d| d.location),
                Some(Location::Slot(s)) if s.space == vect_ir::Space::Register)
        })
}

/// A `SubPiece` that is no bookkeeping: its source and the source bytes it
/// reads.
fn real_slice(
    ssa: &SsaFunc,
    ignored: &dead_inputs::Ignored,
    bi: usize,
    oi: usize,
    op: &SsaOp,
) -> Option<(ValueId, u64)> {
    let (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value, .. }], Some(out)) =
        (op.code, op.inputs.as_slice(), op.output)
    else {
        return None;
    };
    if ignored.input(bi, oi, 0) {
        return Some((*x, 0));
    }
    let read = Part::Slice(*value).carry(whole(value_size(ssa, out))) & whole(value_size(ssa, *x));
    Some((*x, read))
}

/// Слоты, чьё входное значение читают: `entry_used` для всех сразу.
pub(super) fn entry_uses(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    entry_slot: &[Option<Varnode>],
    va: Option<i64>,
    out_args: crate::frame_dead::OutArgs<'_>,
    meter: &mut Meter,
) -> Result<ImageHashSet<Varnode>, Exhausted> {
    let ignored = dead_inputs::collect(ssa, frame, abi, out_args, meter)?;
    let demand = demanded_bytes(ssa, meter, &ignored)?;
    let carry = Carry::of(ssa);
    let mut used = ImageHashSet::default();
    // Through φs and assemblies an entry value is read when a real op
    // demands a byte of it that names the register.
    let mut through = vec![0u64; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            let m = demand.get(phi.output.index()).copied().unwrap_or(0);
            for &(_, v) in &phi.args {
                if let Some(t) = through.get_mut(v.index()) {
                    *t |= m;
                }
            }
        }
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some((x, read)) = real_slice(ssa, &ignored, bi, oi, op)
                && !carry.transparent(ssa, op)
            {
                if let Some(t) = through.get_mut(x.index()) {
                    *t |= read;
                }
                continue;
            }
            let Some(out) = op.output.filter(|_| carry.transparent(ssa, op)) else { continue };
            let m = demand.get(out.index()).copied().unwrap_or(0);
            for (x, part) in parts(ssa, &ignored, bi, oi, op) {
                if let Some(t) = through.get_mut(x.index()) {
                    *t |= part.carry(m);
                }
            }
        }
    }
    for (v, slot) in entry_slot.iter().enumerate() {
        if let Some(slot) = slot
            && through.get(v).copied().unwrap_or(0) & named_bytes(abi, *slot) != 0
        {
            used.insert(*slot);
        }
    }
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            for (i, input) in op.inputs.iter().enumerate() {
                if ignored.input(bi, oi, i) {
                    continue;
                }
                let Operand::Value(v) = *input else { continue };
                let Some(Some(slot)) = entry_slot.get(v.index()) else { continue };
                // Slices and bookkeeping are counted above, by bytes.
                if op.code == OpCode::SubPiece || carry.transparent(ssa, op) {
                    continue;
                }
                // Пролог, сохраняющий callee-saved регистр, параметра не
                // читает: `Store` входного значения в свой слот `Saved`.
                if op.code == OpCode::Store && i == 1 && saves(frame, op, *slot) {
                    continue;
                }
                // A spill into the variadic part of the home area ([`varargs`]).
                if op.code == OpCode::Store && i == 1 && spills_variadic(frame, op, va) {
                    continue;
                }
                // Байты слота выше ширины регистра — не регистр (R15).
                if reads_above_the_register(abi, *slot, op, i) {
                    continue;
                }
                used.insert(*slot);
            }
        }
    }
    Ok(used)
}

/// Кладёт ли `op` входное значение `reg` в слот кадра рода `Saved { reg }`.
pub(super) fn saves(frame: &Frame, op: &SsaOp, reg: Varnode) -> bool {
    let Some(Operand::Value(addr)) = op.inputs.first().copied() else { return false };
    let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else { return false };
    slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg })
}

/// `op` stores into a home slot at or above the `va_start` floor.
pub(super) fn spills_variadic(frame: &Frame, op: &SsaOp, va: Option<i64>) -> bool {
    let (Some(floor), Some(Operand::Value(addr))) = (va, op.inputs.first().copied()) else {
        return false;
    };
    matches!(frame.rel.get(addr.index()), Some(&Rel::Known(k)) if (floor..40).contains(&k))
}

/// Слот кадра, в который попадает смещение `k`.
pub(super) fn slot_at(frame: &Frame, k: i64) -> Option<&Slot> {
    frame.slots.iter().find(|s| s.offset <= k && k < s.offset + i64::from(s.size))
}
