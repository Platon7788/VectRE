//! Which entry values the function reads: φ and slot assemblies count only
//! when their result reaches a real operation (R15, R16).
use super::*;

mod byte_demand;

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

type ByteFlows = FxHashMap<ValueId, Vec<(ValueId, Part)>>;
type PhiArgs<'a> = FxHashMap<ValueId, &'a [(BlockId, ValueId)]>;

struct Demand {
    /// Bit i denotes a demanded byte i.
    bits: Vec<u64>,
    flows: ByteFlows,
}

struct Work {
    bits: Vec<u64>,
    queued: Vec<bool>,
    ready: Vec<ValueId>,
}

impl Work {
    fn new(n: usize) -> Self {
        Self { bits: vec![0; n], queued: vec![false; n], ready: Vec::new() }
    }

    fn add(&mut self, v: ValueId, add: u64) {
        if let Some(bits) = self.bits.get_mut(v.index())
            && *bits | add != *bits
        {
            *bits |= add;
            if !std::mem::replace(&mut self.queued[v.index()], true) {
                self.ready.push(v);
            }
        }
    }

    fn propagate(
        &mut self,
        ssa: &SsaFunc,
        args_of: &PhiArgs<'_>,
        flows: &ByteFlows,
        meter: &mut Meter,
    ) -> Result<(), Exhausted> {
        while let Some(v) = self.ready.pop() {
            self.queued[v.index()] = false;
            let bits = self.bits[v.index()];
            if let Some(args) = args_of.get(&v).copied() {
                meter.spend_ops(1 + args.len() as u64)?;
                for &(_, arg) in args {
                    self.add(arg, bits);
                }
            }
            if let Some(parts) = flows.get(&v) {
                meter.spend_ops(1 + parts.len() as u64)?;
                for &(arg, part) in parts {
                    self.add(arg, part.carry(bits) & whole(value_size(ssa, arg)));
                }
            }
        }
        Ok(())
    }
}

/// Backward byte demands (R16/R19). Existing slot assemblies and phis move
/// only the demanded bytes. Pure arithmetic and real slices do so as well
/// only inside the checked, non-escaping byte-demand graph. Unsupported
/// operations remain eager reads. Every worklist visit adds at least one
/// byte to a value's mask since it was last visited.
fn demanded_bytes(
    ssa: &SsaFunc,
    meter: &mut Meter,
    ignored: &dead_inputs::Ignored,
) -> Result<Demand, Exhausted> {
    let mut work = Work::new(ssa.values.len());
    let carry = Carry::of(ssa);
    let plan = byte_demand::Plan::build(ssa, &carry, meter)?;
    let mut flows = ByteFlows::default();
    let mut args_of = PhiArgs::default();
    let mut extended = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if let Some(out) = op.output
                && let Some(edges) = plan.edges(out)
            {
                flows.insert(
                    out,
                    edges
                        .iter()
                        .filter(|e| !ignored.input(bi, oi, e.operand))
                        .map(|e| (e.input, e.part))
                        .collect(),
                );
                extended.push((bi, oi, out));
            } else if let Some(out) = op.output.filter(|_| carry.transparent(ssa, op)) {
                flows.insert(out, parts(ssa, ignored, bi, oi, op));
            } else {
                eager_inputs(ssa, ignored, (bi, oi), op, &mut work);
            }
        }
        for phi in &b.phis {
            meter.spend_ops(1)?;
            args_of.insert(phi.output, &phi.args);
        }
    }
    work.propagate(ssa, &args_of, &flows, meter)?;

    // No proven explicit demand is not evidence that a read is absent.
    // Preserve the old dependency at such roots. Select all of them before
    // seeding any newly eager inputs, so the result does not depend on order.
    extended.retain(|&(_, _, v)| work.bits[v.index()] == 0);
    for (bi, oi, out) in extended {
        meter.spend_ops(1)?;
        let op = &ssa.blocks[bi].ops[oi];
        if carry.transparent(ssa, op) {
            flows.insert(out, parts(ssa, ignored, bi, oi, op));
        } else {
            flows.remove(&out);
            eager_inputs(ssa, ignored, (bi, oi), op, &mut work);
        }
    }
    work.propagate(ssa, &args_of, &flows, meter)?;
    Ok(Demand { bits: work.bits, flows })
}

fn eager_inputs(
    ssa: &SsaFunc,
    ignored: &dead_inputs::Ignored,
    (bi, oi): (usize, usize),
    op: &SsaOp,
    work: &mut Work,
) {
    // The eagerly observed width of a real slice is its output, not the
    // backing register's size.
    if let Some((arg, bits)) = real_slice(ssa, ignored, bi, oi, op) {
        work.add(arg, bits);
        return;
    }
    for (i, input) in op.inputs.iter().enumerate() {
        if let Operand::Value(v) = *input
            && !ignored.input(bi, oi, i)
        {
            work.add(v, whole(value_size(ssa, v)));
        }
    }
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
    /// Copy and bytewise operators need the same bytes of each input.
    Same,
    /// Modular arithmetic may propagate carry from any lower byte.
    Prefix,
    /// Any demand into a sign extension also needs its source sign byte.
    Sign(u16),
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
            Part::Same => m,
            Part::Prefix => whole((u64::BITS - m.leading_zeros()) as u16),
            Part::Sign(width) => {
                let low = whole(width);
                let sign = if m & !low == 0 { 0 } else { low ^ whole(width - 1) };
                (m & low) | sign
            }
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
    let Demand { bits, flows } = demanded_bytes(ssa, meter, &ignored)?;
    let mut used = ImageHashSet::default();
    // Through φs and assemblies an entry value is read when a real op
    // demands a byte of it that names the register.
    let mut through = vec![0u64; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            let m = bits.get(phi.output.index()).copied().unwrap_or(0);
            for &(_, v) in &phi.args {
                if let Some(t) = through.get_mut(v.index()) {
                    *t |= m;
                }
            }
        }
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some(out) = op.output
                && let Some(parts) = flows.get(&out)
            {
                let m = bits[out.index()];
                for &(x, part) in parts {
                    if let Some(t) = through.get_mut(x.index()) {
                        *t |= part.carry(m);
                    }
                }
            } else if let Some((x, read)) = real_slice(ssa, &ignored, bi, oi, op)
                && let Some(t) = through.get_mut(x.index())
            {
                *t |= read;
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
                if op.code == OpCode::SubPiece || op.output.is_some_and(|o| flows.contains_key(&o))
                {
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
