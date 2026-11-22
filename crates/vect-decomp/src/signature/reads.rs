//! Which values an operation reads: the low (architectural) bytes of a
//! register slot, not the bytes a narrower write keeps
//! ([`low_bytes_read`]), and the reads the call results take
//! ([`value_read`]).

use super::*;
use vect_lift::x86::scalar_fp::scalar_fp;

/// Потребители значения: (операция, слот её выхода); φ — `None`.
type Consumers = SmallVec<[Option<(OpCode, Location)>; 2]>;

/// Читает ли операция **значение** (сама или через φ, чей результат
/// читают), а не пересобирает слот того же регистра. x86-регистр живёт в
/// восьмибайтном слоте: новая запись `edx` — `Piece(SubPiece(старый, 4),
/// новое)`, запись `dl` — `Piece(SubPiece(старый, 1), новое)`. Это
/// сохранение прежних байт, а не чтение: компилятор пишет `dl`, не глядя на
/// остальное. Чтением не считаются `SubPiece` старших байт (`≥ ptr`, их у
/// регистра нет) и `SubPiece`, чей результат идёт только в `Piece` того же
/// слота.
pub(super) fn low_bytes_read(ssa: &SsaFunc, ptr: u16) -> Vec<bool> {
    low_reads(ssa, ptr).read
}

/// Which values an operation reads ([`low_bytes_read`]), and which of them
/// something reads beyond the low byte.
pub(super) struct LowReads {
    /// [`low_bytes_read`].
    pub(super) read: Vec<bool>,
    /// Some read takes more than the low byte: an operation other than a
    /// low one-byte `SubPiece` (`test al, al`, `movzx ecx, al`, `mov [m],
    /// al` read a byte; `test eax, eax` four), or a φ that is read (what
    /// its reader takes is not followed).
    pub(super) wide: Vec<bool>,
}

/// [`low_bytes_read`] together with [`LowReads::wide`].
pub(super) fn low_reads(ssa: &SsaFunc, ptr: u16) -> LowReads {
    let n = ssa.values.len();
    let mut consumers: Vec<Consumers> = vec![SmallVec::new(); n];
    // A scalar SSE operation that ignores its destination lane (`cvtsi2sd`,
    // `sqrtsd`, `cvtss2sd`, `cvtsd2ss`) names it as an input only because
    // the upper lanes survive; its value is not read (as `c_print::fp::
    // normalize`), nor is the low lane cut out of the register only for it.
    // Counted, the `cvtsi2sd xmm0, ..` of `luaV_execute` (x64-Od) read the
    // loop-head `xmm0` φ, and every call there "read" a `double` from
    // `luaD_call`, `luaC_step`, ...
    let ignores_dest = |op: &SsaOp| {
        matches!(op.code, OpCode::Intrinsic(id)
            if op.inputs.len() == 2 && scalar_fp(id).is_some_and(|f| !f.reads_dest()))
    };
    // Per value: (uses, uses as an ignored destination lane).
    let mut dest_uses: Vec<(u32, u32)> = vec![(0, 0); n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        let ignored = ignores_dest(op);
        for (i, input) in op.inputs.iter().enumerate() {
            if let Operand::Value(id) = *input
                && let Some(u) = dest_uses.get_mut(id.index())
            {
                u.0 += 1;
                u.1 += u32::from(ignored && i == 0);
            }
        }
    }
    for phi in ssa.blocks.iter().flat_map(|b| &b.phis) {
        for &(_, arg) in &phi.args {
            if let Some(u) = dest_uses.get_mut(arg.index()) {
                u.0 += 1;
            }
        }
    }
    let dest_only =
        |v: ValueId| dest_uses.get(v.index()).is_some_and(|&(all, d)| all > 0 && all == d);
    for block in &ssa.blocks {
        for phi in &block.phis {
            for &(_, arg) in &phi.args {
                if let Some(c) = consumers.get_mut(arg.index()) {
                    c.push(None);
                }
            }
        }
        for op in &block.ops {
            let out = op.output.map(|o| ssa.values[o.index()].location);
            for input in &op.inputs {
                if let Operand::Value(id) = *input
                    && let Some(c) = consumers.get_mut(id.index())
                {
                    c.push(Some((op.code, out.unwrap_or(Location::Scratch))));
                }
            }
        }
    }
    // Outputs of scratch `Piece`s: value -> the `Piece`s consuming it, with
    // their outputs, so a rebuilt slot can be followed through a narrower
    // assembly (`lahf` writes `ah`: `Piece(ah, SubPiece(eax, 0):1)` makes
    // `ax`, and that goes into the slot's `Piece`).
    let mut piece_outs: Vec<SmallVec<[ValueId; 1]>> = vec![SmallVec::new(); n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if op.code == OpCode::Piece
            && let Some(out) = op.output
        {
            for input in &op.inputs {
                if let Operand::Value(id) = *input {
                    piece_outs[id.index()].push(out);
                }
            }
        }
    }
    // Whether every use of `v` is a `Piece` assembling the slot `slot`,
    // directly or through scratch `Piece`s (at most a few levels deep).
    let into_slot = |v: ValueId, slot: Location| -> bool {
        let mut work = vec![(v, 0u8)];
        while let Some((x, depth)) = work.pop() {
            let uses = &consumers[x.index()];
            if uses.is_empty() || depth > 3 {
                return false;
            }
            for u in uses {
                match u {
                    Some((OpCode::Piece, loc)) if *loc == slot => {}
                    Some((OpCode::Piece, Location::Scratch)) => {}
                    _ => return false,
                }
            }
            for &out in &piece_outs[x.index()] {
                if ssa.values[out.index()].location == Location::Scratch {
                    work.push((out, depth + 1));
                }
            }
        }
        true
    };
    let preserves = |op: &SsaOp| -> bool {
        if op.code != OpCode::SubPiece {
            return false;
        }
        let Some(Operand::Value(src)) = op.inputs.first() else { return false };
        let Some(Operand::Const { value, .. }) = op.inputs.get(1) else { return false };
        if *value >= u64::from(ptr) {
            return true;
        }
        let slot = ssa.values[src.index()].location;
        let Some(out) = op.output else { return false };
        into_slot(out, slot) || dest_only(out)
    };
    let mut read = vec![false; n];
    let mut wide = vec![false; n];
    let mut work: Vec<ValueId> = Vec::new();
    let byte = |op: &SsaOp| {
        op.code == OpCode::SubPiece
            && matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. }))
            && op.output.is_some_and(|o| ssa.values[o.index()].size == 1)
    };
    for block in &ssa.blocks {
        for op in &block.ops {
            if preserves(op) {
                continue;
            }
            let skip = usize::from(ignores_dest(op));
            let narrow = byte(op);
            for input in op.inputs.iter().skip(skip) {
                if let Operand::Value(id) = *input
                    && let Some(r) = read.get_mut(id.index())
                {
                    wide[id.index()] |= !narrow;
                    if !*r {
                        *r = true;
                        work.push(id);
                    }
                }
            }
        }
    }
    let phis: ImageHashMap<ValueId, &[(BlockId, ValueId)]> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.phis)
        .map(|phi| (phi.output, phi.args.as_slice()))
        .collect();
    while let Some(v) = work.pop() {
        for &(_, arg) in phis.get(&v).copied().unwrap_or_default() {
            if let Some(r) = read.get_mut(arg.index()) {
                wide[arg.index()] = true;
                if !*r {
                    *r = true;
                    work.push(arg);
                }
            }
        }
    }
    LowReads { read, wide }
}

/// Читает ли значение операция — сама или через цепочку φ, чей результат
/// читает операция; для всех значений одним обходом, при первом вопросе к
/// `ctx`.
///
/// Вещественный φ, который никто не читает, — не чтение: волатильный
/// `xmm0` после вызова сливается на стыке с `xmm0` другого пути, и φ без
/// читателя иначе делал вызывающего «потребителем» вещественного
/// результата (`lua_pushnil` в `luaB_getmetatable` x64-Od — возврат `void`
/// выходил `double`).
///
/// φ слота `ret_int` (`rax`) — чтение и без читателя: так стык путей
/// `return f(x)` и `return y` у `Return` отдаёт результат вызова дальше
/// (`luaL_addlstring` с `memcpy` в хвосте). Без этого вызываемый выходил
/// `void`, а модель C читала у `Return` регистр, испорченный вызовом
/// (out_of_ssa_gate: 13 → 200 расхождений).
/// Whether the caller reads value `v` (an op input, or through a φ of the
/// integer return slot).
pub(crate) fn value_read(ctx: &SiteCtx, ssa: &SsaFunc, ret_int: Varnode, v: ValueId) -> bool {
    read_by_op(ctx, ssa, ret_int).get(v.index()).copied().unwrap_or(false)
}

fn read_by_op<'a>(ctx: &'a SiteCtx, ssa: &SsaFunc, ret_int: Varnode) -> &'a [bool] {
    ctx.read.get_or_init(|| {
        let mut read = vec![false; ssa.values.len()];
        let mut work: Vec<ValueId> = Vec::new();
        for block in &ssa.blocks {
            for phi in &block.phis {
                let id = phi.output;
                if ssa.values[id.index()].location == Location::Slot(ret_int)
                    && let Some(r) = read.get_mut(id.index())
                    && !*r
                {
                    *r = true;
                    work.push(id);
                }
            }
            for op in &block.ops {
                for input in &op.inputs {
                    if let Operand::Value(id) = *input
                        && let Some(r) = read.get_mut(id.index())
                        && !*r
                    {
                        *r = true;
                        work.push(id);
                    }
                }
            }
        }
        let phis: ImageHashMap<ValueId, &[(BlockId, ValueId)]> = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.phis)
            .map(|phi| (phi.output, phi.args.as_slice()))
            .collect();
        while let Some(v) = work.pop() {
            for &(_, arg) in phis.get(&v).copied().unwrap_or_default() {
                if let Some(r) = read.get_mut(arg.index())
                    && !*r
                {
                    *r = true;
                    work.push(arg);
                }
            }
        }
        read
    })
}
