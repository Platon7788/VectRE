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
    low_reads(ssa, ptr, None, &[], &[]).read
}

/// How much of a value its readers are seen to take ([`LowReads::span`]),
/// by the order of evidence: one reader seen to take all of it decides,
/// one whose take nobody sees leaves it open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Span {
    /// Every reader seen takes the low dword alone (or reads nothing of
    /// the width: a shift count, an operation absorbing it).
    Low,
    /// Some reader's take is not seen: the value (or one it is handed on
    /// to) is live where SSA shows no consumer — the next call's argument
    /// register (an SSA call takes no register input), through a φ or a
    /// slot rebuild, `rax` or an argument register at a tail — is consumed
    /// by nobody (a dead copy), or by an operation not modelled
    /// ([`super::takes::spans`]). No proof of any width. Handed to the
    /// caller's own exit is apart ([`LowReads::handed`]): the caller's
    /// callers take it, and a walk up them decides.
    Open,
    /// Some reader takes more than the low dword: `add rsi, rax`, an
    /// address, a store of all of `rax`, the caller's own 64-bit result.
    Full,
}

/// Which values an operation reads ([`low_bytes_read`]), and which of them
/// something reads beyond the low byte or beyond the low dword.
pub(super) struct LowReads {
    /// [`low_bytes_read`].
    pub(super) read: Vec<bool>,
    /// Some read takes more than the low byte: an operation other than a
    /// low one-byte `SubPiece` (`test al, al`, `movzx ecx, al`, `mov [m],
    /// al` read a byte; `test eax, eax` four), or a φ that is read (what
    /// its reader takes is not followed).
    pub(super) wide: Vec<bool>,
    /// What the reads take beyond the low four bytes
    /// ([`super::takes::spans`]: x64 `add rsi, rax`, `test rax, rax`, an
    /// address, `add rax, 8; ret` all of it; `test eax, eax`, `mov ecx,
    /// eax`, `lea ecx, [rax+1]` and `test ah, 1` at most four; `mov r8, rax`
    /// for a call — nothing seen), the caller's own exit aside.
    /// Empty without the integer return slot (x86).
    pub(super) span: Vec<Span>,
    /// Bytes of the value past the low dword reach the caller's own exit
    /// ([`super::takes::Takes::handed`]). Empty as [`Self::span`].
    pub(super) handed: Vec<bool>,
}

/// An operation whose result does not depend on its value operand: `or r,
/// -1` (MSVC's short form of `mov r, -1`), `and r, 0`. It writes the
/// register and reads nothing: counted as a read, `call lua_xmove; or eax,
/// -1; ret` read the `void` callee's `eax` (`Int:1 Confirmed`), and `call
/// luaF_getlocalname; ..; or edx, -1` its `edx` (`Int:8 Confirmed` for a
/// pointer).
fn absorbs(ssa: &SsaFunc, op: &SsaOp) -> bool {
    let (Some(out), [a, b]) = (op.output, op.inputs.as_slice()) else { return false };
    let c = match (a, b) {
        (Operand::Const { value, .. }, Operand::Value(_))
        | (Operand::Value(_), Operand::Const { value, .. }) => *value,
        _ => return false,
    };
    let size = ssa.values[out.index()].size;
    let mask = if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 };
    match op.code {
        OpCode::IntOr => c & mask == mask,
        OpCode::IntAnd | OpCode::IntMult => c & mask == 0,
        _ => false,
    }
}

/// [`low_bytes_read`] together with [`LowReads::wide`] and, where `ret` names
/// the integer return slot, [`LowReads::span`] with the caller's own result
/// at its `Return`s as a reader (without it the operations alone), the
/// values live where SSA shows no consumer (`hidden`,
/// [`super::takes::hidden`]) read by nobody seen, and those at the
/// caller's own exits (`exits`, [`super::takes::exits`]) handed on.
pub(super) fn low_reads(
    ssa: &SsaFunc,
    ptr: u16,
    ret: Option<Varnode>,
    hidden: &[ValueId],
    exits: &[ValueId],
) -> LowReads {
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
    // Per value: (uses, uses as an ignored destination lane, uses by an
    // operation that absorbs it: [`absorbs`]).
    let mut dest_uses: Vec<(u32, u32, u32)> = vec![(0, 0, 0); n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        let ignored = ignores_dest(op);
        let absorbed = absorbs(ssa, op);
        for (i, input) in op.inputs.iter().enumerate() {
            if let Operand::Value(id) = *input
                && let Some(u) = dest_uses.get_mut(id.index())
            {
                u.0 += 1;
                u.1 += u32::from(ignored && i == 0);
                u.2 += u32::from(absorbed);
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
        |v: ValueId| dest_uses.get(v.index()).is_some_and(|&(all, d, _)| all > 0 && all == d);
    // The low word cut out only for an operation absorbing it (`or eax, -1`).
    let absorbed_only =
        |v: ValueId| dest_uses.get(v.index()).is_some_and(|&(all, _, a)| all > 0 && all == a);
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
        into_slot(out, slot) || dest_only(out) || absorbed_only(out)
    };
    let mut read = vec![false; n];
    let mut wide = vec![false; n];
    let mut work: Vec<ValueId> = Vec::new();
    // A low `SubPiece` of at most `max` bytes.
    let low_cut = |op: &SsaOp, max: u16| {
        op.code == OpCode::SubPiece
            && matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. }))
            && op.output.is_some_and(|o| ssa.values[o.index()].size <= max)
    };
    for block in &ssa.blocks {
        for op in &block.ops {
            if preserves(op) || absorbs(ssa, op) {
                continue;
            }
            let skip = usize::from(ignores_dest(op));
            let narrow = low_cut(op, 1);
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
    // The take of every value only where it is asked (x64, `ret` named):
    // an x86 slot's upper half is no register's, and following it through
    // every rebuild of a long block costs a pass per rebuild.
    let takes = ret.map(|r| {
        let returned = returned_ops(ssa, &phis, r);
        let absorbs = |op: &SsaOp| absorbs(ssa, op);
        super::takes::spans(ssa, &phis, absorbs, ignores_dest, &returned, hidden, exits)
    });
    let (span, handed) = takes.map_or((Vec::new(), Vec::new()), |t| (t.span, t.handed));
    LowReads { read, wide, span, handed }
}

/// The operations' values of slot `ret` reaching the function's `Return`s,
/// behind φs: the caller's own result, computed as wide as the operation is
/// (`add rax, 8; ret` returns all of `rax`). A call's result or the entry
/// value there is handed on, not computed: what it is, the caller's own
/// readers decide — and so is a slot rebuild (`Piece`: `setne al; ret`
/// computes the low byte, the bytes above it are the old `rax`'s), and a
/// copy (`mov rbx, rax; call h; mov rax, rbx; ret` hands the first call's
/// `rax` on): what it copies is followed instead.
fn returned_ops(
    ssa: &SsaFunc,
    phis: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    ret: Varnode,
) -> Vec<ValueId> {
    let (calls, entries) = (ssa.call_results(), entry_values(ssa));
    let mut work: Vec<ValueId> = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if op.code == OpCode::Return {
                work.extend(reaching(ssa, &calls, &entries, bi, oi, ret));
            }
        }
    }
    let rebuilds: ImageHashSet<ValueId> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::Piece)
        .filter_map(|op| op.output)
        .collect();
    let copies: ImageHashMap<ValueId, Option<ValueId>> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::Copy)
        .filter_map(|op| {
            let from = match op.inputs.first() {
                Some(&Operand::Value(x)) => Some(x),
                _ => None,
            };
            op.output.map(|o| (o, from))
        })
        .collect();
    let (mut out, mut seen) = (Vec::new(), ImageHashSet::default());
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        match ssa.values[v.index()].origin {
            Origin::Phi => {
                work.extend(phis.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
            }
            Origin::Op if copies.contains_key(&v) => work.extend(copies[&v]),
            Origin::Op if !rebuilds.contains(&v) => out.push(v),
            Origin::Op | Origin::Call { .. } | Origin::Entry => {}
        }
    }
    out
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
