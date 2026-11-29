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
    low_reads(ssa, ptr, None).read
}

/// How much of a value its readers are seen to take ([`LowReads::span`]),
/// by the order of evidence: one reader seen to take all of it decides,
/// one whose take nobody sees leaves it open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Span {
    /// Every reader seen takes the low dword alone (or reads nothing of
    /// the width: a shift count, an operation absorbing it).
    Low,
    /// Some reader hands it to a value no operation consumes — the next
    /// call's argument register (an SSA call takes no register input), a
    /// dead copy, the caller's own exit through a φ or as a call's result:
    /// what takes it is not seen.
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
    /// What the reads take beyond the low four bytes ([`full_reads`]: x64
    /// `add rsi, rax`, `test rax, rax`, an address, `add rax, 8; ret` all of
    /// it; `test eax, eax`, `mov ecx, eax`, `lea ecx, [rax+1]` and `test ah,
    /// 1` at most four; `mov r8, rax` for a call — nothing seen).
    pub(super) span: Vec<Span>,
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
/// at its `Return`s as a reader (without it the operations alone).
pub(super) fn low_reads(ssa: &SsaFunc, ptr: u16, ret: Option<Varnode>) -> LowReads {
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
    let skip = |op: &SsaOp| preserves(op) || absorbs(ssa, op);
    // A cut lying in the low dword: `mov ecx, eax`, `test al, 1`, and on x64
    // `test ah, 1` / `movzx ecx, ah` (`SubPiece(rax, 1):1`, bits 8..15) —
    // counted beyond it, a reader of `ah` confirmed an `int` eight bytes.
    let in_dword = |op: &SsaOp| {
        op.code == OpCode::SubPiece
            && matches!(op.inputs.get(1), Some(&Operand::Const { value, .. })
                if op.output.is_some_and(|o| value + u64::from(ssa.values[o.index()].size) <= 4))
    };
    let returned = ret.map_or_else(Vec::new, |r| returned_ops(ssa, &phis, r));
    let span = full_reads(ssa, &phis, skip, in_dword, ignores_dest, &returned);
    LowReads { read, wide, span }
}

/// The operations' values of slot `ret` reaching the function's `Return`s,
/// behind φs: the caller's own result, computed as wide as the operation is
/// (`add rax, 8; ret` returns all of `rax`). A call's result or the entry
/// value there is handed on, not computed: what it is, the caller's own
/// readers decide.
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
    let (mut out, mut seen) = (Vec::new(), ImageHashSet::default());
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        match ssa.values[v.index()].origin {
            Origin::Phi => {
                work.extend(phis.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
            }
            Origin::Op => out.push(v),
            Origin::Call { .. } | Origin::Entry => {}
        }
    }
    out
}

/// [`LowReads::span`]: an operation reading a value beyond its low dword —
/// any but a cut lying in the low dword (`dword`: `test eax, eax`, `mov
/// ecx, eax`, `test ah, 1`), the instruction's own width: `add rsi, rax`, a
/// store or an address of all of `rax` — and a value the caller returns
/// (`returned`: `add rax, 8; ret`) take all of it ([`Span::Full`]). An
/// address computed in 64 bits only for a 32-bit result is no such read:
/// `lea ecx, [rax+1]` is `SubPiece(IntAdd(rax, 1), 0):4`, `lea ebp,
/// [rdi+rax]` the same behind `IntMult(rax, 1)` — operations whose low four
/// bytes depend on their inputs' alone (a copy, `add`, `sub`, `imul`, the
/// bitwise ones, `shl`) hand on what their own value's readers take, and so
/// does a φ (`lea rbx, [rax+1]` into a φ read by `mov [rsi], ebx` is four
/// bytes, as `rax` into it is). A value nothing takes is read by nobody
/// seen ([`Span::Open`]): `mov r8, rax` for a call's argument (an SSA call
/// takes no register input) says nothing of the width — Win64 leaves a
/// 32-bit argument's upper half undefined, a 64-bit one is read whole — nor
/// does a dead copy. Counted as the low dword, it confirmed four bytes a
/// hidden consumer may take all of. `skip`: operations that read nothing
/// ([`low_reads`]), neither passing nor reading; `ignores_dest`: those
/// whose first input is no read.
fn full_reads(
    ssa: &SsaFunc,
    phis: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    skip: impl Fn(&SsaOp) -> bool,
    dword: impl Fn(&SsaOp) -> bool,
    ignores_dest: impl Fn(&SsaOp) -> bool,
    returned: &[ValueId],
) -> Vec<Span> {
    let n = ssa.values.len();
    // An operation absorbing its operand (`or rax, -1`) passes nothing on.
    let passes = |op: &SsaOp| {
        op.output.is_some()
            && !skip(op)
            && matches!(
                op.code,
                OpCode::Copy
                    | OpCode::IntAdd
                    | OpCode::IntSub
                    | OpCode::IntMult
                    | OpCode::IntAnd
                    | OpCode::IntOr
                    | OpCode::IntXor
                    | OpCode::IntNegate
                    | OpCode::IntNot
                    | OpCode::IntLeft
            )
    };
    // Inputs that are no read of a value's width: an ignored destination
    // lane, a shift count (a byte).
    let no_read = |op: &SsaOp, i: usize| {
        (i == 0 && ignores_dest(op))
            || (i == 1 && matches!(op.code, OpCode::IntLeft | OpCode::IntRight | OpCode::IntSRight))
    };
    let mut span = vec![Span::Low; n];
    let mut used = vec![false; n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        let reads = !(skip(op) || dword(op) || passes(op));
        for (i, input) in op.inputs.iter().enumerate() {
            if let Operand::Value(v) = *input {
                used[v.index()] = true;
                if reads && !no_read(op, i) {
                    span[v.index()] = Span::Full;
                }
            }
        }
    }
    for args in phis.values() {
        for &(_, a) in *args {
            used[a.index()] = true;
        }
    }
    for (s, &u) in span.iter_mut().zip(&used) {
        if !u {
            *s = (*s).max(Span::Open);
        }
    }
    for &v in returned {
        span[v.index()] = Span::Full;
    }
    // What a passing operation's or a φ's value is taken as, its inputs
    // are, until none changes.
    let raise = |span: &mut [Span], v: ValueId, to: Span| {
        let s = &mut span[v.index()];
        let up = *s < to;
        *s = (*s).max(to);
        up
    };
    loop {
        let mut changed = false;
        for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
            let Some(out) = op.output.filter(|_| passes(op)) else { continue };
            let to = span[out.index()];
            if to == Span::Low {
                continue;
            }
            for (i, input) in op.inputs.iter().enumerate() {
                if let Operand::Value(v) = *input
                    && !no_read(op, i)
                {
                    changed |= raise(&mut span, v, to);
                }
            }
        }
        for (out, args) in phis {
            let to = span[out.index()];
            if to != Span::Low {
                for &(_, a) in *args {
                    changed |= raise(&mut span, a, to);
                }
            }
        }
        if !changed {
            break;
        }
    }
    span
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
