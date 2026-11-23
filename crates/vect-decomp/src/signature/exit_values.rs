//! What a value reaching an exit is, by its shape: its width, whether it is
//! a high half, a zero, an `xmm` block, a load, stored only, and whether it
//! was computed for the exit alone — for the return inference of
//! [`super::exit_paths`].

use super::*;
use vect_lift::x86::scalar_fp::scalar_fp;

/// What an `xmm0` leaf at an exit says of a float return (x64).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FloatLeaf {
    /// Nothing: the entry value, a block, a callee's clobber.
    None,
    /// A computed own value that the function also reads by an operation
    /// other than a store of it: a result where every exit has own
    /// evidence, a leftover where some has none.
    Read,
    /// An own value nothing reads, or a float callee's result.
    Own,
}

/// What the `eax`/`rax` leaves behind one exit value say
/// ([`super::exit_paths::infer_return`]'s `own_int`).
#[derive(Default)]
pub(super) struct IntLeaves {
    /// Some leaf counts as an own integer.
    pub(super) counts: bool,
    /// Some leaf is a strong own integer.
    pub(super) strong: bool,
    /// Every leaf is an integer: a strong one or an integer callee's result
    /// handed on unread.
    pub(super) all_int: bool,
    /// The widest leaf of a known width.
    pub(super) width: Option<u16>,
    /// The widest zero written (`xor eax, eax`, [`zero_written`]).
    pub(super) zero: Option<u16>,
    /// The widest width only guessed: an integer callee's result narrower
    /// than a register by a return the callee only guessed, and the full
    /// register of a call nobody proved to keep or clobber `eax` (the value
    /// there is the one before the call or a clobber of a width not known).
    /// A width it decides is a `Hypothesis`.
    pub(super) guess: Option<u16>,
    /// Some leaf carries no integer of any width: an entry value, a
    /// grounded or inferred `void` (or float) callee's clobber.
    pub(super) skipped: bool,
    /// Some leaf is known wider than a byte by evidence a byte does not
    /// explain: an own value of a wider width that is neither a narrow write
    /// over a zeroed register nor a zero extension of a byte ([`byte_fit`]),
    /// a callee's confirmed wider return. A zero, a guess and a callee not
    /// known are no such evidence. Callers reading only the low byte narrow
    /// the return only without it.
    pub(super) unfit: bool,
}

/// `m` widened to at least `w`.
pub(super) fn widen(m: &mut Option<u16>, w: u16) {
    *m = Some(m.map_or(w, |m| m.max(w)));
}

/// Whether `v` is a value loaded from memory, possibly through whole copies
/// and register moves: `Copy`, `IntZExt` (`movsd xmm1, [m]` zeroes the upper
/// lane), the new part of a slot's `Piece` and a low `SubPiece` (`movsd
/// xmm0, xmm1` replaces only `xmm0`'s low lane: `Piece(SubPiece(old, 8),
/// SubPiece(xmm1, 0))`).
pub(super) fn loaded(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let next = match op.code {
            OpCode::Load => return true,
            OpCode::Copy | OpCode::IntZExt => op.inputs.first(),
            OpCode::Piece if op.inputs.len() == 2 => new_part(ssa, defs, cur, op),
            OpCode::SubPiece if low_offset(op) => op.inputs.first(),
            _ => return false,
        };
        match next.and_then(as_value) {
            Some(next) => cur = next,
            None => return false,
        }
    }
    false
}

/// Per value: how many operation inputs and φ arguments name it, and
/// whether an operation reads its low bytes ([`low_bytes_read`]); the
/// addresses of the instructions that store to memory.
pub(super) struct Uses {
    count: Vec<u32>,
    read: Vec<bool>,
    stores: ImageHashSet<u64>,
}

impl Uses {
    /// Whether an operation reads `v` ([`low_bytes_read`]).
    pub(super) fn read(&self, v: ValueId) -> bool {
        self.read.get(v.index()).copied().unwrap_or(false)
    }
}

pub(super) fn use_counts(ssa: &SsaFunc, ptr: u16) -> Uses {
    let n = ssa.values.len();
    let mut uses =
        Uses { count: vec![0; n], read: low_bytes_read(ssa, ptr), stores: ImageHashSet::default() };
    for b in &ssa.blocks {
        for &(_, v) in b.phis.iter().flat_map(|phi| &phi.args) {
            if let Some(u) = uses.count.get_mut(v.index()) {
                *u += 1;
            }
        }
        for op in &b.ops {
            if op.code == OpCode::Store {
                uses.stores.insert(op.addr);
            }
            for v in op.inputs.iter().filter_map(as_value) {
                if let Some(u) = uses.count.get_mut(v.index()) {
                    *u += 1;
                }
            }
        }
    }
    uses
}

/// Whether the value under a register write `v` is used by that write
/// alone: the source of a `Copy` (`mov rax, rdx`), of an `IntZExt` (an x64
/// 32-bit write), the new half of an x86 slot's `Piece` — followed while
/// they chain. Copy propagation leaves the uses on the source, so
/// `mov rax, [rcx+10h]; mov dword [rax+8], 0` reads the load, not `rax`:
/// the `rax` copy is no value computed for the exit. Nor is, along the
/// chain:
/// - the value of an `add`/`sub` of a constant whose own flags became a
///   comparison ([`flags_folded`]: `sub eax, 9; je ..; dec eax; jne ..` of
///   a `switch` — the last `dec`'s value only survives to `ret`);
/// - one half of a two-register result whose other half (`hi`, the
///   `edx`/`rdx` slot) is read ([`other_half_read`]): the low half of `mul`
///   when only `edx` is (MSVC's unsigned division by a constant: `mov eax,
///   0CCCCCCCDh; mul ecx; shr edx, 3`), the quotient of `div`/`idiv` when
///   only the remainder is — unless that half feeds an own x86 `edx` at an
///   exit nothing reads (`feeds_hi`, [`hi_feeds`]: `mul ecx; add edx, esi;
///   ret` of an inline 64-bit product returns both halves);
/// - a value written by an instruction that also stores to memory: the old
///   value of `xchg [m], eax` (`InterlockedExchange` with its result
///   ignored), of `xadd [m], eax`, the accumulator of `lock cmpxchg [m], r`
///   (only its `ZF` used).
///
/// Accepted trade-offs, which matter only where nobody reads the result
/// (`Demand::Unused`, where only a strong own integer keeps it): `*r = a %
/// b; return a / b;` (one `idiv`, the remainder stored) and `return
/// InterlockedExchange(p, v);` (`xchg`, `lock xadd`, `lock cmpxchg8b`) are
/// the same code as a byproduct left in `eax`, and lose their strength.
pub(super) fn payload_unshared(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    uses: &Uses,
    hi: Varnode,
    feeds_hi: &ImageHashSet<ValueId>,
) -> bool {
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return true };
        if uses.stores.contains(&op.addr)
            || flags_folded(ssa, defs, cur, op)
            || other_half_read(ssa, defs, cur, op, uses, hi, feeds_hi)
        {
            return false;
        }
        let src = match op.code {
            OpCode::Copy | OpCode::IntZExt if op.inputs.len() == 1 => op.inputs.first(),
            // The written part wherever it sits: the low one, or else the
            // high one (`fnstsw ax` writes `ah` as `Piece(status, SubPiece(
            // eax, 0))`; `movhpd` the high lane) — the question is whether
            // the written value is shared, not which lane it is.
            OpCode::Piece if op.inputs.len() == 2 => {
                new_part(ssa, defs, cur, op).or(op.inputs.first())
            }
            _ => return true,
        };
        match src.and_then(as_value) {
            Some(next) if uses.count.get(next.index()).copied().unwrap_or(0) == 1 => cur = next,
            Some(_) => return false,
            None => return true,
        }
    }
    true
}

/// `v = x ± c` whose own flags the condition folding turned into a
/// comparison of its operand later in the same block: `dec eax; jne`
/// becomes `x != 1`, `sub eax, 9; je` — `x == 9` (the operand against `c`,
/// or `-c` for an `add`). The instruction was there for those flags. A
/// comparison of the operand elsewhere (`if (!n) return -1; return n - 1;`)
/// is no such fold.
fn flags_folded(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, op: &SsaOp) -> bool {
    if !matches!(op.code, OpCode::IntAdd | OpCode::IntSub) {
        return false;
    }
    let [Operand::Value(x), Operand::Const { value: c, size }] = op.inputs.as_slice() else {
        return false;
    };
    let mask = if *size >= 8 { u64::MAX } else { (1u64 << (u32::from(*size) * 8)) - 1 };
    let k = if op.code == OpCode::IntSub { c & mask } else { c.wrapping_neg() & mask };
    let Some(&Some((bi, oi))) = defs.get(v.index()) else { return false };
    ssa.blocks[bi].ops[oi + 1..].iter().any(|o| {
        matches!(
            o.code,
            OpCode::IntEqual
                | OpCode::IntNotEqual
                | OpCode::IntLess
                | OpCode::IntSLess
                | OpCode::IntLessEqual
                | OpCode::IntSLessEqual
        ) && matches!(o.inputs.as_slice(),
            [Operand::Value(y), Operand::Const { value, .. }] if y == x && value & mask == k)
    })
}

/// `v` is a half of a double-width product or a quotient or remainder (a
/// `SubPiece` of `IntMult`, `IntDiv`, `IntRem` or their signed forms), and
/// the same instruction writes the `hi` slot with a value something reads:
/// `mul`/`div` write `edx:eax`, and only the other half was wanted. A `hi`
/// value among `feeds_hi` ([`hi_feeds`]) is the high half of a wide return,
/// and its reads are no sign of that.
fn other_half_read(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    op: &SsaOp,
    uses: &Uses,
    hi: Varnode,
    feeds_hi: &ImageHashSet<ValueId>,
) -> bool {
    if op.code != OpCode::SubPiece {
        return false;
    }
    let wide = op.inputs.first().and_then(as_value).and_then(|w| def_op(ssa, defs, w));
    let two_outputs = wide.is_some_and(|w| {
        matches!(
            w.code,
            OpCode::IntMult | OpCode::IntDiv | OpCode::IntSDiv | OpCode::IntRem | OpCode::IntSRem
        )
    });
    let Some(&Some((bi, _))) = defs.get(v.index()) else { return false };
    two_outputs
        && ssa.blocks[bi].ops.iter().filter(|o| o.addr == op.addr).filter_map(|o| o.output).any(
            |o| {
                ssa.values[o.index()].location == Location::Slot(hi)
                    && uses.read(o)
                    && !feeds_hi.contains(&o)
            },
        )
}

/// x86: the values the own `edx` versions at the exits (`leaves`) are
/// computed from, where nothing in the function reads such a version (it
/// was computed for the exit, a wide return's high half): backward through
/// φs, the new part of the slot's `Piece` and the operands of operations,
/// a few steps deep. The kept high bytes of a slot (a `SubPiece` at `≥
/// ptr`, the old part of a `Piece`) are not followed: `mov edx, 5` after a
/// `mul` computes nothing from it.
pub(super) fn hi_feeds(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    leaves: &[ValueId],
    hi: Varnode,
    ptr: u16,
    uses: &Uses,
) -> ImageHashSet<ValueId> {
    let mut out = ImageHashSet::default();
    let mut work: Vec<(ValueId, u8)> = Vec::new();
    for &h in leaves {
        let def = ssa.values[h.index()];
        if def.location == Location::Slot(hi) && !uses.read(h) {
            work.push((h, 0));
        }
    }
    while let Some((x, depth)) = work.pop() {
        if !out.insert(x) || depth >= 6 {
            continue;
        }
        if ssa.values[x.index()].origin == Origin::Phi {
            for &(_, a) in phi_args.get(&x).copied().unwrap_or_default() {
                work.push((a, depth + 1));
            }
            continue;
        }
        let Some(op) = def_op(ssa, defs, x) else { continue };
        let inputs: Vec<ValueId> = match op.code {
            OpCode::Piece if op.inputs.len() == 2 => {
                new_part(ssa, defs, x, op).and_then(as_value).into_iter().collect()
            }
            OpCode::SubPiece if matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(ptr)) => {
                Vec::new()
            }
            _ => op.inputs.iter().filter_map(as_value).collect(),
        };
        work.extend(inputs.into_iter().map(|i| (i, depth + 1)));
    }
    out
}

/// Whether every operation reading the value computed under `v` stores it
/// to memory: from the operation under the register writes (`mulsd`'s
/// intrinsic under the slot's `Piece`) forward through low slices and
/// register writes, every consumer is a `Store` of it (`movsd [m], xmm0`)
/// and some is. A φ argument or any other read is not. `void f(double x,
/// double *o) { *o = x * x; }` leaves the stored product in `xmm0`, and
/// `-Od` leaves every stored temporary there.
pub(super) fn stored_only(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut root = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, root) else { break };
        let next = match op.code {
            OpCode::Copy | OpCode::IntZExt => op.inputs.first(),
            OpCode::Piece if op.inputs.len() == 2 => new_part(ssa, defs, root, op),
            OpCode::SubPiece if low_offset(op) => op.inputs.first(),
            _ => break,
        };
        match next.and_then(as_value) {
            Some(next) => root = next,
            None => break,
        }
    }
    let in_phi = |x: ValueId| {
        ssa.blocks.iter().flat_map(|b| &b.phis).any(|p| p.args.iter().any(|&(_, a)| a == x))
    };
    let register = |o: Option<ValueId>| {
        o.is_some_and(|o| matches!(ssa.values[o.index()].location, Location::Slot(_)))
    };
    let mut stored = false;
    let (mut stack, mut seen) = (vec![root], ImageHashSet::default());
    while let Some(x) = stack.pop() {
        if !seen.insert(x) {
            continue;
        }
        if seen.len() > 32 || in_phi(x) {
            return false;
        }
        for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
            let reads: Vec<usize> =
                (0..op.inputs.len()).filter(|&i| as_value(&op.inputs[i]) == Some(x)).collect();
            if reads.is_empty() {
                continue;
            }
            match op.code {
                OpCode::Store if reads == [1] => stored = true,
                // The upper lanes a narrower write keeps: no read of the low one.
                OpCode::SubPiece if matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= 8) =>
                    {}
                OpCode::SubPiece if low_offset(op) => stack.extend(op.output),
                OpCode::Copy | OpCode::IntZExt | OpCode::Piece if register(op.output) => {
                    stack.extend(op.output);
                }
                _ => return false,
            }
        }
    }
    stored
}

/// Своя запись `edx` — старшая половина по форме: старшее слово значения
/// шире слова (`mul`/`imul`/`cdq` — `SubPiece(x, ≥ptr)`) или константа
/// (`xor edx, edx`, `mov edx, -1`). x86 пишет `edx` в восьмибайтный слот
/// `Piece(SubPiece(старый, 4), новое)` — смотрим на новое слово. Прочее
/// (`sub edx, 2` индекса `switch`, адрес, загрузка) без вызывающего,
/// читающего `edx`, — остаток вычисления: `lua_topointer` выходил
/// `uint64_t` с индексом таблицы переходов в старшей половине. A sum or
/// difference of such a high word (`mul ecx; add edx, esi` of an inline
/// `a * b + ((uint64_t)c << 32)`, the `adc edx, ..` of a 64-bit addition
/// after one) is the high word of the wider sum ([`upper_word`]).
pub(super) fn high_half_value(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    ptr: u16,
) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    let word = match op.code {
        OpCode::Piece if op.inputs.len() == 2 => &op.inputs[1],
        OpCode::Copy | OpCode::IntZExt if op.inputs.len() == 1 => &op.inputs[0],
        _ => return false,
    };
    let src = match word {
        Operand::Const { .. } => return true,
        Operand::Value(w) => *w,
    };
    let Some(src_op) = def_op(ssa, defs, src) else { return false };
    match src_op.code {
        OpCode::Copy => matches!(src_op.inputs.first(), Some(Operand::Const { .. })),
        _ => upper_word(ssa, defs, src, ptr, 0),
    }
}

/// `v` is the upper word of a value wider than a word (`SubPiece(x, ≥ptr)`
/// of `mul`/`imul`/`cdq`), or a sum or difference with such a word among
/// its operands, a few steps deep — the operand read from a register by its
/// low word (`SubPiece(edx, 0)`) as the word written there. Not any other
/// operation of one: `shr edx, 3` of MSVC's division by a constant is a
/// quotient, no high word.
fn upper_word(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    ptr: u16,
    depth: u8,
) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    match op.code {
        OpCode::SubPiece if low_offset(op) && depth < 3 => {
            // The word a register write put under the slot read here.
            let Some(slot) = op.inputs.first().and_then(as_value) else { return false };
            let Some(write) = def_op(ssa, defs, slot) else { return false };
            let word = match write.code {
                OpCode::Piece if write.inputs.len() == 2 => new_part(ssa, defs, slot, write),
                OpCode::Copy | OpCode::IntZExt if write.inputs.len() == 1 => write.inputs.first(),
                _ => None,
            };
            word.and_then(as_value).is_some_and(|w| upper_word(ssa, defs, w, ptr, depth + 1))
        }
        OpCode::SubPiece => {
            let wide = operand_width(ssa, op.inputs.first()).is_some_and(|w| w > ptr);
            let upper = matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(ptr));
            wide && upper
        }
        OpCode::IntAdd | OpCode::IntSub if depth < 3 => {
            op.inputs.iter().filter_map(as_value).any(|x| upper_word(ssa, defs, x, ptr, depth + 1))
        }
        _ => false,
    }
}

/// A sixteen-byte block value in an `xmm` register: loaded whole from
/// memory, possibly through copies (`movups`/`movaps`/`movdqu xmm0, [m]`),
/// computed by a packed operation, or stored whole (`movups [m], xmm0`).
pub(super) fn block_value(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    block_at(ssa, defs, v, 0)
}

fn block_at(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, depth: usize) -> bool {
    let size = ssa.values[v.index()].size;
    if size <= 8 || depth > 4 {
        return false;
    }
    let stored_whole = ssa.blocks.iter().flat_map(|b| &b.ops).any(|op| {
        op.code == OpCode::Store && matches!(op.inputs.get(1), Some(Operand::Value(x)) if *x == v)
    });
    if stored_whole {
        return true;
    }
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Load => return true,
            // A packed SSE operation's lanes (`movq xmm0, rax; punpcklqdq
            // xmm0, xmm0` broadcasting a pointer pair in
            // `luaT_adjustvarargs`): no scalar result. A scalar one
            // (`mulsd`, `cvtsi2sd`) computes the low lane. A packed one
            // working lane by lane (`low_lane_scalar`: MSVC's `(double)i` is
            // `cvtdq2pd` (`os_clock`), its `(double)f` — `cvtps2pd`)
            // computes a scalar only over a scalar lane: over whole blocks
            // (`movapd xmm0, [rcx]; addpd xmm0, [rdx]`, an `__m128d` sum) it
            // is a block too.
            OpCode::Intrinsic(id) => {
                if scalar_fp(id).is_some() {
                    return false;
                }
                if !vect_lift::x86::scalar_fp::low_lane_scalar(id) {
                    return true;
                }
                return op
                    .inputs
                    .iter()
                    .filter_map(as_value)
                    .all(|x| block_at(ssa, defs, x, depth + 1));
            }
            OpCode::Copy | OpCode::SubPiece => {
                let whole = op.code == OpCode::Copy
                    || matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. }));
                match op.inputs.first().and_then(as_value) {
                    Some(next) if whole && ssa.values[next.index()].size == size => cur = next,
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

/// Ширина значения, попавшего в слот возврата: лифтер пишет узкий регистр
/// либо расширением (`IntZExt` на x64), либо сборкой слота из половин
/// (`Piece` — на x86 и для `al`/`ax`). Всё остальное — `default`. A narrow
/// write over a general register zeroed before ([`zero_written`]: `xor eax,
/// eax; cmp ..; setne al` of MSVC's `return a != b;`) is as wide as the
/// zeroing: the compiler defined the whole register. Not an `xmm` lane:
/// `xorps xmm0, xmm0; cvtsi2ss xmm0, ecx` only breaks the dependency on the
/// old value, and the result is the `float` lane.
pub(super) fn width_of(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    default: u16,
) -> u16 {
    let Some(op) = def_op(ssa, defs, v) else { return default };
    match op.code {
        OpCode::IntZExt => match operand_width(ssa, op.inputs.first()) {
            Some(w) if w < default => w,
            _ => default,
        },
        OpCode::Piece => {
            // Старая половина слота приходит `SubPiece` прежней версии —
            // ширину даёт другая, новая.
            let w = match operand_width(ssa, new_part(ssa, defs, v, op)) {
                Some(w) if w < default => w,
                _ => return default,
            };
            let loc = ssa.values[v.index()].location;
            let prev = op
                .inputs
                .first()
                .and_then(as_value)
                .filter(|&x| is_sub_piece_of_slot(ssa, defs, x, loc))
                .and_then(|x| def_op(ssa, defs, x))
                .and_then(|o| o.inputs.first())
                .and_then(as_value);
            let general =
                matches!(ssa.values[v.index()].location, Location::Slot(s) if general_register(s));
            match prev {
                Some(p) if general && zero_written(ssa, defs, p) => {
                    width_of(ssa, defs, p, default).max(w)
                }
                _ => w,
            }
        }
        _ => default,
    }
}

/// A general register's slot (`rax`..`r15`, offsets `0..128` of the
/// register file): not an `xmm` lane, not an x87 or MMX slot, though those
/// are eight bytes too.
fn general_register(slot: Varnode) -> bool {
    slot.space == vect_ir::Space::Register && slot.offset < crate::abi::R15.offset + 8
}

/// Whether the register write `v` holds no more than a byte however wide
/// the slot it fills ([`IntLeaves::unfit`]): the whole value is an extension
/// of its low byte, so a caller reading only `al` loses nothing of it. So
/// are:
/// - a byte written into it (`mov al, [m]`, `setne al` over `xor eax, eax`);
/// - a zero or sign extension of a byte (`movzx eax, byte [m]`, `movzx eax,
///   al`, MSVC's `char` load `movsx eax, byte [m]`) — a sign-extended byte
///   is its low byte as a signed `char`;
/// - a constant that is such an extension (`mov eax, 1`, `or eax, -1`: at
///   most `0xFF`, or a sign-extended `i8`);
/// - a mask by a constant of at most `0xFF` (`and eax, 1`);
/// - the borrow mask of `sbb eax, eax` (0 or −1, [`borrow_mask`]) and its
///   negation (`sbb eax, eax; neg eax`: 0 or 1);
///
/// through whole copies, zero and sign extensions, low slices and the new
/// part of a slot's `Piece`. Not `movzx eax, word [m]`, nor a mask of
/// `0x1FF`: their second byte carries bits of their own.
pub(super) fn byte_fit(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let written = match op.code {
            OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy if op.inputs.len() == 1 => {
                op.inputs.first()
            }
            OpCode::Piece if op.inputs.len() == 2 => new_part(ssa, defs, cur, op),
            // A low slice of an extension of a byte is one too.
            OpCode::SubPiece if low_offset(op) => op.inputs.first(),
            OpCode::IntAnd if op.inputs.len() == 2 => {
                return op.inputs.iter().any(|i| match *i {
                    Operand::Const { value, size } => value & size_mask(size) <= 0xFF,
                    Operand::Value(_) => false,
                });
            }
            OpCode::IntNegate if op.inputs.len() == 1 => {
                return op
                    .inputs
                    .first()
                    .and_then(as_value)
                    .is_some_and(|x| borrow_mask(ssa, defs, x));
            }
            OpCode::IntSub => return borrow_mask(ssa, defs, cur),
            _ => return false,
        };
        match written {
            Some(&Operand::Const { value, size }) => return const_fits_byte(value, size),
            Some(o) if operand_width(ssa, Some(o)).is_some_and(|w| w <= 1) => return true,
            Some(Operand::Value(next)) => cur = *next,
            _ => return false,
        }
    }
    false
}

/// All ones over `size` bytes.
fn size_mask(size: u16) -> u64 {
    if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 }
}

/// A constant of `size` bytes that is a zero or sign extension of its low
/// byte: `1`, `0xFF`, `-1`, `-128` — not `0x100`, not `-129`.
fn const_fits_byte(value: u64, size: u16) -> bool {
    let mask = size_mask(size);
    let v = value & mask;
    let low = v & 0xFF;
    let sext = if low & 0x80 != 0 { (mask & !0xFF) | low } else { low };
    v == low || v == sext
}

/// `v` is 0 or −1 by the shape of `sbb r, r`: the lifter computes `r - r -
/// CF` exactly in twice the width, `SubPiece(IntSub(IntSub(zext(r),
/// zext(r)), zext(cf)), 0)`, with the same `r` on both sides and a one-byte
/// carry. Seen through whole copies, sign extensions (which keep 0 and
/// −1), low slices and the new part of a slot's `Piece` — and a zero
/// extension only where a low slice takes no more than its source back
/// (`neg eax` on x64 reads `SubPiece(zext(mask), 0)`): what must be all
/// zeros or all ones is the low `need` bytes, and a zero-extended −1 is no
/// −1 above its source's width.
fn borrow_mask(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    let mut need = ssa.values[v.index()].size;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let width = |o: Option<&Operand>| operand_width(ssa, o).unwrap_or(0);
        let next = match op.code {
            OpCode::Copy if op.inputs.len() == 1 => op.inputs.first(),
            OpCode::SubPiece if low_offset(op) => op.inputs.first(),
            OpCode::IntSExt if op.inputs.len() == 1 => {
                need = need.min(width(op.inputs.first()));
                op.inputs.first()
            }
            OpCode::IntZExt if op.inputs.len() == 1 && need <= width(op.inputs.first()) => {
                op.inputs.first()
            }
            OpCode::Piece if op.inputs.len() == 2 => {
                new_part(ssa, defs, cur, op).filter(|&low| need <= width(Some(low)))
            }
            OpCode::IntSub => {
                let [Operand::Value(diff), Operand::Value(carry)] = op.inputs.as_slice() else {
                    return false;
                };
                let Some(d) = def_op(ssa, defs, *diff) else { return false };
                let same = match d.inputs.as_slice() {
                    [Operand::Value(a), Operand::Value(b)] if d.code == OpCode::IntSub => {
                        same_source(ssa, defs, *a) == same_source(ssa, defs, *b)
                    }
                    _ => false,
                };
                let one_byte = |x: ValueId| ssa.values[x.index()].size == 1;
                let carry_bit = one_byte(*carry)
                    || def_op(ssa, defs, *carry).is_some_and(|c| {
                        c.code == OpCode::IntZExt
                            && c.inputs.first().and_then(as_value).is_some_and(one_byte)
                    });
                return same && carry_bit;
            }
            _ => return false,
        };
        match next.and_then(as_value) {
            Some(next) => cur = next,
            None => return false,
        }
    }
    false
}

/// What `v` reads, for [`borrow_mask`]'s "the same `r` on both sides": the
/// value and width under a zero extension and a low slice (`zext(SubPiece(
/// eax, 0))` — each read of `r` is its own slice).
fn same_source(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> (ValueId, u16) {
    let mut cur = v;
    if let Some(op) = def_op(ssa, defs, cur)
        && op.code == OpCode::IntZExt
        && let Some(x) = op.inputs.first().and_then(as_value)
    {
        cur = x;
    }
    let size = ssa.values[cur.index()].size;
    match def_op(ssa, defs, cur) {
        Some(op) if low_offset(op) => match op.inputs.first().and_then(as_value) {
            Some(x) => (x, size),
            None => (cur, size),
        },
        _ => (cur, size),
    }
}

/// Whether the register write `v` writes a zero (`xor eax, eax`, `mov eax,
/// 0`): its written value — the source of the `IntZExt`/`Copy`, the new part
/// of the slot's `Piece` — is the constant 0 or a copy of it. On x64 such a
/// value says nothing of the result's width: `return NULL;` is `xor eax,
/// eax` too.
pub(super) fn zero_written(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    let written = match op.code {
        OpCode::IntZExt | OpCode::Copy if op.inputs.len() == 1 => op.inputs.first(),
        OpCode::Piece if op.inputs.len() == 2 => new_part(ssa, defs, v, op),
        _ => return false,
    };
    let zero = |o: &Operand| matches!(o, Operand::Const { value: 0, .. });
    match written {
        Some(o) if zero(o) => true,
        Some(Operand::Value(w)) => def_op(ssa, defs, *w)
            .is_some_and(|d| d.code == OpCode::Copy && d.inputs.first().is_some_and(zero)),
        _ => false,
    }
}

/// The written low part of the slot's `Piece` `op` that defines `v`:
/// `Piece(high, low)` with the high part a `SubPiece` of the slot's previous
/// version at the offset where the low part ends (`Piece(SubPiece(old, 4),
/// new)` of `mov eax, ..` on x86, `Piece(SubPiece(old, 8), new)` of
/// `mulsd`). Any other `Piece` writes no low part: `movhpd xmm0, [m]` is
/// `Piece(load, SubPiece(old, 0))`, whose low lane is the old value, and
/// judging the load there would judge the high lane.
fn new_part<'a>(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    op: &'a SsaOp,
) -> Option<&'a Operand> {
    let [Operand::Value(high), low] = op.inputs.as_slice() else { return None };
    let loc = ssa.values[v.index()].location;
    let low_width = operand_width(ssa, Some(low))?;
    let at_end = def_op(ssa, defs, *high).is_some_and(|d| {
        matches!(d.inputs.get(1), Some(Operand::Const { value, .. }) if *value == u64::from(low_width))
    });
    (at_end && is_sub_piece_of_slot(ssa, defs, *high, loc)).then_some(low)
}

/// A `SubPiece` at offset 0.
fn low_offset(op: &SsaOp) -> bool {
    op.code == OpCode::SubPiece && matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. }))
}

/// Кусок прежней версии того же слота: так лифтер сохраняет нетронутую
/// половину при записи узкого регистра.
fn is_sub_piece_of_slot(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    slot: Location,
) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    op.code == OpCode::SubPiece
        && op
            .inputs
            .first()
            .and_then(as_value)
            .is_some_and(|x| ssa.values[x.index()].location == slot)
}

pub(super) fn as_value(operand: &Operand) -> Option<ValueId> {
    match *operand {
        Operand::Value(v) => Some(v),
        Operand::Const { .. } => None,
    }
}

fn operand_width(ssa: &SsaFunc, operand: Option<&Operand>) -> Option<u16> {
    match operand? {
        Operand::Value(v) => Some(ssa.values[v.index()].size),
        Operand::Const { size, .. } => Some(*size),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{FS_BASE, GS_BASE, R15, RAX, ST0, xmm};

    #[test]
    fn only_the_sixteen_general_registers_are_general() {
        assert!(general_register(RAX));
        assert!(general_register(R15));
        // The x87 stack slots (MMX aliases them) are eight bytes as a
        // general register's slot is, and no general register.
        for k in 0..8 {
            let st = Varnode { offset: ST0.offset + 8 * k, ..ST0 };
            assert!(!general_register(st), "st{k}");
        }
        assert!(!general_register(xmm(0)));
        assert!(!general_register(FS_BASE));
        assert!(!general_register(GS_BASE));
    }
}
