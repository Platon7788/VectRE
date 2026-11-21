//! What a value reaching an exit is, by its shape: its width, whether it is
//! a high half, an `xmm` block, a load, and whether it was computed for the
//! exit alone — for the return inference of [`super::exit_paths`].

use super::*;

/// What an `xmm0` leaf at an exit says of a float return (x64).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FloatLeaf {
    /// Nothing: the entry value, a block, a callee's clobber.
    None,
    /// An own value that the function also reads by an operation: a result
    /// where every exit has own evidence, a leftover where some has none.
    Read,
    /// An own value nothing reads, or a float callee's result.
    Own,
}

/// Whether `v` is a value loaded from memory, possibly through whole copies.
pub(super) fn loaded(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Load => return true,
            OpCode::Copy | OpCode::IntZExt => match op.inputs.first().and_then(as_value) {
                Some(next) => cur = next,
                None => return false,
            },
            _ => return false,
        }
    }
    false
}

/// Per value: how many operation inputs and φ arguments name it, and
/// whether a comparison reads it.
pub(super) struct Uses {
    count: Vec<u32>,
    compared: Vec<bool>,
}

pub(super) fn use_counts(ssa: &SsaFunc) -> Uses {
    let n = ssa.values.len();
    let mut uses = Uses { count: vec![0; n], compared: vec![false; n] };
    for b in &ssa.blocks {
        for &(_, v) in b.phis.iter().flat_map(|phi| &phi.args) {
            if let Some(u) = uses.count.get_mut(v.index()) {
                *u += 1;
            }
        }
        for op in &b.ops {
            let compare = matches!(
                op.code,
                OpCode::IntEqual
                    | OpCode::IntNotEqual
                    | OpCode::IntLess
                    | OpCode::IntSLess
                    | OpCode::IntLessEqual
                    | OpCode::IntSLessEqual
            );
            for v in op.inputs.iter().filter_map(as_value) {
                if let Some(u) = uses.count.get_mut(v.index()) {
                    *u += 1;
                }
                if compare && let Some(c) = uses.compared.get_mut(v.index()) {
                    *c = true;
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
/// the `rax` copy is no value computed for the exit. Nor is the value of an
/// `add`/`sub` of a constant whose operand a comparison reads: the
/// instruction was there for its flags, which became that comparison
/// (`sub eax, 9; je ..; dec eax; jne ..` of a `switch`: the last `dec`'s
/// value only survives to `ret`).
pub(super) fn payload_unshared(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    uses: &Uses,
) -> bool {
    let mut cur = v;
    for _ in 0..8 {
        let Some(op) = def_op(ssa, defs, cur) else { return true };
        if matches!(op.code, OpCode::IntAdd | OpCode::IntSub)
            && let [Operand::Value(x), Operand::Const { .. }] = op.inputs.as_slice()
            && uses.compared.get(x.index()).copied().unwrap_or(false)
        {
            return false;
        }
        let src = match op.code {
            OpCode::Copy | OpCode::IntZExt if op.inputs.len() == 1 => op.inputs.first(),
            OpCode::Piece if op.inputs.len() == 2 => {
                let loc = ssa.values[cur.index()].location;
                let old_first = op
                    .inputs
                    .first()
                    .and_then(as_value)
                    .is_some_and(|x| is_sub_piece_of_slot(ssa, defs, x, loc));
                op.inputs.get(if old_first { 1 } else { 0 })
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

/// Своя запись `edx` — старшая половина по форме: старшее слово значения
/// шире слова (`mul`/`imul`/`cdq` — `SubPiece(x, ≥ptr)`) или константа
/// (`xor edx, edx`, `mov edx, -1`). x86 пишет `edx` в восьмибайтный слот
/// `Piece(SubPiece(старый, 4), новое)` — смотрим на новое слово. Прочее
/// (`sub edx, 2` индекса `switch`, адрес, загрузка) без вызывающего,
/// читающего `edx`, — остаток вычисления: `lua_topointer` выходил
/// `uint64_t` с индексом таблицы переходов в старшей половине.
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
        OpCode::SubPiece => {
            let wide = operand_width(ssa, src_op.inputs.first()).is_some_and(|w| w > ptr);
            let upper = matches!(src_op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(ptr));
            wide && upper
        }
        OpCode::Copy => matches!(src_op.inputs.first(), Some(Operand::Const { .. })),
        _ => false,
    }
}

/// A sixteen-byte block value in an `xmm` register: loaded whole from
/// memory, possibly through copies (`movups`/`movaps`/`movdqu xmm0, [m]`),
/// computed by a packed operation, or stored whole (`movups [m], xmm0`).
pub(super) fn block_value(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let size = ssa.values[v.index()].size;
    if size <= 8 {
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
            // (`mulsd`, `cvtsi2sd`) computes the low lane, and so does a
            // packed one lane by lane: MSVC's `(double)i` is `cvtdq2pd`
            // (`os_clock`), its `(double)f` is `cvtps2pd`.
            OpCode::Intrinsic(id) => {
                return !vect_lift::x86::scalar_fp::low_lane_scalar(id);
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
/// (`Piece` — на x86 и для `al`/`ax`). Всё остальное — `default`.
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
            let old_first = op.inputs.first().and_then(as_value).is_some_and(|x| {
                is_sub_piece_of_slot(ssa, defs, x, ssa.values[v.index()].location)
            });
            let new = if old_first { op.inputs.get(1) } else { op.inputs.first() };
            match operand_width(ssa, new) {
                Some(w) if w < default => w,
                _ => default,
            }
        }
        _ => default,
    }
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
