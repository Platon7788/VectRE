//! SSA facts the builder consults: uses, live-outs, folding and memory aliasing.
use super::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) fn collect_uses(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, Signature)],
    sites: &SiteCtx,
    silent: &[u64],
    meter: &mut Meter,
) -> Vec<UseSite> {
    let mut uses = vec![UseSite::None; ssa.values.len()];
    let add = |uses: &mut [UseSite], v: ValueId, block: usize, op: usize, phi: bool| {
        uses[v.index()] = match uses[v.index()] {
            UseSite::None => UseSite::One { block, op, phi },
            _ => UseSite::Many,
        };
    };
    // Запись в исходящий слот High выбрасывает (`frame_dead::store_dead`):
    // её значение читает только вызов — как аргумент, ниже.
    let floor = crate::frame_dead::escape_floor(ssa, frame, abi);
    for (bi, block) in ssa.blocks.iter().enumerate() {
        for phi in &block.phis {
            for (_, v) in &phi.args {
                add(&mut uses, *v, bi, 0, true);
            }
        }
        for (oi, op) in block.ops.iter().enumerate() {
            if meter.spend_ops(1).is_err() {
                return uses;
            }
            if crate::frame_dead::store_dead(ssa, frame, &block.ops, oi, floor) {
                continue;
            }
            // The printer says nothing of such a store, and so not of its value.
            let silent = op.code == OpCode::Store && silent.binary_search(&op.addr).is_ok();
            for inp in &op.inputs[..op.inputs.len() - usize::from(silent)] {
                if let Operand::Value(v) = inp {
                    add(&mut uses, *v, bi, oi, false);
                }
            }
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                for place in arg_places(ssa, frame, abi, callees, op, sites) {
                    if let Some(Operand::Value(v)) =
                        operand_at_place(ssa, frame, abi, bi, oi, place, sites, meter)
                    {
                        add(&mut uses, v, bi, oi, false);
                    } else {
                        // A merged argument reads each value at the end of
                        // its predecessor (`Builder::merged_arg`).
                        let merged = merged_at_place(ssa, frame, abi, bi, oi, place, sites, meter);
                        for (p, v) in merged.into_iter().flatten() {
                            if let Operand::Value(v) = v {
                                add(&mut uses, v, p, ssa.blocks[p].ops.len(), false);
                            }
                        }
                    }
                }
            }
        }
    }
    uses
}

pub(super) fn live_out_values(ssa: &SsaFunc) -> Vec<bool> {
    let mut live = vec![false; ssa.values.len()];
    for b in &ssa.blocks {
        for (_, v) in &b.live_out_candidates {
            live[v.index()] = true;
        }
    }
    live
}

/// Слот GPR/xmm, чьё `live_out_candidates` указывает на это значение.
/// Temp от SP и xmm, у которых `Location` не регистр, всё равно LiveOut.
pub(super) fn live_out_reg_slots(ssa: &SsaFunc) -> Vec<Option<u64>> {
    let mut slots = vec![None; ssa.values.len()];
    for b in &ssa.blocks {
        for (vn, v) in &b.live_out_candidates {
            if vn.space == Space::Register && is_gp_or_xmm(vn.offset) && slots[v.index()].is_none()
            {
                slots[v.index()] = Some(vn.offset);
            }
        }
    }
    slots
}

/// GPR (0..128) и xmm (256..): не флаги/RIP/FS/GS. Запись SF-временных
/// ломает leftover_sf; φ флагов оракул 2′ не сравнивает.
pub(super) fn is_gp_or_xmm(offset: u64) -> bool {
    !(128..256).contains(&offset)
}

pub(super) fn is_gp_or_xmm_location(ssa: &SsaFunc, index: usize) -> bool {
    matches!(
        ssa.values[index].location,
        Location::Slot(vn) if vn.space == Space::Register && is_gp_or_xmm(vn.offset)
    )
}

/// Свёрнутый Copy / Piece / ZExt / SubPiece в GPR/xmm — слот всё равно
/// пишется: `live_out_candidates` после DCE неполон, без Assign eval не
/// запишет регистр. Флаги не трогаем (`leftover_sf`).
pub(super) fn keep_folded_assign(ssa: &SsaFunc, op: &SsaOp, index: usize) -> bool {
    match op.code {
        OpCode::Copy | OpCode::Piece | OpCode::IntZExt | OpCode::SubPiece => {
            is_gp_or_xmm_location(ssa, index)
        }
        _ => false,
    }
}

/// Первое определение каждого значения — `(блок, операция)`.
pub(super) fn first_defs(ssa: &SsaFunc) -> Vec<Option<(u32, u32)>> {
    let mut defs = vec![None; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some(slot) = op.output.and_then(|o| defs.get_mut(o.index()))
                && slot.is_none()
            {
                *slot = Some((bi as u32, oi as u32));
            }
        }
    }
    defs
}

pub(super) fn writes_register_slot(ssa: &SsaFunc, index: usize, slot: u64) -> bool {
    matches!(
        ssa.values[index].location,
        Location::Slot(vn) if vn.space == Space::Register && vn.offset == slot
    )
}

/// Аргументы φ, чей выход — регистровый GPR/xmm: слот, который SSA пишет
/// сквозь при определении аргумента. Первое вхождение, если значение кормит
/// две φ — второе закроет [`Builder::emit_phi_edge_writes`].
///
/// Аргумент, определённый выше своего ребра (в блоке `D`, не в
/// предшественнике), пишет слот φ и на других путях из `D`. Это верно, пока
/// каждый другой аргумент φ определён после `D` — на своём пути он слот
/// перепишет (`trap_flatten`: `rcx` базы образа в диспетчере, другие руки
/// кладут в `rcx` своё). Если же другой аргумент — старое значение слота,
/// живое в `D` (вход функции или блок, до которого из `D` не дойти мимо
/// стыка), запись в `D` его портит (`luaK_nil`: `movsxd rax, …` во входе,
/// `mov r10, rax` в одной ветке, r10 входа — на другой); такой аргумент
/// слот φ получает записью ребра. φ — определение в своём блоке.
pub(super) fn phi_reg_slots(ssa: &SsaFunc) -> Vec<Option<u64>> {
    let mut def_block: Vec<Option<BlockId>> = vec![None; ssa.values.len()];
    for b in &ssa.blocks {
        let phis = b.phis.iter().map(|phi| phi.output);
        for out in phis.chain(b.ops.iter().filter_map(|op| op.output)) {
            def_block[out.index()] = Some(b.id);
        }
    }
    let at: FxHashMap<BlockId, usize> =
        ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    // Блоки, достижимые из `from` мимо `join` (сам `from` — нет).
    let mut below: FxHashMap<(BlockId, BlockId), FxHashSet<BlockId>> = FxHashMap::default();
    let mut reach = |from: BlockId, join: BlockId| -> FxHashSet<BlockId> {
        below
            .entry((from, join))
            .or_insert_with(|| {
                let mut seen = FxHashSet::default();
                let mut work: Vec<BlockId> =
                    at.get(&from).map(|&i| ssa.blocks[i].succs.clone()).unwrap_or_default();
                while let Some(b) = work.pop() {
                    if b == join || b == from || !seen.insert(b) {
                        continue;
                    }
                    if let Some(&i) = at.get(&b) {
                        work.extend(ssa.blocks[i].succs.iter().copied());
                    }
                }
                seen
            })
            .clone()
    };
    let mut slots = vec![None; ssa.values.len()];
    for b in &ssa.blocks {
        for phi in &b.phis {
            let Location::Slot(vn) = ssa.values[phi.output.index()].location else {
                continue;
            };
            if vn.space != Space::Register || !is_gp_or_xmm(vn.offset) {
                continue;
            }
            for &(pred, arg) in &phi.args {
                if slots[arg.index()].is_some() {
                    continue;
                }
                let Some(d) = def_block[arg.index()] else { continue };
                let safe = d == pred || {
                    let after = reach(d, b.id);
                    phi.args.iter().all(|&(_, other)| {
                        other == arg || def_block[other.index()].is_some_and(|o| after.contains(&o))
                    })
                };
                if safe {
                    slots[arg.index()] = Some(vn.offset);
                }
            }
        }
    }
    slots
}

/// Предел глубины дерева, которое [`decide_fold`] соберёт из однократных
/// значений. Цепочка длиннее (обфускатор, развёрнутый хэш) без него дала бы
/// дерево в десятки тысяч уровней, а каждый обход High — печать, `simplify`,
/// `eval_high`, деобфускатор — рекурсивен по глубине: переполнение стека
/// аварийно снимает процесс, не отвечает `Partial`. Значение, чьё дерево
/// вышло бы глубже, остаётся переменной (`Assign`), как многократное — смысл
/// тот же, дерево короче. На корпусе предел 64 не срабатывает ни разу (C по
/// всем 84 бинарям байт-в-байт тот же, что без него) и держит рекурсивную
/// печать далеко от стека рабочего потока.
pub(crate) const MAX_FOLD_DEPTH: u32 = 64;

pub(super) fn decide_fold(ssa: &SsaFunc, frame: &Frame, uses: &[UseSite]) -> Vec<bool> {
    let n = ssa.values.len();
    let mut can_fold = vec![false; n];
    // The folded tree has floating-point operations.
    let mut rounds = vec![false; n];
    let mut folded_mem: Vec<Option<MemAccess>> = vec![None; n];
    // Глубина дерева значения, если его свернуть: 1 + глубина самого
    // глубокого свёрнутого входа. Несвёрнутый вход — лист `Var`.
    let mut depth = vec![1u32; n];
    for (bi, block) in ssa.blocks.iter().enumerate() {
        for (oi, op) in block.ops.iter().enumerate() {
            let Some(out) = op.output else { continue };
            if !matches!(ssa.values[out.index()].origin, Origin::Op) {
                continue;
            }
            let float = crate::precision::computes_float(op.code);
            if matches!(op.code, OpCode::Intrinsic(_)) && !float {
                continue;
            }
            let UseSite::One { block: ub, op: uo, phi: false } = uses[out.index()] else {
                continue;
            };
            if ub != bi || uo <= oi {
                continue;
            }
            rounds[out.index()] = float
                || op.inputs.iter().any(
                    |i| matches!(i, Operand::Value(v) if can_fold[v.index()] && rounds[v.index()]),
                );
            if rounds[out.index()] && rounding_barrier(&block.ops[oi + 1..uo]) {
                continue;
            }
            let mut mc =
                if op.code == OpCode::Load { Some(access_of(ssa, frame, op)) } else { None };
            for inp in &op.inputs {
                if let Operand::Value(v) = inp
                    && can_fold[v.index()]
                {
                    mc = join_access(mc, folded_mem[v.index()]);
                }
            }
            if let Some(acc) = mc
                && mem_barrier(ssa, &block.ops, frame, oi, uo, acc)
            {
                continue;
            }
            let d = op
                .inputs
                .iter()
                .filter_map(|inp| match inp {
                    Operand::Value(v) if can_fold[v.index()] => Some(depth[v.index()]),
                    _ => None,
                })
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            if d > MAX_FOLD_DEPTH {
                continue;
            }
            depth[out.index()] = d;
            can_fold[out.index()] = true;
            folded_mem[out.index()] = mc;
        }
    }
    can_fold
}

pub(super) fn alias_of(frame: &Frame, addr: Option<&Operand>) -> AliasClass {
    match addr {
        Some(Operand::Value(v)) => match frame.rel.get(v.index()) {
            Some(Rel::Known(k)) => AliasClass::Frame { offset: *k },
            _ => AliasClass::Unknown,
        },
        Some(Operand::Const { value, .. }) => AliasClass::Global { addr: *value },
        _ => AliasClass::Unknown,
    }
}

pub(super) fn param_named(c: Confidence) -> bool {
    matches!(c, Confidence::Confirmed | Confidence::Hypothesis)
}

pub(super) fn frame_var_name(offset: i64) -> String {
    if offset < 0 { format!("s_m{}", offset.unsigned_abs()) } else { format!("s{offset}") }
}

/// Доступ к памяти для барьера свёртки (DQ-25): класс псевдонима и
/// полуинтервал байт `[lo, hi)`. Ширина `0` (неизвестна) — `hi == lo`,
/// такой доступ пересекается с любым того же класса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MemAccess {
    Frame { lo: i64, hi: i64 },
    Global { lo: u64, hi: u64 },
    Unknown,
}

/// Доступ операции `Load`/`Store`: база — класс [`alias_of`], ширина —
/// выход `Load` или значение `Store`.
pub(super) fn access_of(ssa: &SsaFunc, frame: &Frame, op: &SsaOp) -> MemAccess {
    let size = match op.code {
        OpCode::Load => op.output.map_or(0, |o| ssa.values[o.index()].size),
        OpCode::Store => match op.inputs.get(1) {
            Some(Operand::Value(v)) => ssa.values[v.index()].size,
            Some(Operand::Const { size, .. }) => *size,
            None => 0,
        },
        _ => 0,
    };
    match alias_of(frame, op.inputs.first()) {
        AliasClass::Frame { offset } => {
            MemAccess::Frame { lo: offset, hi: offset.saturating_add(i64::from(size)) }
        }
        AliasClass::Global { addr } => {
            MemAccess::Global { lo: addr, hi: addr.saturating_add(u64::from(size)) }
        }
        AliasClass::Unknown => MemAccess::Unknown,
    }
}

/// Пересекаются ли два доступа. Раньше сравнивались только смещения:
/// 8-байтовая запись в `SP-16` и 4-байтовое чтение `SP-12` считались
/// независимыми, и чтение переезжало через запись.
pub(super) fn aliases(a: MemAccess, b: MemAccess) -> bool {
    fn overlap<T: Ord + Copy>(alo: T, ahi: T, blo: T, bhi: T) -> bool {
        // Неизвестная ширина (пустой интервал) — пересечение.
        alo == ahi || blo == bhi || (alo < bhi && blo < ahi)
    }
    match (a, b) {
        (MemAccess::Unknown, _) | (_, MemAccess::Unknown) => true,
        (MemAccess::Frame { lo: al, hi: ah }, MemAccess::Frame { lo: bl, hi: bh }) => {
            overlap(al, ah, bl, bh)
        }
        (MemAccess::Global { lo: al, hi: ah }, MemAccess::Global { lo: bl, hi: bh }) => {
            overlap(al, ah, bl, bh)
        }
        // Кадр и глобал не пересекаются (как и до DQ-25).
        _ => false,
    }
}

/// Доступы свёрнутого дерева: один класс — оболочка интервалов, разные —
/// `Unknown`.
pub(super) fn join_access(a: Option<MemAccess>, b: Option<MemAccess>) -> Option<MemAccess> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(MemAccess::Frame { lo: al, hi: ah }), Some(MemAccess::Frame { lo: bl, hi: bh })) => {
            Some(MemAccess::Frame { lo: al.min(bl), hi: ah.max(bh) })
        }
        (
            Some(MemAccess::Global { lo: al, hi: ah }),
            Some(MemAccess::Global { lo: bl, hi: bh }),
        ) => Some(MemAccess::Global { lo: al.min(bl), hi: ah.max(bh) }),
        _ => Some(MemAccess::Unknown),
    }
}

/// Whether one of `ops` may change how floating-point operations round.
fn rounding_barrier(ops: &[SsaOp]) -> bool {
    ops.iter().any(|op| match op.code {
        OpCode::Call | OpCode::CallInd => true,
        OpCode::Intrinsic(id) => !vect_lift::x86::is_value(id),
        _ => false,
    })
}

pub(super) fn mem_barrier(
    ssa: &SsaFunc,
    ops: &[SsaOp],
    frame: &Frame,
    from: usize,
    to: usize,
    acc: MemAccess,
) -> bool {
    for op in &ops[from + 1..to] {
        match op.code {
            OpCode::Call | OpCode::CallInd => return true,
            OpCode::Store | OpCode::Load if aliases(acc, access_of(ssa, frame, op)) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Values loaded from a constant cell → the cell's address (`call [slot]`
/// of an import: the lifter puts `[disp32]` as `Copy const`, then `Load`).
pub fn slot_loads(ssa: &SsaFunc) -> vect_ir::ImageHashMap<vect_ir::ValueId, u64> {
    let mut consts: vect_ir::ImageHashMap<vect_ir::ValueId, u64> = Default::default();
    for o in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if let (OpCode::Copy, Some(out), Some(Operand::Const { value, .. })) =
            (o.code, o.output, o.inputs.first())
        {
            consts.insert(out, *value);
        }
    }
    let mut loads = vect_ir::ImageHashMap::default();
    for o in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if o.code != OpCode::Load {
            continue;
        }
        let addr = match o.inputs.first() {
            Some(Operand::Const { value, .. }) => Some(*value),
            Some(Operand::Value(v)) => consts.get(v).copied(),
            None => None,
        };
        if let (Some(out), Some(addr)) = (o.output, addr) {
            loads.insert(out, addr);
        }
    }
    loads
}
