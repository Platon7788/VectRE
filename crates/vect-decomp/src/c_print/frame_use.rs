//! Слоты кадра в напечатанном C (CS-0): какие объявить, какие читаются,
//! чей адрес уходит из функции, какие записи — служебные записи кадра.
//!
//! Значение, которое кадр доказал адресом стека (`SP входа + k`), печать
//! пишет `(uintN_t)&слот` ([`stack_address`]) — где бы оно ни стояло:
//! аргумент вызова, запись в память (`fs:[0] = &запись SEH`), выражение
//! (`cookie ^ ebp`). Раньше такое значение в записи молча исчезало из C, а в
//! выражении печаталось именем переменной SP/FP без определения.
//!
//! Запись адреса стека не печатается только тогда, когда она доказанно
//! служебная: в слот кадра, который печатаемый C не читает (ни одно чтение
//! не перекрывает его байты) и чей адрес не берёт, — и только в функции, из
//! которой не уходит ни один адрес кадра (ни в вызов, ни в память вне
//! кадра, ни в возврат, ни в арифметику). Ушедший адрес даёт чужому коду
//! объект неизвестных границ — вверх (верх не доказан: перевыровненный
//! кадр, входной аргумент) и вниз (`CONTAINING_RECORD`, `g(&s.b)`), — и
//! любая запись адреса может оказаться его полем. Пропуск записи — только
//! косметика, печать записи верна всегда. Записи в память вне кадра
//! печатаются всегда.
use super::*;

/// A frame-slot store: `(slot, width, a stack address is written, its
/// offset when proven)`.
type Store = (i64, u16, bool, Option<i64>);

/// Слоты кадра печатаемого C и служебные записи. Считается до печати, по
/// тем же правилам, что печать ([`emit_leaf`], [`emit_expr_inner`]).
#[derive(Default)]
pub(super) struct FrameUse {
    /// Byte storage for accesses whose scalar slots would lose aliasing.
    pub memory: memory::Memory,
    /// Слот → наибольшая ширина доступа: объявления ([`emit_frame_slots`]).
    pub slots: BTreeMap<i64, u16>,
    /// Слоты, которые C читает (`Load` с доказанным смещением) → наибольшая
    /// ширина чтения.
    read: BTreeMap<i64, u16>,
    /// Смещения, чей адрес печать выводит `&слот`.
    pub taken: BTreeSet<i64>,
    /// Offsets of [`Self::taken`] whose address others may dereference: a
    /// call argument or target, a value stored outside the frame, returned,
    /// assigned to a variable. Only these widen an area up to its top
    /// ([`escape_tops`]). A stack-address store into a frame slot adds its
    /// value only when the store is printed.
    escapes: BTreeSet<i64>,
    /// Offsets of [`Self::taken`] only computed with — an operand of
    /// arithmetic whose result is no stack address (`cookie ^ rsp`): no
    /// widening, but the value is out of this analysis' sight, so no store
    /// is elided.
    computed: BTreeSet<i64>,
    /// Слоты, в которые пишутся только служебные адреса стека (не читаются,
    /// адрес не взят, ни один адрес кадра не ушёл).
    dead_address_slots: HashSet<i64>,
    /// Слоты сохранения callee-saved ([`saves::Saves`]).
    pub saves: saves::Saves,
    /// Переменные, чистые присваивания которых C не читает ([`dead::find`]).
    pub dead: HashSet<VarId>,
    /// Все записи в слоты кадра: `(смещение, ширина)`.
    pub stored: Vec<(i64, u16)>,
    /// Слот стекового параметра, который C только читает, → номер
    /// параметра: печать пишет `aN`, без слота-копии
    /// ([`FrameUse::bind_params`]).
    pub params: HashMap<i64, usize>,
}

/// Адрес стека с доказанным смещением от SP на входе: `(uintN_t)&слот`.
/// Константа и чтение памяти — не адрес (чтение слота печатается именем).
pub(super) fn stack_address(high: &HighFunc, id: ExprId, abi: &Abi) -> Option<i64> {
    match high.expr(id) {
        ExprKind::Const { .. } | ExprKind::Load { .. } => None,
        _ => stack_offset(high, id, abi),
    }
}

/// Запись адреса стека в слот кадра: печать её не выводит, если слот
/// мёртв для C и ни один адрес кадра не ушёл ([`FrameUse::find`]). Без
/// сведений о чтениях и уходах — по одному виду записи: оценка цены дерева
/// при структурировании считает такую запись служебной всегда, хотя печать
/// выводит её, когда адрес кадра ушёл. Это только оценка размера (цена
/// дерева), не печать и не проверка: недосчёт одного оператора в функции с
/// ушедшим адресом её не делает неверной.
pub(crate) fn frame_address_store(high: &HighFunc, s: &Stmt, abi: &Abi) -> Option<i64> {
    match s {
        Stmt::Store { addr, val, class, .. } if expr_is_sp_fp(high, *val, abi) => {
            frame_slot(high, *addr, *class, abi)
        }
        _ => None,
    }
}

/// The stored value is the current stack pointer itself (`mov [ebp-18h],
/// esp`, the `SavedEsp` of an x86 EH3/EH4 or C++ EH registration), not the
/// address of a local (`lea`). Its store is printed and keeps its slot live,
/// but it widens no object: SP points at the lowest live byte of the frame,
/// and the code that reads the saved value (the SEH handler restoring `esp`)
/// does not reach through it into a local. An object starting at that byte
/// is accessed by the function itself, and its own escaping address widens
/// it. Counting the saved SP as an escape would make every `__try` function
/// one byte array from the frame bottom up to the nearest save.
///
/// The value is a variable the frame proved a stack address that is the SP
/// register's own version or a High temporary without a register (x64
/// `v1 = rsp - 56`, the SP after `sub rsp`); an `lea` of a local lands in its
/// destination register (`LiveOut { rax }`) or stays an expression.
fn bare_stack_pointer(high: &HighFunc, val: ExprId, abi: &Abi) -> bool {
    let ExprKind::Var(v) = *high.expr(val) else { return false };
    high.is_stack_var(v, abi)
        && high.vars.get(v.index()).is_some_and(|x| match x.origin {
            VarOrigin::LiveOut { slot } => slot == abi.sp.offset,
            VarOrigin::Scratch => true,
            VarOrigin::Param { .. } | VarOrigin::Frame { .. } => false,
        })
}

impl FrameUse {
    pub(super) fn find(high: &HighFunc, st: &Structured, abi: &Abi, returns: &[VarId]) -> FrameUse {
        let mut fu = FrameUse::default();
        let Some(root) = st.root else { return fu };
        // (слот, ширина, пишется адрес стека, его смещение)
        let mut stores: Vec<Store> = Vec::new();
        for id in regions_preorder(st, root) {
            match *st.region(id) {
                Region::If { cond, .. }
                | Region::While { cond, .. }
                | Region::DoWhile { cond, .. } => fu.walk(high, abi, cond, false),
                Region::For { init, cond, step, .. } => {
                    fu.walk(high, abi, cond, false);
                    for e in init.into_iter().chain(step) {
                        fu.walk(high, abi, e, true);
                    }
                }
                Region::Switch { val, dispatch, .. } => {
                    fu.walk(high, abi, val, false);
                    if let Some(b) = dispatch.and_then(|d| high.block(d)) {
                        for s in b.stmts.iter().filter(|s| matches!(s, Stmt::Assign { .. })) {
                            fu.stmt(high, abi, s, &mut stores);
                        }
                    }
                }
                // `return` печатает значение возврата выхода из SSA, не
                // машинную цель `ret` (чтение слота адреса возврата); своё
                // выражение — только у High без блоков ([`control::emit_return`]).
                Region::Return { val: Some(e) } if high.blocks.is_empty() => {
                    fu.walk(high, abi, e, true);
                }
                Region::JumpInd { target: e } => fu.walk(high, abi, e, true),
                Region::Leaf(bid) => {
                    if let Some(b) = high.block(bid) {
                        for s in &b.stmts {
                            fu.stmt(high, abi, s, &mut stores);
                        }
                    }
                }
                Region::Seq(_)
                | Region::Opaque { .. }
                | Region::Break
                | Region::Continue
                | Region::Goto(_)
                | Region::Return { .. } => {}
            }
        }
        // `return` prints a returned stack address as `&слот`
        // ([`control::emit_return`]): the caller gets it.
        for &v in returns {
            if let Some(k) = var_stack_offset(high, v, abi, 0) {
                fu.take(k, abi, true);
            }
        }
        fu.saves = saves::Saves::find(high, st, abi, &fu.taken);
        // A stack-address store is bookkeeping only in a function no frame
        // address leaves: whoever gets an address may read any slot — above
        // it up to a top not always known, below it (`CONTAINING_RECORD`).
        // Otherwise every such store is printed, and its value leaves too.
        let live = |k: i64, size: u16| {
            let end = k.saturating_add(i64::from(size.max(1)));
            fu.read.iter().any(|(&o, &w)| o < end && k < o.saturating_add(i64::from(w.max(1))))
                || fu.taken.range(k..end).next().is_some()
        };
        let elide = fu.escapes.is_empty()
            && fu.computed.is_empty()
            && !stores.iter().any(|&(k, size, address, _)| address && live(k, size));
        let mut escapes = fu.escapes.clone();
        for &(k, _, _, value) in stores.iter().filter(|s| s.2) {
            match value {
                _ if elide => _ = fu.dead_address_slots.insert(k),
                Some(v) => _ = escapes.insert(v),
                None => {}
            }
        }
        fu.stored = stores.iter().map(|&(k, size, ..)| (k, size)).collect();
        for (k, size, address, _) in stores {
            if address && fu.dead_address_slots.contains(&k) {
                continue;
            }
            fu.slots.entry(k).and_modify(|s| *s = (*s).max(size)).or_insert(size);
            fu.memory.access(k, size);
        }
        let objects = escape_tops(high, abi, &escapes, &fu.saves, &fu.slots);
        for var in &high.vars {
            if let VarOrigin::Frame { offset } = var.origin {
                fu.memory.snapshot(offset);
            }
        }
        fu.memory.escape_tops(objects);
        fu.memory.build(&fu.slots, &fu.taken);
        fu
    }

    fn stmt(&mut self, high: &HighFunc, abi: &Abi, s: &Stmt, stores: &mut Vec<Store>) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if !is_sp_fp_id(high, *dst, abi) {
                    self.walk(high, abi, *src, true);
                }
            }
            Stmt::Store { addr, val, size, class, .. } => {
                match frame_slot(high, *addr, *class, abi) {
                    Some(k) if expr_is_sp_fp(high, *val, abi) => {
                        // `&слот` of the value: taken (printed if the store
                        // is), an escape only if the store is printed — and
                        // never the bare stack pointer ([`bare_stack_pointer`]).
                        let value = stack_address(high, *val, abi);
                        let escape = value.filter(|_| !bare_stack_pointer(high, *val, abi));
                        stores.push((k, *size, true, escape));
                        if let Some(v) = value {
                            self.take(v, abi, false);
                            return;
                        }
                    }
                    Some(k) => stores.push((k, *size, false, None)),
                    None => self.walk(high, abi, *addr, false),
                }
                self.walk(high, abi, *val, true);
            }
            Stmt::Call { target, args, addr, .. } => {
                if let CallTarget::Indirect(e) = target {
                    self.walk(high, abi, *e, true);
                }
                for (i, &a) in args.iter().enumerate() {
                    // A callee filling `n` bytes through `&slot` (`OutParam`):
                    // the slot spans them, so the bytes read later are the
                    // same storage the call writes, not separate scalars.
                    if let Some(k) = stack_address(high, a, abi)
                        && let Some(&(.., n)) =
                            high.callee_writes.iter().find(|w| (w.0, w.1) == (*addr, i))
                    {
                        self.slots.entry(k).and_modify(|s| *s = (*s).max(n)).or_insert(n);
                    }
                    self.walk(high, abi, a, true);
                }
            }
            // Условия, возврат и цель перехода печатают регионы дерева.
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
        }
    }

    /// `&k` is printed; others get it (`escapes`) or it is only computed
    /// with ([`Self::computed`]).
    fn take(&mut self, k: i64, abi: &Abi, escapes: bool) {
        self.taken.insert(k);
        self.slots.entry(k).or_insert(abi.ptr);
        if escapes {
            self.escapes.insert(k);
        }
    }

    /// Слоты выражения: стеком, каждый узел один раз. `escaping`: the value
    /// of `id` itself reaches others (a call argument, a stored value); an
    /// operand of arithmetic or a dereferenced address does not.
    ///
    /// An escaping value computed from a stack address by pointer-preserving
    /// arithmetic ([`carried_pointer`]: `&buf[i]` = `sp + 16 + i * 4`, an
    /// over-aligned local `(sp + 63) & -64`, the low part of the address)
    /// is still that address: its stack base escapes and is widened up to
    /// its top like `&buf` itself. An `and` mask may round the address down
    /// below the base, by at most the mask's low bits (`slack`): the bytes
    /// from `base - slack` escape too. A negative index may also reach below
    /// the base — the same accepted risk as a callee stepping back from a
    /// direct `&field` (`CONTAINING_RECORD`): the bytes below are not part
    /// of the widened object.
    fn walk(&mut self, high: &HighFunc, abi: &Abi, id: ExprId, escaping: bool) {
        // (node, its value reaches others, bytes an `and` mask may round
        // its address down)
        let mut stack = vec![(id, escaping, 0u64)];
        let mut seen = HashSet::new();
        let mut operands = Vec::new();
        while let Some((e, escaping, slack)) = stack.pop() {
            if !seen.insert((e, escaping, slack)) {
                continue;
            }
            if let Some(k) = stack_address(high, e, abi) {
                self.take(k, abi, escaping);
                if escaping && slack > 0 {
                    self.take(k.saturating_sub(slack as i64), abi, true);
                }
                if !escaping {
                    self.computed.insert(k);
                }
                continue;
            }
            match *high.expr(e) {
                ExprKind::Const { .. } | ExprKind::Var(_) => {}
                ExprKind::Op { code, ref args, size } => {
                    liveness::printed_operands(high, e, abi, &mut operands);
                    for o in operands.drain(..) {
                        let carried = escaping
                            .then(|| carried_pointer(high, abi, code, args, size, o))
                            .flatten();
                        stack.push(match carried {
                            Some(more) => (o, true, slack.saturating_add(more)),
                            None => (o, false, 0),
                        });
                    }
                }
                ExprKind::Load { addr, size, class } => match frame_slot(high, addr, class, abi) {
                    Some(o) => {
                        self.read.entry(o).and_modify(|w| *w = (*w).max(size)).or_insert(size);
                        self.memory.access(o, size);
                        self.slots.entry(o).and_modify(|s| *s = (*s).max(size)).or_insert(size);
                    }
                    None => stack.push((addr, false, 0)),
                },
            }
        }
    }

    /// Запись не печатается: сохранение callee-saved или служебная запись
    /// адреса стека в мёртвый слот кадра.
    pub(super) fn elides_store(&self, high: &HighFunc, s: &Stmt, abi: &Abi) -> bool {
        self.saves.is_save(high, s, abi)
            || frame_address_store(high, s, abi)
                .is_some_and(|k| self.dead_address_slots.contains(&k))
    }

    /// Присваивание не печатается: переменная — адрес стека (печать пишет
    /// `&слот` на месте чтения) или восстановление callee-saved.
    pub(super) fn elides_assign(
        &self,
        high: &HighFunc,
        dst: VarId,
        src: ExprId,
        abi: &Abi,
    ) -> bool {
        is_sp_fp_id(high, dst, abi)
            || self.saves.is_restore(high, dst, src, abi)
            || (self.dead.contains(&dst) && identities::pure(high, src))
            || self.param_reload(high, dst, src, abi)
    }

    /// `aN = <read of aN's own stack slot>`: the slot is bound to the
    /// parameter ([`FrameUse::params`]), so the read prints as `aN` and the
    /// assignment as `aN = aN;`. High names a stack parameter's load read
    /// more than once by the parameter (`mov esi, [ebp+8]` kept in `esi`).
    fn param_reload(&self, high: &HighFunc, dst: VarId, src: ExprId, abi: &Abi) -> bool {
        let VarOrigin::Param { index } = high.vars[dst.index()].origin else { return false };
        let ExprKind::Load { addr, class, .. } = *high.expr(src) else { return false };
        frame_slot(high, addr, class, abi).is_some_and(|off| self.params.get(&off) == Some(&index))
    }
}

/// Largest alignment slack of an `and` mask that still keeps an escaping
/// address a stack address ([`carried_pointer`]): page alignment.
const MAX_ALIGN_SLACK: u64 = 0xfff;

/// Operand `o` of `code(args)` carries the result's address — the result is
/// that address moved by an offset, a part of it or rounded — and by how
/// many bytes the operation may move it down (an `and` mask). `None`: the
/// result is no address of `o` (`cookie ^ rsp`, `*`, `/`, shifts,
/// comparisons, `stack - stack`, the subtrahend of `-`, the high part of a
/// `piece`, a mask that is no alignment).
fn carried_pointer(
    high: &HighFunc,
    abi: &Abi,
    code: OpCode,
    args: &[ExprId],
    size: u16,
    o: ExprId,
) -> Option<u64> {
    let first = args.first() == Some(&o);
    match code {
        OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::IntAdd | OpCode::IntOr => {
            Some(0)
        }
        // A difference of two stack addresses is an integer.
        OpCode::IntSub => {
            (first && !args.get(1).is_some_and(|&b| expr_is_sp_fp(high, b, abi))).then_some(0)
        }
        OpCode::SubPiece => {
            (first && args.get(1).and_then(|&k| as_const(high, k)) == Some(0)).then_some(0)
        }
        // `piece(high, low)`: the address is the low part.
        OpCode::Piece => (args.get(1) == Some(&o)).then_some(0),
        OpCode::IntAnd => {
            let mask = as_const(high, args.iter().copied().find(|&a| a != o)?)?;
            let bits = u32::from(size).saturating_mul(8);
            let width = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
            let slack = !mask & width;
            (slack <= MAX_ALIGN_SLACK).then_some(slack)
        }
        _ => None,
    }
}

/// Top of the C object above each escaped offset `k`
/// ([`memory::Top`]).
///
/// A real top ([`memory::Top::Frame`]) — no object starting at `k` reaches
/// past it, whatever the callee writes:
/// - below 0 (the function's own locals): the return address (offset 0) or
///   the nearest callee-saved save slot above;
/// - the home area `[ptr, ptr + shadow)` (Win64 `[8, 40)`), which belongs
///   to the callee and where MSVC places small locals: its end or the
///   nearest save slot above (`mov [rsp+8], rbx`).
///
/// Without one — a frame not counted from SP at entry
/// ([`HighFunc::frame_top_known`]), the return address itself, an incoming
/// stack argument (its object's size is not known here) — the object
/// reaches the end of the highest slot the function itself accesses (load,
/// store, taken address) above `k` in the same region
/// ([`memory::Top::Extent`]): the aligned locals below
/// [`HighFunc::aligned_end`], the entry-counted locals below the return
/// address, the return address, the incoming arguments (above the home
/// area). Every neighbour the function touches above `k` is then a byte of
/// the one C array the callee gets, never a separate C variable keeping a
/// value the callee may have overwritten; the check defines nothing after
/// the call for it ([`crate::c_check::FRAME_TOP`] is not printed). Bytes the
/// callee may write above the extent (saves, the return address, a caller's
/// frame) are bytes the C never reads.
fn escape_tops(
    high: &HighFunc,
    abi: &Abi,
    escaped: &BTreeSet<i64>,
    saves: &saves::Saves,
    slots: &BTreeMap<i64, u16>,
) -> BTreeMap<i64, memory::Top> {
    let ptr = i64::from(abi.ptr);
    let home = ptr..ptr + abi.shadow;
    let known = high.frame_top_known;
    escaped
        .iter()
        .map(|&k| {
            // (end of the region above `k`, it is a real top)
            let (end, real) = match k {
                _ if high.aligned_end.is_some_and(|a| k < a) => {
                    (high.aligned_end.unwrap_or(0), false)
                }
                ..0 => (0, known),
                _ if k < ptr => (ptr, false),
                _ if home.contains(&k) => (home.end, known),
                _ => (i64::MAX, false),
            };
            let end = saves.nearest_above(k).map_or(end, |s| s.min(end));
            let top = if real {
                memory::Top::Frame(end)
            } else {
                let accessed = slots.range(k..end).map(|(&o, &w)| o.saturating_add(i64::from(w)));
                memory::Top::Extent(accessed.max().unwrap_or(k))
            };
            (k, top)
        })
        .collect()
}
