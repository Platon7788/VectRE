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
mod carry;
mod indexed;
mod stepped;
mod va;
pub(super) use carry::{may_point_into_frame, single_defs};
pub(super) use va::Declared;

/// A frame-slot store: `(slot, width, a stack address is written, its
/// offset when proven, it is the bare stack pointer)`.
type Store = (i64, u16, bool, Option<i64>, bool);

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
    /// An escaping value whose frame offset is not proven exactly
    /// ([`Escaped::wild`]).
    wild: bool,
    /// Indexed frame accesses ([`Self::indexed_access`]): each object is
    /// widened like an escape's.
    indexed: Vec<indexed::Indexed>,
    /// The frame's object of each indexed load's address node
    /// ([`indexed::load_addresses`]).
    indexed_addrs: Vec<(usize, Option<crate::frame::IndexedObject>)>,
    /// The base of an indexed access whose object the C does not hold
    /// ([`Self::unbounded_index`]): the printer refuses.
    pub unbounded_index: Option<i64>,
    /// A keyed indexed access whose address is no stack term plus an index
    /// ([`indexed::indexed_base`]) nor a loop's pointer
    /// ([`stepped::stepped_pointer`]): its frame object's base.
    unmatched_index: Option<i64>,
    /// Every definition of each variable ([`stepped::all_defs`]).
    var_defs: HashMap<VarId, Option<Vec<ExprId>>>,
    /// Variables assigned once → the value ([`carry::single_defs`]): the
    /// mask of a lifted `cmov` select, an address difference.
    defs: HashMap<VarId, ExprId>,
    /// The escape set of the printed C ([`Escaped`]): the objects others may
    /// write, and whether some escape has no proven offset.
    pub escaped: Escaped,
    /// Слоты, в которые пишутся только служебные адреса стека (не читаются,
    /// адрес не взят, ни один адрес кадра не ушёл).
    dead_address_slots: HashSet<i64>,
    /// Слоты сохранения callee-saved ([`saves::Saves`]).
    pub saves: saves::Saves,
    /// An escaped incoming-argument offset of the `va_start` shape
    /// ([`va::va_start`]): the callee reads on into the caller's stack
    /// arguments, which the C does not hold, so the printer refuses
    /// ([`memory::declarations`]).
    pub va_start: Option<i64>,
    /// Переменные, чистые присваивания которых C не читает ([`dead::find`]).
    pub dead: HashSet<VarId>,
    /// Все записи в слоты кадра: `(смещение, ширина)`.
    pub stored: Vec<(i64, u16)>,
    /// Слот стекового параметра, который C только читает, → номер
    /// параметра: печать пишет `aN`, без слота-копии
    /// ([`FrameUse::bind_params`]).
    pub params: HashMap<i64, usize>,
    /// Stack parameter variables whose one definition reads their slot
    /// unchanged ([`FrameUse::pristine_param_loads`]).
    pub pristine: HashSet<VarId>,
}

/// The escape set of the printed C, computed once by [`FrameUse::find`]:
/// the C arrays are widened by it ([`memory::Memory::escape_tops`]), and a
/// parameter slot it reaches keeps no entry value
/// ([`super::param_copies::untouched_arg_slots`],
/// [`super::param_proof`] `holds_own_struct`, [`FrameUse::bind_params`]) —
/// one analysis, however the address is carried (a select, a store to
/// memory, a call argument).
#[derive(Clone, Debug, Default)]
pub(super) struct Escaped {
    /// Escaped offset → how far its object reaches ([`escape_tops`]).
    pub objects: BTreeMap<i64, memory::Top>,
    /// Some escaping value has no exactly proven frame offset: a stack
    /// variable without a proven offset, or an address moved by an unknown
    /// amount (`&buf[i]`, a non-select `x & m`, a sum of two values, a select
    /// by a mask that is no predicate).
    ///
    /// One rule: whoever gets it may reach any slot, so no slot keeps its
    /// entry value past it — every consumer that names a slot's value by a
    /// parameter asks [`Self::reaches`]: [`FrameUse::bind_params`],
    /// [`super::param_copies::untouched_arg_slots`], [`super::param_proof`]
    /// `holds_own_struct`. The C layout follows C's object rules instead:
    /// its base object is widened as usual ([`escape_tops`]) and no other
    /// slot joins an array for it — `&buf[i]` stays inside `buf`, and a
    /// callee stepping out of the base object is the accepted risk of a
    /// negative index ([`FrameUse::walk`]). For the same reason a wild escape
    /// does not feed the bare-stack-pointer fixpoint of [`FrameUse::find`]: a
    /// saved SP outside every escaped object is reached only by stepping out
    /// of one. A stack variable without a proven offset has no slot name at
    /// all: the printer names its value as lost (an undefined read,
    /// [`super::defined`]), not as a slot.
    pub wild: bool,
}

impl Escaped {
    /// Whether a callee may write a byte of `[off, off + size)` through an
    /// escaped address: the bytes lie in an escaped object, or some escape's
    /// offset is not proven ([`Self::wild`]).
    pub(super) fn reaches(&self, off: i64, size: i64) -> bool {
        let end = off.saturating_add(size.max(1));
        self.wild
            || self
                .objects
                .iter()
                .any(|(&e, top)| e < end && off < top.offset().max(e.saturating_add(1)))
    }
}

/// `s` is a store folded into a tail call's argument
/// ([`HighFunc::tail_arg_stores`]) that evaluates no division that may
/// trap: elided, the call's argument stands for the value, read at the call
/// — past what runs between — so a division's trap would move or vanish.
pub(super) fn tail_arg_store(high: &HighFunc, s: &Stmt) -> bool {
    let Stmt::Store { addr, val, addr_insn, .. } = s else { return false };
    high.tail_arg_stores.binary_search(addr_insn).is_ok()
        && [*addr, *val].into_iter().all(|e| {
            let mut found = Vec::new();
            crate::high::division::divisions(high, e, true, &mut found).is_some()
                && found.is_empty()
        })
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
/// Only the SP register's own version qualifies (`LiveOut { sp }`, the x86
/// `esp` of `mov [ebp-18h], esp`). A High temporary without a register is
/// as often the address of a local (`v6 = v5 + 8` of [`crate::high`]
/// `close_over_assigns`, an x64 `lea` copy) as the SP after `sub rsp`, and
/// after copy propagation nothing tells the two apart: it escapes. And the
/// exemption holds only while the slot it is stored into lies outside every
/// escaped object ([`FrameUse::find`]): stored inside one, the callee reaches
/// the saved pointer through that object.
fn bare_stack_pointer(high: &HighFunc, val: ExprId, abi: &Abi) -> bool {
    let ExprKind::Var(v) = *high.expr(val) else { return false };
    high.is_stack_var(v, abi)
        && high.vars.get(v.index()).is_some_and(
            |x| matches!(x.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset),
        )
}

impl FrameUse {
    /// `prologue`: the copies run once at entry
    /// ([`crate::out_of_ssa::OutOfSsa::prologue`]); `sig` and `declared`
    /// (the PDB prototype) tell the named parameters ([`va::va_start`]).
    pub(super) fn find(
        high: &HighFunc,
        st: &Structured,
        abi: &Abi,
        returns: &[VarId],
        prologue: &[Stmt],
        sig: &Signature,
        declared: Declared,
    ) -> FrameUse {
        let mut fu = FrameUse {
            defs: single_defs(high, prologue),
            var_defs: stepped::all_defs(high, prologue),
            indexed_addrs: indexed::load_addresses(high),
            ..FrameUse::default()
        };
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
            && !stores.iter().any(|&(k, size, address, ..)| address && live(k, size));
        let mut escapes = fu.escapes.clone();
        // Bare stack pointers stored: `(slot, value)`, escaping only into an
        // escaped object (below) — or when the C reads the slot back: the
        // value read is then out of this analysis' sight (`p = saved; g(p)`).
        // Restoring SP from it (`mov esp, [ebp-18h]`) prints nothing and
        // reads no slot ([`FrameUse::stmt`]).
        let read_back = |k: i64, size: u16| {
            let end = k.saturating_add(i64::from(size.max(1)));
            fu.read.iter().any(|(&o, &w)| o < end && k < o.saturating_add(i64::from(w.max(1))))
        };
        let mut bare = Vec::new();
        for &(k, size, _, value, is_bare) in stores.iter().filter(|s| s.2) {
            match value {
                _ if elide => _ = fu.dead_address_slots.insert(k),
                Some(v) if is_bare && !read_back(k, size) => bare.push((k, v)),
                Some(v) => _ = escapes.insert(v),
                None => {}
            }
        }
        fu.stored = stores.iter().map(|&(k, size, ..)| (k, size)).collect();
        for (k, size, address, ..) in stores {
            if address && fu.dead_address_slots.contains(&k) {
                continue;
            }
            fu.slots.entry(k).and_modify(|s| *s = (*s).max(size)).or_insert(size);
            fu.memory.access(k, size);
        }
        let spilled = va::own_spills(high, abi);
        // A bare stack pointer stored into an escaped object is reachable
        // through it: it escapes too, and its own object may take in more
        // slots — until no stored one lies inside an object.
        let objects = loop {
            let mut objects = escape_tops(high, abi, &escapes, &fu.saves, &fu.slots, &spilled);
            fu.indexed_tops(high, abi, &spilled, &mut objects);
            let inside = |k: i64| objects.iter().any(|(&e, top)| e <= k && k < top.offset());
            let before = escapes.len();
            escapes.extend(bare.iter().filter(|&&(k, _)| inside(k)).map(|&(_, v)| v));
            if escapes.len() == before {
                break objects;
            }
        };
        for var in &high.vars {
            if let VarOrigin::Frame { offset } = var.origin {
                fu.memory.snapshot(offset);
            }
        }
        fu.escaped = Escaped { objects: objects.clone(), wild: fu.wild };
        fu.va_start = va::va_start(
            high,
            abi,
            &escapes,
            &spilled,
            sig,
            prologue,
            declared,
            &fu.escaped,
            &fu.defs,
        );
        fu.memory.escape_tops(objects.clone());
        fu.memory.build(&fu.slots, &fu.taken);
        fu.unbounded_index = fu.unbounded_index(&objects);
        fu
    }

    fn stmt(&mut self, high: &HighFunc, abi: &Abi, s: &Stmt, stores: &mut Vec<Store>) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if !is_sp_fp_id(high, *dst, abi) {
                    self.walk(high, abi, *src, true);
                }
            }
            // A store folded into a tail call's argument
            // ([`tail_arg_store`]) is not printed: its slot is no local of
            // this function; the value is the call's argument.
            Stmt::Store { val, .. } if tail_arg_store(high, s) => {
                self.walk(high, abi, *val, true);
            }
            Stmt::Store { addr, val, size, class, addr_insn } => {
                match frame_slot(high, *addr, *class, abi) {
                    Some(k) if expr_is_sp_fp(high, *val, abi) => {
                        // `&слот` of the value: taken (printed if the store
                        // is), an escape only if the store is printed — and
                        // the bare stack pointer ([`bare_stack_pointer`])
                        // only stored into an escaped object.
                        let value = stack_address(high, *val, abi);
                        let bare = bare_stack_pointer(high, *val, abi);
                        stores.push((k, *size, true, value, bare));
                        if let Some(v) = value {
                            self.take(v, abi, false);
                            return;
                        }
                    }
                    Some(k) => stores.push((k, *size, false, None, false)),
                    None => {
                        self.indexed_access(
                            high,
                            abi,
                            (*addr, *size),
                            indexed::At::Store(*addr_insn),
                        );
                        self.walk(high, abi, *addr, false);
                    }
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
    /// arithmetic ([`carry::carried_pointer`]: `&buf[i]` = `sp + 16 + i * 4`, an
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
        // its address down, an operation on the way moved it by an unknown
        // amount)
        let mut stack = vec![(id, escaping, 0u64, false)];
        let mut seen = HashSet::new();
        let mut operands = Vec::new();
        while let Some(node @ (e, escaping, slack, moved)) = stack.pop() {
            if !seen.insert(node) {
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
                self.wild |= escaping && moved;
                continue;
            }
            match *high.expr(e) {
                ExprKind::Const { .. } => {}
                // A stack variable without a proven offset reaches others,
                // but which slot it points at is not known.
                ExprKind::Var(v) => self.wild |= escaping && high.is_stack_var(v, abi),
                ExprKind::Op { code, ref args, size } => {
                    // A select (a lifted `cmov`, `y + ((x - y) & m)`, `y ^
                    // ((x ^ y) & m)`) is one of its arms: exactly, by a
                    // predicate mask; otherwise moved by an unknown amount,
                    // and the mask's bits are in the result too.
                    if escaping && let Some(sel) = carry::select(high, abi, &self.defs, code, args)
                    {
                        let moved = moved || !sel.exact;
                        stack.extend(sel.arms.map(|a| (a, true, slack, moved)));
                        stack.push((sel.mask, !sel.exact, 0, moved));
                        continue;
                    }
                    liveness::printed_operands(high, e, abi, &mut operands);
                    for o in operands.drain(..) {
                        // `z ^ ((&a ^ y) & m)`: a select of no known shape.
                        if escaping {
                            let inner = carry::xor_masked(high, abi, &self.defs, code, o);
                            stack.extend(inner.into_iter().map(|x| (x, true, slack, true)));
                        }
                        let carried = escaping
                            .then(|| carry::carried_pointer(high, abi, code, args, size, o))
                            .flatten();
                        let Some(more) = carried else {
                            stack.push((o, false, 0, false));
                            continue;
                        };
                        // `(x - y) & m` not under a `select` (kept in a
                        // variable, or `z + ...`): `0` or the difference, so
                        // either address may be in the result — exactly, by
                        // a predicate mask, as far as this node goes.
                        if let Some((pair, exact)) =
                            carry::masked_difference(high, abi, &self.defs, (code, args), o)
                        {
                            let moved = moved || !exact;
                            stack.extend(pair.map(|a| (a, true, slack, moved)));
                        }
                        let moved = moved || !carry::moves_exactly(high, code, args, o);
                        stack.push((o, true, slack.saturating_add(more), moved));
                    }
                }
                ExprKind::Load { addr, size, class } => match frame_slot(high, addr, class, abi) {
                    Some(o) => {
                        self.read.entry(o).and_modify(|w| *w = (*w).max(size)).or_insert(size);
                        self.memory.access(o, size);
                        self.slots.entry(o).and_modify(|s| *s = (*s).max(size)).or_insert(size);
                    }
                    None => {
                        self.indexed_access(high, abi, (addr, size), indexed::At::Load(e));
                        stack.push((addr, false, 0, false));
                    }
                },
            }
        }
    }

    /// Запись не печатается: сохранение callee-saved, служебная запись
    /// адреса стека в мёртвый слот кадра или запись, только отдающая
    /// хвостовому вызову аргумент ([`HighFunc::tail_arg_stores`]: значение
    /// уже напечатано аргументом вызова).
    pub(super) fn elides_store(&self, high: &HighFunc, s: &Stmt, abi: &Abi) -> bool {
        tail_arg_store(high, s)
            || self.saves.is_save(high, s, abi)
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
    /// assignment as `aN = aN;`, or the load reads the slot before any write
    /// can reach it ([`FrameUse::pristine`]), so `aN` already holds the
    /// value. High names a stack parameter's load read more than once by the
    /// parameter (`mov esi, [ebp+8]` kept in `esi`).
    fn param_reload(&self, high: &HighFunc, dst: VarId, src: ExprId, abi: &Abi) -> bool {
        let VarOrigin::Param { index } = high.vars[dst.index()].origin else { return false };
        let ExprKind::Load { addr, class, .. } = *high.expr(src) else { return false };
        self.pristine.contains(&dst)
            || frame_slot(high, addr, class, abi)
                .is_some_and(|off| self.params.get(&off) == Some(&index))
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
///
/// A home slot holding its own register's spilled entry value (`mov
/// [rsp+16], rdx`) is a parameter, or the start of the `...` that `va_start`
/// hands on together with the caller's stack arguments above the home area
/// (`spilled`, [`va::own_spills`]): its object is no local ending at the home
/// area's end, so it gets no real top either. The aligned region of a
/// realigned frame includes its end [`HighFunc::aligned_end`] itself (one
/// past its top array, [`var_stack_offset`]).
fn escape_tops(
    high: &HighFunc,
    abi: &Abi,
    escaped: &BTreeSet<i64>,
    saves: &saves::Saves,
    slots: &BTreeMap<i64, u16>,
    spilled: &BTreeSet<i64>,
) -> BTreeMap<i64, memory::Top> {
    let ptr = i64::from(abi.ptr);
    let home = ptr..ptr + abi.shadow;
    let known = high.frame_top_known;
    escaped
        .iter()
        .map(|&k| {
            // (end of the region above `k`, it is a real top)
            let (end, real) = match k {
                _ if high.aligned_end.is_some_and(|a| k <= a) => {
                    (high.aligned_end.unwrap_or(0).saturating_add(1), false)
                }
                ..0 => (0, known),
                _ if k < ptr => (ptr, false),
                _ if home.contains(&k) => (home.end, known && !spilled.contains(&k)),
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

#[cfg(test)]
mod tests;
