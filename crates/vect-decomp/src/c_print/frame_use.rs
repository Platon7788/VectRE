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
//! служебная: в слот кадра, который печатаемый C не читает и чей адрес не
//! берёт (сохранённый `esp` SEH, `push` адреса под аргумент, который вызов
//! получает своим выражением). Записи в память вне кадра печатаются всегда.
use super::*;

/// Слоты кадра печатаемого C и служебные записи. Считается до печати, по
/// тем же правилам, что печать ([`emit_leaf`], [`emit_expr_inner`]).
#[derive(Default)]
pub(super) struct FrameUse {
    /// Byte storage for accesses whose scalar slots would lose aliasing.
    pub memory: memory::Memory,
    /// Слот → наибольшая ширина доступа: объявления ([`emit_frame_slots`]).
    pub slots: BTreeMap<i64, u16>,
    /// Слоты, которые C читает (`Load` с доказанным смещением).
    read: HashSet<i64>,
    /// Смещения, чей адрес печать выводит `&слот`.
    pub taken: BTreeSet<i64>,
    /// Слоты, в которые пишутся только служебные адреса стека (не читаются,
    /// адрес не взят).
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
/// мёртв для C ([`FrameUse`]). Без сведений о чтениях — по одному виду
/// записи (для оценки цены дерева при структурировании).
pub(crate) fn frame_address_store(high: &HighFunc, s: &Stmt, abi: &Abi) -> Option<i64> {
    match s {
        Stmt::Store { addr, val, class, .. } if expr_is_sp_fp(high, *val, abi) => {
            frame_slot(high, *addr, *class, abi)
        }
        _ => None,
    }
}

impl FrameUse {
    pub(super) fn find(high: &HighFunc, st: &Structured, abi: &Abi) -> FrameUse {
        let mut fu = FrameUse::default();
        let Some(root) = st.root else { return fu };
        // (слот, ширина, пишется адрес стека)
        let mut stores: Vec<(i64, u16, bool)> = Vec::new();
        for id in regions_preorder(st, root) {
            match *st.region(id) {
                Region::If { cond, .. }
                | Region::While { cond, .. }
                | Region::DoWhile { cond, .. } => fu.walk(high, abi, cond),
                Region::For { init, cond, step, .. } => {
                    for e in init.into_iter().chain([cond]).chain(step) {
                        fu.walk(high, abi, e);
                    }
                }
                Region::Switch { val, dispatch, .. } => {
                    fu.walk(high, abi, val);
                    if let Some(b) = dispatch.and_then(|d| high.block(d)) {
                        for s in b.stmts.iter().filter(|s| matches!(s, Stmt::Assign { .. })) {
                            fu.stmt(high, abi, s, &mut stores);
                        }
                    }
                }
                // `return` печатает значение возврата выхода из SSA, не
                // машинную цель `ret` (чтение слота адреса возврата); своё
                // выражение — только у High без блоков ([`control::emit_return`]).
                Region::Return { val: Some(e) } if high.blocks.is_empty() => fu.walk(high, abi, e),
                Region::JumpInd { target: e } => fu.walk(high, abi, e),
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
        let live = |k: i64, fu: &FrameUse| fu.read.contains(&k) || fu.taken.contains(&k);
        for &(k, _, address) in &stores {
            if address && !live(k, &fu) {
                fu.dead_address_slots.insert(k);
            }
        }
        fu.stored = stores.iter().map(|&(k, size, _)| (k, size)).collect();
        for (k, size, address) in stores {
            if address && fu.dead_address_slots.contains(&k) {
                continue;
            }
            fu.slots.entry(k).and_modify(|s| *s = (*s).max(size)).or_insert(size);
            fu.memory.access(k, size);
        }
        fu.saves = saves::Saves::find(high, st, abi, &fu.taken);
        for var in &high.vars {
            if let VarOrigin::Frame { offset } = var.origin {
                fu.memory.snapshot(offset);
            }
        }
        fu.memory.build(&fu.slots, &fu.taken);
        fu
    }

    fn stmt(&mut self, high: &HighFunc, abi: &Abi, s: &Stmt, stores: &mut Vec<(i64, u16, bool)>) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                if !is_sp_fp_id(high, *dst, abi) {
                    self.walk(high, abi, *src);
                }
            }
            Stmt::Store { addr, val, size, class, .. } => {
                match frame_slot(high, *addr, *class, abi) {
                    Some(k) => stores.push((k, *size, expr_is_sp_fp(high, *val, abi))),
                    None => self.walk(high, abi, *addr),
                }
                self.walk(high, abi, *val);
            }
            Stmt::Call { target, args, addr, .. } => {
                if let CallTarget::Indirect(e) = target {
                    self.walk(high, abi, *e);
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
                    self.walk(high, abi, a);
                }
            }
            // Условия, возврат и цель перехода печатают регионы дерева.
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
        }
    }

    /// Слоты выражения: стеком, каждый узел один раз.
    fn walk(&mut self, high: &HighFunc, abi: &Abi, id: ExprId) {
        let mut stack = vec![id];
        let mut seen = HashSet::new();
        while let Some(e) = stack.pop() {
            if !seen.insert(e) {
                continue;
            }
            if let Some(k) = stack_address(high, e, abi) {
                self.taken.insert(k);
                self.slots.entry(k).or_insert(abi.ptr);
                continue;
            }
            match *high.expr(e) {
                ExprKind::Const { .. } | ExprKind::Var(_) => {}
                ExprKind::Op { .. } => liveness::printed_operands(high, e, abi, &mut stack),
                ExprKind::Load { addr, size, class } => match frame_slot(high, addr, class, abi) {
                    Some(o) => {
                        self.read.insert(o);
                        self.memory.access(o, size);
                        self.slots.entry(o).and_modify(|s| *s = (*s).max(size)).or_insert(size);
                    }
                    None => stack.push(addr),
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
