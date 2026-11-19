//! Сохранение и восстановление регистров, которые вызываемый обязан
//! сохранить (CS-0, C-01: класс «копия входного callee-saved»).
//!
//! `push ebx` … `pop ebx` — часть соглашения о вызове, а не данные функции:
//! C, который печатал `s_m8 = v11;` (`v11` — `ebx` на входе) и
//! `v40 = s_m8;`, читал значение, которого C не определяет (VERIFY-1:
//! корпус — 827 пар в полных функциях). Слот кадра — **слот сохранения**,
//! если это доказано целиком: каждая запись в него — значение на входе одного
//! и того же сохраняемого регистра `R` (`abi.nonvolatile`), и каждое чтение —
//! источник присваивания переменной того же `R` (восстановление). Такие
//! записи и восстановления печать не выводит, слот не объявляет. Слот, у
//! которого есть другое чтение (аргумент вызова, выражение) или другая
//! запись, остаётся как есть — его значение тогда честно названо проверкой
//! определённости.
use super::*;

/// Слоты сохранения функции (смещения от SP на входе) и регистр каждого.
#[derive(Default)]
pub(super) struct Saves {
    slots: HashMap<i64, u64>,
}

impl Saves {
    /// Слоты сохранения по High (выход из SSA уже сделан: то, что печатается).
    /// `taken` — слоты, чей адрес печать выводит (`&слот`): слот, адрес
    /// которого ушёл, — не слот сохранения.
    pub(super) fn find(
        high: &HighFunc,
        st: &Structured,
        abi: &Abi,
        taken: &BTreeSet<i64>,
    ) -> Saves {
        let entry: HashMap<VarId, u64> = high
            .entry_values
            .iter()
            .copied()
            .filter(|&(_, slot)| abi.nonvolatile.iter().any(|r| r.offset == slot))
            .collect();
        if entry.is_empty() {
            return Saves::default();
        }
        // Смещение → регистр всех записей (`None` — запись чего-то другого).
        let mut stores: HashMap<i64, Option<u64>> = HashMap::new();
        // Смещения, у которых есть чтение не в позиции восстановления.
        let mut other_reads: HashSet<i64> = HashSet::new();
        // Смещение → регистры, в которые его восстанавливают.
        let mut restores: HashMap<i64, HashSet<u64>> = HashMap::new();
        let Some(root) = st.root else { return Saves::default() };
        let mut blocks: Vec<BlockId> = Vec::new();
        for id in regions_preorder(st, root) {
            if let Region::Leaf(b) = *st.region(id) {
                blocks.push(b);
            }
            if let Region::Switch { dispatch: Some(d), .. } = *st.region(id) {
                blocks.push(d);
            }
        }
        let mut exprs: Vec<ExprId> = region_exprs(st);
        // Единственное определение переменной: копия входного значения
        // (`v8 = v7; s_m4 = v8;` после выхода из SSA) — тоже вход.
        let mut defs: HashMap<VarId, Option<ExprId>> = HashMap::new();
        for b in blocks.iter().filter_map(|&b| high.block(b)) {
            for s in &b.stmts {
                if let Stmt::Assign { dst, src, .. } = s {
                    defs.entry(*dst).and_modify(|d| *d = None).or_insert(Some(*src));
                }
            }
        }
        for b in blocks.iter().filter_map(|&b| high.block(b)) {
            for s in &b.stmts {
                match s {
                    Stmt::Store { addr, val, class, .. } => {
                        if let Some(k) = frame_slot(high, *addr, *class, abi) {
                            let reg = entry_reg(high, *val, &entry, &defs);
                            let e = stores.entry(k).or_insert(reg);
                            if *e != reg {
                                *e = None;
                            }
                        } else {
                            exprs.push(*addr);
                        }
                        exprs.push(*val);
                    }
                    Stmt::Assign { dst, src, .. } => match restore_of(high, *dst, *src, abi) {
                        Some((k, reg)) => {
                            restores.entry(k).or_default().insert(reg);
                        }
                        None => exprs.push(*src),
                    },
                    Stmt::Call { target, args, .. } => {
                        if let CallTarget::Indirect(e) = target {
                            exprs.push(*e);
                        }
                        exprs.extend(args.iter().copied());
                    }
                    Stmt::Branch { cond: Some(e), .. }
                    | Stmt::Return { val: Some(e), .. }
                    | Stmt::JumpInd { target: e, .. } => exprs.push(*e),
                    Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
                }
            }
        }
        // Чтения слотов вне восстановлений — по всем выражениям, каждое
        // поддерево один раз.
        let mut seen = HashSet::new();
        while let Some(e) = exprs.pop() {
            if !seen.insert(e) {
                continue;
            }
            match high.expr(e) {
                ExprKind::Load { addr, class, .. } => {
                    if let Some(k) = frame_slot(high, *addr, *class, abi) {
                        other_reads.insert(k);
                    }
                    exprs.push(*addr);
                }
                ExprKind::Op { args, .. } => exprs.extend(args.iter().copied()),
                ExprKind::Const { .. } | ExprKind::Var(_) => {}
            }
        }
        let slots = stores
            .into_iter()
            .filter_map(|(k, reg)| {
                let reg = reg?;
                let back = restores.get(&k).is_none_or(|r| r.len() == 1 && r.contains(&reg));
                (back && !other_reads.contains(&k) && !taken.contains(&k)).then_some((k, reg))
            })
            .collect();
        Saves { slots }
    }

    /// The lowest save slot above `k`: no local object starting at or below
    /// `k` reaches it.
    pub(super) fn nearest_above(&self, k: i64) -> Option<i64> {
        self.slots.keys().copied().filter(|&s| s > k).min()
    }

    /// Слот `k` — слот сохранения.
    pub(super) fn has(&self, k: i64) -> bool {
        self.slots.contains_key(&k)
    }

    /// Запись в слот сохранения (её не печатают).
    pub(super) fn is_save(&self, high: &HighFunc, s: &Stmt, abi: &Abi) -> bool {
        match s {
            Stmt::Store { addr, class, .. } => {
                frame_slot(high, *addr, *class, abi).is_some_and(|k| self.has(k))
            }
            _ => false,
        }
    }

    /// Восстановление из слота сохранения (его не печатают).
    pub(super) fn is_restore(&self, high: &HighFunc, dst: VarId, src: ExprId, abi: &Abi) -> bool {
        !self.slots.is_empty()
            && restore_of(high, dst, src, abi)
                .is_some_and(|(k, reg)| self.slots.get(&k) == Some(&reg))
    }
}

/// Регистр `R`, если `e` — значение сохраняемого `R` на входе (через копию,
/// расширение, младшую часть, переменную с единственным определением).
fn entry_reg(
    high: &HighFunc,
    e: ExprId,
    entry: &HashMap<VarId, u64>,
    defs: &HashMap<VarId, Option<ExprId>>,
) -> Option<u64> {
    let mut e = e;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => match entry.get(v) {
                Some(&reg) => return Some(reg),
                None => (*defs.get(v)?)?,
            },
            ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } => *args.first()?,
            // Младшая часть: `subpiece(x, 0)`.
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.get(1).and_then(|&k| as_const(high, k)) == Some(0) =>
            {
                *args.first()?
            }
            _ => return None,
        };
    }
    None
}

/// `dst = load(слот k)` (x86: `piece(subpiece(старое, 4), load)`), где `dst`
/// — переменная регистра: (k, регистр `dst`).
fn restore_of(high: &HighFunc, dst: VarId, src: ExprId, abi: &Abi) -> Option<(i64, u64)> {
    let VarOrigin::LiveOut { slot } = high.vars.get(dst.index())?.origin else { return None };
    let mut e = src;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Load { addr, class, .. } => {
                return frame_slot(high, *addr, *class, abi).map(|k| (k, slot));
            }
            ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } => *args.first()?,
            ExprKind::Op { code: OpCode::Piece, args, .. } => *args.get(1)?,
            _ => return None,
        };
    }
    None
}

/// Выражения регионов дерева (условия, значение `switch`, `return`, цель
/// перехода).
fn region_exprs(st: &Structured) -> Vec<ExprId> {
    let mut out = Vec::new();
    let Some(root) = st.root else { return out };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                out.push(cond)
            }
            Region::For { init, cond, step, .. } => {
                out.extend(init);
                out.push(cond);
                out.extend(step);
            }
            Region::Switch { val, .. } => out.push(val),
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => out.push(e),
            _ => {}
        }
    }
    out
}
