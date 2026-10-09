//! Executable model of the printed C for the O4-lite oracle.
use super::*;

// ── Модель C для оракула ───────────────────────────────────────────────────

/// Исполнимая модель напечатанного C для `eval_structure`: переменные с
/// присваиваниями — локальные C (`Scratch`, без записи в регистры), SP/FP —
/// как были, пролог — в начале блока входа, значение возврата пишется в
/// регистр возврата перед каждым `Return`. `None` — пролог некуда поставить
/// (у блока входа есть предшественники).
pub fn c_semantics(o: &OutOfSsa, abi: &Abi, ret: Option<Varnode>) -> Option<HighFunc> {
    let mut h = o.high.clone();
    let n = h.vars.len();
    let mut prologue = o.prologue.clone();
    // Точки `m = ⊥`: у машины здесь в `m` — регистр (испорченный вызовом
    // или не писанный с начала функции). Источник — переменная регистра без
    // присваиваний: `eval_*` снимает её на входе и перечитывает после
    // каждого вызова, т. е. это ровно значение регистра в этой точке.
    // Напечатанный C здесь хранит устаревшее — прочитанное названо
    // диагностикой. Вставка — до прочих правок (позиции по `o.high`).
    let mut regs: ImageHashMap<(u64, u16), VarId> = ImageHashMap::default();
    // Номер блока по id (первый, как у поиска по списку): блоки ниже не
    // добавляются и не переставляются.
    let mut block_at: FxHashMap<BlockId, usize> = FxHashMap::default();
    for (i, b) in h.blocks.iter().enumerate() {
        block_at.entry(b.id).or_insert(i);
    }
    let mut sites = o.undef_sites.clone();
    sites.sort_by_key(|s| std::cmp::Reverse(s.at));
    for s in sites {
        let size = var_size(&h.vars[s.var.index()]);
        let src = *regs.entry((s.slot, size)).or_insert_with(|| {
            h.intern_var(
                format!("undef_{:x}_{size}", s.slot),
                TypeHint::Unknown { size },
                VarOrigin::LiveOut { slot: s.slot },
            )
        });
        let e = h.intern(ExprKind::Var(src));
        let stmt = Stmt::Assign { dst: s.var, src: e, addr: 0 };
        match s.block {
            None => prologue.insert(s.at.min(prologue.len()), stmt),
            Some(b) => {
                let &bi = block_at.get(&b)?;
                let at = s.at.min(h.blocks[bi].stmts.len());
                h.blocks[bi].stmts.insert(at, stmt);
            }
        }
    }
    let mut assigned = vec![false; n];
    for b in &h.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, .. } if dst.index() < n => assigned[dst.index()] = true,
                Stmt::Call { ret: Some(r), .. } => assigned[r.index()] = true,
                _ => {}
            }
        }
    }
    for s in &prologue {
        if let Stmt::Assign { dst, .. } = s {
            assigned[dst.index()] = true;
        }
    }
    let sp_fp = |v: &Var| matches!(v.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset || slot == abi.fp.offset);
    for i in 0..n {
        if !assigned[i] || sp_fp(&h.vars[i]) {
            continue;
        }
        match h.vars[i].origin {
            VarOrigin::LiveOut { .. } => h.vars[i].origin = VarOrigin::Scratch,
            VarOrigin::Param { index } => {
                // Параметр, которому присваивают: вход — отдельная переменная.
                let hint = h.vars[i].hint;
                let name = format!("{}_arg", h.vars[i].name);
                let input = h.intern_var(name, hint, VarOrigin::Param { index });
                h.vars[i].origin = VarOrigin::Scratch;
                let e = h.intern(ExprKind::Var(input));
                prologue.insert(0, Stmt::Assign { dst: VarId(i as u32), src: e, addr: 0 });
            }
            _ => {}
        }
    }
    // Результат вызова: синтетика `eval_call` зависит от слота переменной
    // результата. После слияния это может быть локальная C другого слота —
    // принимаем результат во временную исходного слота и копируем.
    for bi in 0..h.blocks.len() {
        let mut si = 0;
        while si < h.blocks[bi].stmts.len() {
            let (ret, addr) = match &h.blocks[bi].stmts[si] {
                Stmt::Call { ret: Some(r), addr, .. } => (*r, *addr),
                _ => {
                    si += 1;
                    continue;
                }
            };
            let Some(&(slot, size)) = o.call_rets.get(&addr) else {
                si += 1;
                continue;
            };
            let t = h.intern_var(
                format!("call_{addr:x}"),
                TypeHint::Unknown { size },
                VarOrigin::LiveOut { slot },
            );
            if let Stmt::Call { ret: r, .. } = &mut h.blocks[bi].stmts[si] {
                *r = Some(t);
            }
            let e = h.intern(ExprKind::Var(t));
            h.blocks[bi].stmts.insert(si + 1, Stmt::Assign { dst: ret, src: e, addr });
            si += 2;
        }
    }
    if !prologue.is_empty() {
        let entry = h.entry?;
        let first = follow_empty(&h, entry);
        let blk = h.blocks.iter().position(|b| b.id == first)?;
        let has_preds = h.blocks.iter().any(|b| b.id != entry && b.succs.contains(&first));
        if has_preds {
            return None;
        }
        let stmts = std::mem::take(&mut h.blocks[blk].stmts);
        h.blocks[blk].stmts = prologue.into_iter().chain(stmts).collect();
    }
    if let Some(r) = ret {
        let out = h.intern_var(
            "ret_out".to_owned(),
            TypeHint::Unknown { size: r.size },
            VarOrigin::LiveOut { slot: r.offset },
        );
        for (&b, &m) in &o.returns {
            let Some(&bi) = block_at.get(&b) else { continue };
            let Some(at) = h.blocks[bi].stmts.iter().position(|s| matches!(s, Stmt::Return { .. }))
            else {
                continue;
            };
            let e = h.intern(ExprKind::Var(m));
            h.blocks[bi].stmts.insert(at, Stmt::Assign { dst: out, src: e, addr: 0 });
        }
    }
    Some(h)
}

/// Пустые блоки с безусловным переходом (синтетический вход) пропускаются,
/// как у построителя дерева.
pub(super) fn follow_empty(h: &HighFunc, mut id: BlockId) -> BlockId {
    for _ in 0..64 {
        let Some(b) = h.block(id) else { return id };
        if b.stmts.iter().any(|s| !s.is_terminator()) {
            return id;
        }
        match b.stmts.last() {
            Some(Stmt::Branch { cond: None, taken, leave: None, .. }) if *taken != id => {
                id = *taken;
            }
            None if b.succs.len() == 1 => id = b.succs[0],
            _ => return id,
        }
    }
    id
}
