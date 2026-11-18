//! Lowering of φ and returns into copies (edge plans, slot model).
use super::*;

impl<'a> Cx<'a> {
    // ── Перевод φ и возврата в копии ────────────────────────────────────────

    pub(super) fn lower(&mut self, ret: Option<Varnode>, limits: OutOfSsaLimits) {
        let high = self.high;
        // φ, которые переводим: слот не SP/FP и блок известен.
        let mut phis: Vec<(VarId, u32, u64)> = Vec::new();
        let mut phi_known: FxHashSet<VarId> = FxHashSet::default();
        for &(v, b) in &high.phi_blocks {
            let Some(&bi) = self.idx.get(&b) else { continue };
            if !high.phi.get(v.index()).copied().unwrap_or(false) {
                continue;
            }
            let Some(slot) = self.slot_of(v) else { continue };
            if !phi_known.insert(v) {
                continue;
            }
            phis.push((v, bi as u32, slot));
        }
        for (i, v) in high.vars.iter().enumerate() {
            let id = VarId(i as u32);
            if high.phi.get(i).copied().unwrap_or(false)
                && !phi_known.contains(&id)
                && !self.is_sp_fp(v)
            {
                self.fixed[i] = true;
            }
        }

        let mut entry_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut prop_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut edge_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut after: FxHashMap<(u32, u32), Vec<(VarId, VarId)>> = FxHashMap::default();

        // φ по аргументам SSA: копии на входящих рёбрах (конец листа
        // предшественника, перед переходом), `P = M` на входе блока φ.
        let by_phi = by_phi(high);
        let mut slot_phis: Vec<(VarId, u32, u64)> = Vec::new();
        for &(v, b, slot) in &phis {
            let Some(plan) = self.edge_plan(v, b as usize, &by_phi) else {
                slot_phis.push((v, b, slot));
                continue;
            };
            let v_var = &self.vars[v.index()];
            let m = self.new_var(format!("{}_in", v_var.name), v_var.hint);
            for (site, a) in plan {
                let src = match self.machine_input(a) {
                    // Вход φ по этому ребру — регистр, испорченный вызовом:
                    // у C значения нет, `m = ⊥`.
                    Some((a_slot, clobber)) => self.new_poison(m, a_slot, v, clobber, true),
                    None => a,
                };
                edge_copies[site].push((m, src));
            }
            entry_copies[b as usize].push((v, m));
            self.lowered_phi.insert(v);
            self.stats.phis += 1;
            self.stats.by_edges += 1;
        }

        // Значение `return` — значение регистра возврата на выходе блока по
        // SSA; без него (или если это регистр без значения) — модель слота.
        let mut ret_by: ImageHashMap<(BlockId, u64), VarId> = ImageHashMap::default();
        for &(b, s, x) in &high.ret_values {
            if x.index() < high.vars.len() {
                ret_by.insert((b, s), x);
            }
        }
        let mut slot_returns: Vec<usize> = Vec::new();
        if let Some(r) = ret {
            for (bi, blk) in high.blocks.iter().enumerate() {
                if !blk.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })) {
                    continue;
                }
                match ret_by.get(&(blk.id, r.offset)) {
                    Some(&x) if self.machine_input(x).is_none() && self.value_var(x) => {
                        self.returns.insert(blk.id, x);
                    }
                    _ => slot_returns.push(bi),
                }
            }
        }

        // Остальное — модель «последняя запись слота» (High без связи с SSA:
        // деобфускатор, ручной High; φ, чей аргумент не переменная).
        let mut slots: Vec<u64> = slot_phis.iter().map(|p| p.2).collect();
        self.slot_phi_slots = slots.clone();
        if let Some(r) = ret.filter(|_| !slot_returns.is_empty()) {
            slots.push(r.offset);
        }
        slots.sort_unstable();
        slots.dedup();
        let mut phi_at: ImageHashMap<(u32, u64), Vec<VarId>> = ImageHashMap::default();
        for &(v, b, s) in &phis {
            phi_at.entry((b, s)).or_default().push(v);
        }
        // Сливающие чтения.
        let mut uses: Vec<(MergeUse, u64, Vec<Def>)> = Vec::new();
        match ReachingDefs::compute(self, &slots, &phi_at, limits.reaching_defs) {
            Some(rd) => {
                for &(v, b, s) in &slot_phis {
                    let defs = rd.at_entry(self, b as usize, s);
                    uses.push((MergeUse::Phi { var: v, block: b }, s, defs));
                }
                if let Some(r) = ret {
                    for &bi in &slot_returns {
                        let defs = rd.at_exit(bi, r.offset);
                        uses.push((MergeUse::Return { block: bi as u32 }, r.offset, defs));
                    }
                }
            }
            None => {
                // Достигающих определений больше предела: φ модели слота
                // остаются φ (без копий, вне слияния — их чтение `check`
                // назовёт), возврат печатается выражением региона.
                for &(v, _, _) in &slot_phis {
                    self.fixed[v.index()] = true;
                }
                self.stats.slot_model_skipped = true;
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: self.func_addr,
                    message: format!(
                        "выход из SSA: достигающих определений слотов больше {}: φ ({}) и \
                         возвраты ({}) по модели «последняя запись слота» не переведены",
                        limits.reaching_defs,
                        slot_phis.len(),
                        slot_returns.len()
                    ),
                });
            }
        }
        // Сливающие чтения одного слота с одним и тем же множеством
        // достигающих определений делят `M`: копии стоят в тех же точках из
        // тех же источников, значит значение `M` одно и то же в любой точке.
        // (Иначе две такие `M` интерферировали бы формально, при равных
        // значениях: φ цикла и φ выхода из него.)
        let mut shared: ImageHashMap<(u64, u16, Vec<Def>), VarId> = ImageHashMap::default();
        for (u, slot, mut defs) in uses {
            let (name, hint) = match u {
                MergeUse::Phi { var, .. } => {
                    let v = &self.vars[var.index()];
                    (format!("{}_in", v.name), v.hint)
                }
                MergeUse::Return { .. } => {
                    ("ret".to_owned(), TypeHint::Unknown { size: ret.map_or(8, |r| r.size) })
                }
            };
            defs.sort_unstable_by_key(def_key);
            if let MergeUse::Return { block } = u {
                // Регистр возврата не пишется ни на одном пути: функция
                // значения не вычисляет (сигнатура завысила возврат, DQ-10) —
                // `return;`, а не чтение неопределённой переменной.
                if defs.iter().all(|d| matches!(d, Def::Undef)) {
                    self.void_returns.insert(self.high.blocks[block as usize].id);
                    continue;
                }
            }
            let key = (slot, hint_size(hint), defs.clone());
            if let Some(&m) = shared.get(&key) {
                match u {
                    MergeUse::Phi { var, block } => {
                        entry_copies[block as usize].push((var, m));
                        self.lowered_phi.insert(var);
                        self.stats.phis += 1;
                    }
                    MergeUse::Return { block } => {
                        self.returns.insert(self.high.blocks[block as usize].id, m);
                    }
                }
                continue;
            }
            let m = self.new_var(name, hint);
            shared.insert(key, m);
            let who = match u {
                MergeUse::Phi { var, .. } => var,
                MergeUse::Return { .. } => m,
            };
            for d in defs {
                match d {
                    Def::Entry(v) => prop_copies[self.nb].push((m, v)),
                    Def::Stmt { block, stmt, var } => {
                        after.entry((block, stmt)).or_default().push((m, var));
                    }
                    Def::Phi { block, var } => prop_copies[block as usize].push((m, var)),
                    // Вход не определён (слот не писали с начала функции и
                    // переменной входа нет) или испорчен вызовом: копия
                    // `m = ⊥`. `check` проверит, доходит ли она до чтения C.
                    // Возврат, не писанный с начала функции, — не ошибка: C
                    // вернёт то, что оставил вызывающий, как и машина.
                    Def::Undef => {
                        let report = matches!(u, MergeUse::Phi { .. });
                        let bot = self.new_poison(m, slot, who, false, report);
                        prop_copies[self.nb].push((m, bot));
                    }
                    Def::Clobber { block, stmt } => {
                        let bot = self.new_poison(m, slot, who, true, true);
                        after.entry((block, stmt)).or_default().push((m, bot));
                    }
                }
            }
            match u {
                MergeUse::Phi { var, block } => {
                    entry_copies[block as usize].push((var, m));
                    self.lowered_phi.insert(var);
                    self.stats.phis += 1;
                }
                MergeUse::Return { block } => {
                    self.returns.insert(self.high.blocks[block as usize].id, m);
                }
            }
        }
        self.stats.copies_inserted = entry_copies
            .iter()
            .chain(&prop_copies)
            .chain(&edge_copies)
            .map(Vec::len)
            .sum::<usize>()
            + after.values().map(Vec::len).sum::<usize>()
            - self.poison.len();

        // Код блоков: копии φ на входе, копии модели слота, операторы (за
        // определением — копии модели слота), копии рёбер перед переходом.
        self.code = Vec::with_capacity(self.nb + 1);
        for bi in 0..self.nb {
            let mut code = Vec::new();
            for &(d, s) in &entry_copies[bi] {
                code.push(Ins::Copy { dst: d, src: s });
            }
            for &(d, s) in &prop_copies[bi] {
                code.push(Ins::Copy { dst: d, src: s });
            }
            let stmts = &high.blocks[bi].stmts;
            let term = terminator_start(stmts);
            for si in 0..stmts.len() {
                if si == term {
                    for &(d, s) in &edge_copies[bi] {
                        code.push(Ins::Copy { dst: d, src: s });
                    }
                }
                if is_self_assign(high, &stmts[si]) {
                    self.dead_stmt.insert((bi as u32, si as u32));
                    continue;
                }
                code.push(Ins::Stmt(si as u32));
                if let Some(list) = after.get(&(bi as u32, si as u32)) {
                    for &(d, s) in list {
                        code.push(Ins::Copy { dst: d, src: s });
                    }
                }
            }
            if term == stmts.len() {
                for &(d, s) in &edge_copies[bi] {
                    code.push(Ins::Copy { dst: d, src: s });
                }
            }
            self.code.push(code);
        }
        let mut pro = Vec::new();
        for &(d, s) in prop_copies[self.nb].iter().chain(&edge_copies[self.nb]) {
            pro.push(Ins::Copy { dst: d, src: s });
        }
        self.code.push(pro);
    }
}
