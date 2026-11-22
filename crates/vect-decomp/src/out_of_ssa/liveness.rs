//! Liveness over the program with copies and dead-assignment removal.
use super::*;

impl<'a> Cx<'a> {
    // ── Живость ─────────────────────────────────────────────────────────────

    pub(super) fn ins_def(&self, b: usize, ins: Ins) -> Option<VarId> {
        match ins {
            Ins::Copy { dst, .. } => Some(dst),
            Ins::Stmt(si) => stmt_def(self.high, &self.high.blocks[b].stmts[si as usize]),
        }
    }

    pub(super) fn ins_uses(&self, b: usize, ins: Ins, out: &mut Vec<VarId>) {
        match ins {
            Ins::Copy { src, .. } => out.push(src),
            Ins::Stmt(si) => {
                out.extend_from_slice(&self.uses[b][si as usize]);
                if let Stmt::Return { .. } = self.high.blocks[b].stmts[si as usize]
                    && let Some(&m) = self.returns.get(&self.high.blocks[b].id)
                {
                    out.push(m);
                }
            }
        }
    }

    pub(super) fn find(&mut self, v: VarId) -> VarId {
        let mut x = v.0;
        while self.parent[x as usize] != x {
            let p = self.parent[x as usize];
            self.parent[x as usize] = self.parent[p as usize];
            x = self.parent[x as usize];
        }
        VarId(x)
    }

    pub(super) fn find_ro(&self, v: VarId) -> VarId {
        let mut x = v.0;
        // Аналитические переменные `check` (⊥) — вне классов.
        if x as usize >= self.parent.len() {
            return v;
        }
        while self.parent[x as usize] != x {
            x = self.parent[x as usize];
        }
        VarId(x)
    }

    /// Живость на входе/выходе блоков по классам (корням) переменных.
    pub(super) fn liveness(&self) -> (Vec<BitSet>, Vec<BitSet>) {
        self.liveness_by(|b, _, ins, out| self.ins_uses(b, ins, out))
    }

    /// Сильная живость по чтениям напечатанного C ([`Self::printed_uses_all`]):
    /// чистая копия/присваивание читает источник, только если её назначение
    /// само живо («faint variables»). Ответ — живость на входе блоков и
    /// чтения, которые C действительно делает: (переменная, аргумент вызова).
    pub(super) fn strong_printed_liveness(
        &self,
        code: &[Vec<Ins>],
        printed: &[Vec<Vec<(VarId, bool)>>],
        n: usize,
    ) -> (Vec<BitSet>, Vec<(VarId, bool)>) {
        let nblk = self.nb + 1;
        let mut live_in = vec![BitSet::new(n); nblk];
        let order = self.postorder();
        let pure: Vec<Vec<bool>> = (0..nblk)
            .map(|b| code[b].iter().map(|&ins| self.removable_kind(b, ins)).collect())
            .collect();
        let scan = |b: usize, live_in: &[BitSet], reads: Option<&mut Vec<(VarId, bool)>>| {
            let mut live = BitSet::new(n);
            for &s in &self.succ[b] {
                live.union_with(&live_in[s]);
            }
            let mut reads = reads;
            for (k, &ins) in code[b].iter().enumerate().rev() {
                let def = self.ins_def(b, ins).map(|d| self.find_ro(d).index());
                let needed = !pure[b][k] || def.is_none_or(|d| live.contains(d));
                if let Some(d) = def {
                    live.remove(d);
                }
                if !needed {
                    continue;
                }
                for &(u, arg) in &printed[b][k] {
                    live.insert(self.find_ro(u).index());
                    if let Some(r) = reads.as_deref_mut() {
                        r.push((u, arg));
                    }
                }
            }
            live
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let inn = scan(b, &live_in, None);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
            }
        }
        let mut reads = Vec::new();
        for b in 0..nblk {
            let _ = scan(b, &live_in, Some(&mut reads));
        }
        (live_in, reads)
    }

    /// Чистая копия или присваивание (без памяти, интринсиков и делений,
    /// которые могут отказать) — её можно не исполнять, если назначение
    /// мертво. Присваивание, оставшееся после [`Self::dce`] ради деления,
    /// печатается и читает свои операнды.
    pub(super) fn removable_kind(&self, b: usize, ins: Ins) -> bool {
        match ins {
            Ins::Copy { .. } => true,
            Ins::Stmt(si) => matches!(
                &self.high.blocks[b].stmts[si as usize],
                Stmt::Assign { src, .. } if expr_pure(self.high, *src)
            ),
        }
    }

    /// Что читает напечатанный C в каждой инструкции: (переменная, это
    /// аргумент вызова). Правила печати: присваивания SP/FP не печатаются;
    /// адрес слота кадра печатается именем слота; `piece` — младшая
    /// половина; на 32 битах `subpiece` старше слова — только произведение
    /// (`__vect_umulh`) и знаковое расширение.
    pub(super) fn printed_uses_all(&self) -> Vec<Vec<Vec<(VarId, bool)>>> {
        let bits32 = self.abi.bits == 32;
        let mut out = Vec::with_capacity(self.nb + 1);
        for b in 0..=self.nb {
            let mut per = Vec::with_capacity(self.code[b].len());
            for &ins in &self.code[b] {
                let mut u: Vec<(VarId, bool)> = Vec::new();
                match ins {
                    Ins::Copy { dst, src } => {
                        if !self.is_sp_fp(&self.vars[dst.index()]) {
                            u.push((src, false));
                        }
                    }
                    Ins::Stmt(si) => {
                        let s = &self.high.blocks[b].stmts[si as usize];
                        let add = |e: ExprId, arg: bool, u: &mut Vec<(VarId, bool)>| {
                            for v in printed_vars(self.high, e, bits32, &self.mulh) {
                                u.push((v, arg));
                            }
                        };
                        match s {
                            Stmt::Assign { dst, src, .. } => {
                                // Присваивание адресу стека печать не выводит;
                                // значение из адреса стека — выводит (`&слот`).
                                let sp = self.is_sp_fp(&self.vars[dst.index()]);
                                if !sp && !is_self_assign(self.high, s) {
                                    add(*src, false, &mut u);
                                }
                            }
                            // Запись адреса стека печать выводит (`&слот`),
                            // кроме служебной; чтения сверх печатного —
                            // лишь держат определения живыми.
                            Stmt::Store { addr, val, class, .. } => {
                                if !matches!(class, crate::high::AliasClass::Frame { .. }) {
                                    add(*addr, false, &mut u);
                                }
                                add(*val, false, &mut u);
                            }
                            Stmt::Call { target, args, .. } => {
                                if let CallTarget::Indirect(e) = target {
                                    add(*e, false, &mut u);
                                }
                                for &a in args {
                                    add(a, true, &mut u);
                                }
                            }
                            Stmt::Branch { cond: Some(c), .. } => add(*c, false, &mut u),
                            Stmt::Return { .. } => {
                                if let Some(&m) = self.returns.get(&self.high.blocks[b].id) {
                                    u.push((m, false));
                                }
                            }
                            // `goto *(target)` читает цель; в блоке таблицы
                            // `switch` её не печатают — чтение лишь держит
                            // определения живыми.
                            Stmt::JumpInd { target, .. } => add(*target, false, &mut u),
                            Stmt::Branch { cond: None, .. } => {}
                        }
                    }
                }
                per.push(u);
            }
            out.push(per);
        }
        out
    }

    pub(super) fn liveness_by(
        &self,
        uses: impl Fn(usize, usize, Ins, &mut Vec<VarId>),
    ) -> (Vec<BitSet>, Vec<BitSet>) {
        let n = self.vars.len();
        let nblk = self.nb + 1;
        let mut gen_ = vec![BitSet::new(n); nblk];
        let mut kill = vec![BitSet::new(n); nblk];
        let mut buf = Vec::new();
        for b in 0..nblk {
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                if let Some(d) = self.ins_def(b, ins) {
                    let d = self.find_ro(d);
                    kill[b].insert(d.index());
                    gen_[b].remove(d.index());
                }
                buf.clear();
                uses(b, k, ins, &mut buf);
                for &u in &buf {
                    gen_[b].insert(self.find_ro(u).index());
                }
            }
        }
        let mut live_in = gen_.clone();
        let mut live_out = vec![BitSet::new(n); nblk];
        let order = self.postorder();
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let mut out = BitSet::new(n);
                for &s in &self.succ[b] {
                    out.union_with(&live_in[s]);
                }
                let mut inn = out.clone();
                inn.subtract(&kill[b]);
                inn.union_with(&gen_[b]);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
                live_out[b] = out;
            }
        }
        (live_in, live_out)
    }

    /// Блоки в обратном порядке обхода в глубину от пролога (для живости —
    /// сначала преемники); недостижимые — в конце.
    pub(super) fn postorder(&self) -> Vec<usize> {
        let nblk = self.nb + 1;
        let mut seen = vec![false; nblk];
        let mut out = Vec::with_capacity(nblk);
        let mut stack: Vec<(usize, usize)> = vec![(self.nb, 0)];
        seen[self.nb] = true;
        while let Some(&mut (b, ref mut i)) = stack.last_mut() {
            if *i < self.succ[b].len() {
                let s = self.succ[b][*i];
                *i += 1;
                if !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                out.push(b);
                stack.pop();
            }
        }
        for (b, s) in seen.iter().enumerate() {
            if !s {
                out.push(b);
            }
        }
        out
    }

    // ── Удаление мёртвых присваиваний ───────────────────────────────────────

    pub(super) fn removable(&self, b: usize, ins: Ins) -> Option<VarId> {
        match ins {
            Ins::Copy { dst, .. } => Some(dst),
            // Деление, которое может отказать, уходит, только если равное
            // остаётся ([`Self::dce`]).
            Ins::Stmt(si) => match &self.high.blocks[b].stmts[si as usize] {
                Stmt::Assign { dst, src, .. } if expr_effect(self.high, *src) <= Effect::Traps => {
                    Some(*dst)
                }
                _ => None,
            },
        }
        .filter(|d| !self.fixed[d.index()])
    }

    /// Удаление мёртвых чистых присваиваний по **сильной** живости (faint
    /// variables): чистая инструкция читает свои операнды, только если её
    /// назначение живо. Неподвижная точка этой живости — ровно то, что дало бы
    /// повторение «убрать мёртвое, пересчитать живость» до конца, но за один
    /// анализ, а не за раунд на каждое звено цепочки мёртвых копий
    /// (`luaV_execute`: 16 раундов живости → один).
    ///
    /// Мёртвое присваивание с делением, которое может отказать, уходит,
    /// только если равное деление вычисляет оставшаяся инструкция
    /// ([`traps`]); иначе остаётся — все непокрытые разом, по порядку блока
    /// (оставленное покрывает следующие равные), — и анализ повторяется:
    /// оставленное держит свои операнды живыми. Раундов не больше
    /// [`traps::TRAP_ROUNDS`]; дальше остаются все такие присваивания
    /// (консервативно), и последний анализ — окончательный.
    pub(super) fn dce(&mut self) {
        let nblk = self.nb + 1;
        let mut removable: Vec<Vec<bool>> = (0..nblk)
            .map(|b| self.code[b].iter().map(|&ins| self.removable(b, ins).is_some()).collect())
            .collect();
        let mut round = 0;
        let keeps = loop {
            let keeps = self.dce_keeps(&removable);
            self.stats.dce_rounds += 1;
            if round > traps::TRAP_ROUNDS {
                // Все деления закреплены: непокрытых нет.
                break keeps;
            }
            let pinned = self.uncovered_traps(&keeps);
            if pinned.is_empty() {
                break keeps;
            }
            if round == traps::TRAP_ROUNDS {
                self.pin_all_traps(&mut removable);
            } else {
                for (b, k) in pinned {
                    removable[b][k] = false;
                }
            }
            round += 1;
        };
        let mut removed = 0usize;
        let mut marks = 0usize;
        for (b, keep) in keeps.into_iter().enumerate() {
            let code = std::mem::take(&mut self.code[b]);
            let mut kept = Vec::with_capacity(code.len());
            for (k, ins) in code.into_iter().enumerate() {
                if keep[k] {
                    kept.push(ins);
                    continue;
                }
                match ins {
                    Ins::Stmt(si) => {
                        self.dead_stmt.insert((b as u32, si));
                    }
                    // Отметка `m = ⊥` — не присваивание C, не в счёт.
                    Ins::Copy { src, .. } if self.is_bot(src) => marks += 1,
                    Ins::Copy { .. } => {}
                }
                removed += 1;
            }
            self.code[b] = kept;
        }
        self.stats.dead_removed += removed - marks;
    }

    /// Какие инструкции оставить: неподвижная точка сильной живости при
    /// удаляемых `removable`.
    fn dce_keeps(&self, removable: &[Vec<bool>]) -> Vec<Vec<bool>> {
        let n = self.vars.len();
        let nblk = self.nb + 1;
        // Живость — по чтениям High: модель C выхода из SSA исполняет High
        // целиком (старшую половину `piece` тоже). Присваивание, которое
        // читает только то, чего печать не выводит, не печатается само
        // (`c_print::dead`, CS-0) — здесь оно остаётся (ворота O4-lite:
        // `cdq; idiv` читал старшее слово, удалённое как мёртвое).
        // Обход блока назад от живости на выходе: живость на входе и, если
        // нужно, какие инструкции оставить.
        let scan = |b: usize, live_in: &[BitSet], keep: Option<&mut Vec<bool>>| {
            let mut live = BitSet::new(n);
            for &s in &self.succ[b] {
                live.union_with(&live_in[s]);
            }
            let mut keep = keep;
            let mut buf = Vec::new();
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                let def = self.ins_def(b, ins).map(|d| self.find_ro(d).index());
                if removable[b][k] && def.is_some_and(|d| !live.contains(d)) {
                    if let Some(kp) = keep.as_deref_mut() {
                        kp[k] = false;
                    }
                    continue;
                }
                if let Some(d) = def {
                    live.remove(d);
                }
                buf.clear();
                self.ins_uses(b, ins, &mut buf);
                for &u in &buf {
                    live.insert(self.find_ro(u).index());
                }
            }
            live
        };
        let order = self.postorder();
        let mut live_in = vec![BitSet::new(n); nblk];
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let inn = scan(b, &live_in, None);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
            }
        }
        (0..nblk)
            .map(|b| {
                let mut keep: Vec<bool> = vec![true; self.code[b].len()];
                let _ = scan(b, &live_in, Some(&mut keep));
                keep
            })
            .collect()
    }
}
