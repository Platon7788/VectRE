//! Honesty check of what the printed C reads, and assembly of the result.
use super::*;

impl<'a> Cx<'a> {
    // ── Проверка ───────────────────────────────────────────────────────────

    /// Чтения и неопределённость судятся по тому, что читает **напечатанный**
    /// C: старшая половина 32-битного регистра (`piece(subpiece(old, 4),
    /// new)` на x86) в C не попадает, и «испорченный» старый регистр там —
    /// не чтение.
    pub(super) fn check(&mut self) {
        let n = self.vars.len();
        // У входов без значения в коде стоит копия `m = ⊥` (после вызова или
        // в начале функции). `⊥` прочитан, если копия нужна (сильная
        // живость по чтениям C): тогда устаревшее значение класса `m`
        // доходит до чтения в C.
        let printed = self.printed_uses_all();
        let (live_in, reads) = self.strong_printed_liveness(&self.code, &printed, n);
        // Класс с параметром определён в начале функции.
        let mut class_param = vec![false; n];
        for i in 0..n {
            if self.param[i] {
                class_param[self.find_ro(VarId(i as u32)).index()] = true;
            }
        }
        // Чтения классов напечатанным C: всего и как аргумент вызова.
        let mut read = vec![0u32; n];
        let mut read_as_arg = vec![0u32; n];
        for &(u, arg) in &reads {
            let r = self.find_ro(u).index();
            read[r] += 1;
            read_as_arg[r] += u32::from(arg);
        }
        let ret_vars: FxHashSet<usize> =
            self.returns.values().map(|&m| self.find_ro(m).index()).collect();
        let kind_of = |r: usize| {
            if ret_vars.contains(&r) {
                "значение возврата; функция void или вызываемый вернул значение — сигнатура?"
            } else if read[r] > 0 && read_as_arg[r] == read[r] {
                "аргумент вызова; сигнатура вызываемого шире?"
            } else {
                "значение"
            }
        };

        // Вход испорчен вызовом или не определён: важно, только если C его
        // читает.
        // Имена — упорядоченным множеством: входов без значения бывает
        // много, поиск повтора по списку квадратичен.
        let mut by_class: FxHashMap<(bool, &'static str), BTreeSet<&str>> = FxHashMap::default();
        let mut reported: FxHashSet<usize> = FxHashSet::default();
        for p in &self.poison {
            if read[p.bot.index()] == 0 || !p.report {
                continue;
            }
            let r = self.find_ro(p.m).index();
            let name = self.vars[p.who.index()].name.as_str();
            by_class.entry((p.clobber, kind_of(r))).or_default().insert(name);
            reported.insert(r);
        }
        let mut classes: Vec<((bool, &'static str), Vec<String>)> = by_class
            .into_iter()
            .map(|(k, names)| (k, names.into_iter().take(8).map(str::to_owned).collect()))
            .collect();
        classes.sort();
        for ((clobber, why), names) in classes {
            let what = if clobber {
                "вход — регистр, испорченный вызовом"
            } else {
                "вход не определён с начала функции"
            };
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: self.func_addr,
                message: format!("выход из SSA: {what} ({why}): {}", names.join(", ")),
            });
        }

        // Классы, живые в начале функции, читаются неопределёнными на
        // каком-то пути. Обычно это аргумент вызова, который High взял из
        // сигнатуры вызываемого (регистр на этом пути не писали).
        let mut undefined: FxHashMap<&'static str, Vec<String>> = FxHashMap::default();
        for i in live_in[self.nb].iter() {
            if i >= n
                || self.find_ro(VarId(i as u32)).index() != i
                || class_param[i]
                || reported.contains(&i)
            {
                continue;
            }
            let v = &self.vars[i];
            if self.is_sp_fp(v) || matches!(v.origin, VarOrigin::Frame { .. }) {
                continue;
            }
            let phi = self.high.phi.get(i).copied().unwrap_or(false);
            if self.fixed[i] && !phi && self.machine_input(VarId(i as u32)).is_none() {
                // Начальный вход машины; прямое чтение clobber не исключается.
                continue;
            }
            undefined.entry(kind_of(i)).or_default().push(v.name.clone());
        }
        let mut undefined: Vec<_> = undefined.into_iter().collect();
        undefined.sort();
        for (why, mut names) in undefined {
            names.sort();
            names.truncate(8);
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: self.func_addr,
                message: format!(
                    "выход из SSA: чтение неопределённого значения на каком-то пути ({why}): {}",
                    names.join(", ")
                ),
            });
        }
        self.check_placement();
    }

    /// Копии вне дерева регионов и счёт оставшихся копий — без живости.
    pub(super) fn check_placement(&mut self) {
        // Копии в блоках, которых нет среди листьев дерева (`m = ⊥` не
        // печатается и не в счёт).
        let mut unplaced = 0usize;
        let mut where_: Option<u64> = None;
        for b in 0..self.nb {
            if self.leaves.contains(&b) || self.opaque.contains(&b) {
                continue;
            }
            let n = self.code[b]
                .iter()
                .filter(|i| matches!(i, Ins::Copy { src, .. } if !self.is_bot(*src)))
                .count();
            if n > 0 {
                unplaced += n;
                where_.get_or_insert(self.high.blocks[b].start);
            }
        }
        self.stats.unplaced = unplaced;
        if unplaced > 0 {
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: where_.unwrap_or(self.func_addr),
                message: format!("выход из SSA: копии в блоках вне дерева регионов: {unplaced}"),
            });
        }
        let mut copies = 0usize;
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                if self.as_copy(b, ins).is_some_and(|(_, s)| !self.is_bot(s)) {
                    copies += 1;
                }
            }
        }
        self.stats.copies_left = copies;
    }

    // ── Сборка результата ───────────────────────────────────────────────────

    pub(super) fn finish_untouched(self) -> OutOfSsa {
        OutOfSsa {
            high: self.high.clone(),
            prologue: Vec::new(),
            returns: FxHashMap::default(),
            call_rets: ImageHashMap::default(),
            void_returns: FxHashSet::default(),
            undef_sites: Vec::new(),
            diagnostics: Vec::new(),
            stats: OutOfSsaStats::default(),
            slot_phi_slots: Vec::new(),
        }
    }

    pub(super) fn finish(mut self) -> OutOfSsa {
        let n = self.vars.len();
        // Представитель класса: параметр > исходная переменная с меньшим
        // номером > свежая.
        let mut members: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for i in 0..n {
            let r = self.find(VarId(i as u32));
            members.entry(r.0).or_default().push(i as u32);
        }
        let mut rep: Vec<u32> = (0..n as u32).collect();
        for ms in members.values() {
            let best = ms
                .iter()
                .copied()
                .min_by_key(|&m| {
                    let m = m as usize;
                    (!self.param[m], self.fresh[m], m)
                })
                .expect("класс не пуст");
            for &m in ms {
                rep[m as usize] = best;
            }
        }
        let map = |v: VarId| VarId(rep[v.index()]);

        let mut high = self.high.clone();
        high.vars = self.vars.clone();
        high.phi.resize(n, false);
        for &v in &self.lowered_phi {
            high.phi[v.index()] = false;
        }
        for i in 0..n {
            if rep[i] as usize != i {
                high.phi[i] = false;
            }
        }
        // Уникальные имена представителей.
        let mut taken: ImageHashSet<String> = ImageHashSet::default();
        for (i, var) in high.vars.iter().enumerate() {
            if rep[i] as usize != i && !self.fixed[i] {
                continue;
            }
            taken.insert(var.name.clone());
        }
        let mut names: ImageHashMap<String, u32> = ImageHashMap::default();
        for i in 0..n {
            if rep[i] as usize != i {
                continue;
            }
            let name = high.vars[i].name.clone();
            let k = names.entry(name.clone()).or_insert(0);
            *k += 1;
            if *k > 1 && !self.fixed[i] && !self.param[i] {
                let mut j = *k;
                let mut cand = format!("{name}_{j}");
                while taken.contains(&cand) {
                    j += 1;
                    cand = format!("{name}_{j}");
                }
                taken.insert(cand.clone());
                high.vars[i].name = cand;
            }
        }
        // Переменные выражений. В арене бывают узлы, которых не достигает ни
        // один оператор (после `keep_reachable_vars` деобфускатора их номера
        // переменных устарели) — их не трогаем.
        for e in high.exprs.iter_mut() {
            if let ExprKind::Var(v) = e
                && v.index() < n
            {
                *v = map(*v);
            }
        }
        // Операторы и копии. `m = ⊥` в операторы не идёт — только точкой.
        let mut undef_sites = Vec::new();
        for bi in 0..self.nb {
            let old = std::mem::take(&mut high.blocks[bi].stmts);
            let mut out = Vec::with_capacity(old.len());
            let mut last_addr = high.blocks[bi].start;
            for &ins in &self.code[bi] {
                match ins {
                    Ins::Copy { dst, src } if self.is_bot(src) => {
                        let slot = self.poison[self.bot_of[&src]].slot;
                        undef_sites.push(UndefSite {
                            block: Some(high.blocks[bi].id),
                            at: out.len(),
                            var: map(dst),
                            slot,
                        });
                    }
                    Ins::Stmt(si) => {
                        let mut s = old[si as usize].clone();
                        last_addr = stmt_addr(&s).unwrap_or(last_addr);
                        match &mut s {
                            Stmt::Assign { dst, .. } => *dst = map(*dst),
                            Stmt::Call { ret: Some(r), .. } => *r = map(*r),
                            _ => {}
                        }
                        out.push(s);
                    }
                    Ins::Copy { dst, src } => {
                        let e = high.intern(ExprKind::Var(map(src)));
                        out.push(Stmt::Assign { dst: map(dst), src: e, addr: last_addr });
                    }
                }
            }
            high.blocks[bi].stmts = out;
        }
        let mut prologue = Vec::new();
        for &ins in &self.code[self.nb] {
            if let Ins::Copy { dst, src } = ins {
                if self.is_bot(src) {
                    let slot = self.poison[self.bot_of[&src]].slot;
                    undef_sites.push(UndefSite {
                        block: None,
                        at: prologue.len(),
                        var: map(dst),
                        slot,
                    });
                    continue;
                }
                let e = high.intern(ExprKind::Var(map(src)));
                prologue.push(Stmt::Assign { dst: map(dst), src: e, addr: self.func_addr });
            }
        }
        high.phi_blocks.retain(|(v, _)| high.phi.get(v.index()).copied().unwrap_or(false));
        let returns = self.returns.iter().map(|(&b, &m)| (b, map(m))).collect();
        let mut call_rets = ImageHashMap::default();
        for b in &self.high.blocks {
            for s in &b.stmts {
                if let Stmt::Call { ret: Some(r), addr, .. } = s
                    && let Some(v) = self.high.vars.get(r.index())
                    && let VarOrigin::LiveOut { slot } = v.origin
                {
                    call_rets.insert(*addr, (slot, var_size(v)));
                }
            }
        }
        OutOfSsa {
            high,
            prologue,
            returns,
            call_rets,
            void_returns: self.void_returns,
            undef_sites,
            diagnostics: self.diagnostics,
            stats: self.stats,
            slot_phi_slots: self.slot_phi_slots,
        }
    }
}
