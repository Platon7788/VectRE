//! Coalescing copies by value interference.
use super::*;

impl<'a> Cx<'a> {
    // ── Слияние ─────────────────────────────────────────────────────────────

    /// Копия `dst = src` между переменными: вставленная или `Assign` High,
    /// чей источник — ровно переменная.
    pub(super) fn as_copy(&self, b: usize, ins: Ins) -> Option<(VarId, VarId)> {
        match ins {
            Ins::Copy { dst, src } => Some((dst, src)),
            Ins::Stmt(si) => match &self.high.blocks[b].stmts[si as usize] {
                Stmt::Assign { dst, src, .. } => match self.high.expr(*src) {
                    ExprKind::Var(v) => Some((*dst, *v)),
                    _ => None,
                },
                _ => None,
            },
        }
    }

    pub(super) fn coalesce(&mut self, work_limit: u64) {
        let n = self.vars.len();
        // Кандидаты — копии, оставшиеся в коде после удаления мёртвых:
        // сначала вставленные выходом из SSA, потом копии самого High.
        // Удалённая копия не связывает переменные (иначе мёртвая φ склеила бы
        // параметр с посторонним временным через свою `M`).
        let mut copies: Vec<(VarId, VarId)> = Vec::new();
        let mut high_copies: Vec<(VarId, VarId)> = Vec::new();
        let mut seen: FxHashSet<(VarId, VarId)> = FxHashSet::default();
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                let Some(c) = self.as_copy(b, ins) else { continue };
                if !seen.insert(c) {
                    continue;
                }
                match ins {
                    Ins::Copy { .. } => copies.push(c),
                    Ins::Stmt(_) => high_copies.push(c),
                }
            }
        }
        copies.extend(high_copies);
        let mergeable = |cx: &Self, v: VarId| !cx.fixed[v.index()];
        copies.retain(|&(d, s)| {
            d != s
                && mergeable(self, d)
                && mergeable(self, s)
                && var_size(&self.vars[d.index()]) == var_size(&self.vars[s.index()])
        });
        if copies.is_empty() {
            return;
        }
        let mut related = BitSet::new(n);
        for &(d, s) in &copies {
            related.insert(d.index());
            related.insert(s.index());
        }

        let values = self.values();
        let Some(adj) = self.interference(&related, &values, work_limit) else {
            // Прежде пропуск был молчаливым: текст верен, но не упрощён, и
            // об этом обязана сказать диагностика, как у остальных пределов.
            self.stats.coalescing_skipped = true;
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!(
                    "выход из SSA: работа графа интерференции больше {work_limit}: слияние                      копий не сделано ({} кандидатов), копии остаются как вставлены",
                    copies.len()
                ),
            });
            return;
        };
        let mut adj: Vec<FxHashSet<u32>> = adj;
        let mut has_param: Vec<bool> = self.param.clone();
        for (d, s) in copies {
            let a = self.find(d);
            let b = self.find(s);
            if a == b {
                continue;
            }
            if has_param[a.index()] && has_param[b.index()] {
                continue;
            }
            let (small, big) =
                if adj[a.index()].len() <= adj[b.index()].len() { (a, b) } else { (b, a) };
            let interferes = adj[small.index()].iter().any(|&x| self.find(VarId(x)) == big);
            if interferes {
                continue;
            }
            // Корень — `big`; соседи `small` переходят к нему.
            self.parent[small.index()] = big.0;
            let moved = std::mem::take(&mut adj[small.index()]);
            adj[big.index()].extend(moved);
            has_param[big.index()] |= has_param[small.index()];
        }
        // Корень выбран по числу соседей, не по высоте дерева: цепочка копий
        // `v0 = v1; v1 = v2; …` даёт дерево глубиной в длину цепочки, и
        // `find_ro` дальше (живость, проверка) шёл бы по ней на каждой
        // инструкции. Классы те же — только прямые ссылки на корень.
        let roots: Vec<u32> =
            (0..self.parent.len()).map(|i| self.find(VarId(i as u32)).0).collect();
        self.parent = roots;
    }

    /// Значение переменной для ценностной интерференции: единственное
    /// определение — копия переменной с единственным определением — значит
    /// то же значение, что источник.
    pub(super) fn values(&self) -> Vec<u32> {
        let n = self.vars.len();
        let mut ndefs = vec![0u32; n];
        let mut copy_of: Vec<Option<VarId>> = vec![None; n];
        for (i, p) in self.param.iter().enumerate() {
            if *p {
                ndefs[i] += 1;
            }
        }
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                if let Some(d) = self.ins_def(b, ins) {
                    ndefs[d.index()] += 1;
                    copy_of[d.index()] = self.as_copy(b, ins).map(|(_, s)| s);
                }
            }
        }
        let mut val: Vec<u32> = (0..n as u32).collect();
        for i in 0..n {
            let mut x = i;
            let mut steps = 0;
            while ndefs[x] == 1
                && let Some(s) = copy_of[x]
                && ndefs[s.index()] == 1
                && steps < 64
            {
                x = s.index();
                steps += 1;
            }
            val[i] = x as u32;
        }
        val
    }

    /// Копии блока `b`, у чьего назначения в точке определения есть живые
    /// «двойники»: переменные, скопированные из того же источника раньше в
    /// этом же блоке, причём ни источник, ни двойник с тех пор не
    /// переопределены. В точке определения они держат то же значение, что
    /// и назначение, — не интерференция (Boissinot et al. 2009: пересечение
    /// **и** разные значения). Нужна копиям двух φ из одного
    /// предшественника (`M_loop = x; M_exit = x` в конце защёлки цикла):
    /// простая ценностная проверка ниже видит только переменные с одним
    /// определением. Ответ — [`Twins`]: вопрос «двойник ли `y` у
    /// инструкции `k`» без списков на каждую инструкцию.
    pub(super) fn same_value_twins(&self, b: usize) -> Twins {
        Twins::build(self.code[b].iter().enumerate().filter_map(|(k, &ins)| {
            let d = self.ins_def(b, ins)?;
            Some((k, d, self.as_copy(b, ins).map(|(_, s)| s)))
        }))
    }

    /// Рёбра интерференции между связанными копиями переменными. `None` —
    /// предел работы.
    pub(super) fn interference(
        &self,
        related: &BitSet,
        values: &[u32],
        work_limit: u64,
    ) -> Option<Vec<FxHashSet<u32>>> {
        let n = self.vars.len();
        let (_, live_out) = self.liveness();
        let mut adj: Vec<FxHashSet<u32>> = vec![FxHashSet::default(); n];
        let mut work: u64 = 0;
        let mut buf = Vec::new();
        let add_def = |adj: &mut Vec<FxHashSet<u32>>,
                       live: &BitSet,
                       d: VarId,
                       except: Option<VarId>,
                       twins: Option<(&Twins, usize)>,
                       work: &mut u64|
         -> bool {
            if !related.contains(d.index()) {
                return true;
            }
            for y in live.iter_and(related) {
                *work += 1;
                if y == d.index() || Some(y) == except.map(|e| e.index()) {
                    continue;
                }
                if values[y] == values[d.index()]
                    || twins.is_some_and(|(t, k)| t.is_twin(k, VarId(y as u32)))
                {
                    continue;
                }
                adj[d.index()].insert(y as u32);
                adj[y].insert(d.0);
            }
            *work < work_limit
        };
        for b in 0..=self.nb {
            let mut live = live_out[b].clone();
            let twins = self.same_value_twins(b);
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                if let Some(d) = self.ins_def(b, ins) {
                    let except = self.as_copy(b, ins).map(|(_, s)| s);
                    if !add_def(&mut adj, &live, d, except, Some((&twins, k)), &mut work) {
                        return None;
                    }
                    live.remove(d.index());
                }
                buf.clear();
                self.ins_uses(b, ins, &mut buf);
                for &u in &buf {
                    live.insert(u.index());
                }
            }
            if b == self.nb {
                // Параметры определены в начале функции.
                for (i, p) in self.param.iter().enumerate() {
                    if *p && !add_def(&mut adj, &live, VarId(i as u32), None, None, &mut work) {
                        return None;
                    }
                }
            }
        }
        Some(adj)
    }

    /// Копии внутри одного класса — не копии: убрать.
    pub(super) fn drop_class_copies(&mut self) {
        for b in 0..=self.nb {
            let code = std::mem::take(&mut self.code[b]);
            let mut kept = Vec::with_capacity(code.len());
            for ins in code {
                if let Some((d, s)) = self.as_copy(b, ins)
                    && self.find(d) == self.find(s)
                {
                    if let Ins::Stmt(si) = ins {
                        self.dead_stmt.insert((b as u32, si));
                    }
                    continue;
                }
                kept.push(ins);
            }
            self.code[b] = kept;
        }
    }
}
