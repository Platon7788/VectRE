//! Comparison/table switch construction.
use super::*;

#[cfg(test)]
mod tests;

impl Builder<'_> {
    pub(super) fn emit_switch(
        &mut self,
        id: BlockId,
        leaf: Option<RegionId>,
        mut shape: SwitchShape,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        for &c in &shape.chain {
            self.seen.insert(c);
            if c != id {
                self.in_progress.remove(&c);
            }
        }
        let jump_table = self.is_jump_table(&shape);
        if jump_table {
            shape.join = self.table_join(id, &shape, ctx);
        }
        if shape.join.is_some_and(|j| stop.contains(&j)) {
            shape.join = None;
        }
        let mut arm_stop = stop.clone();
        if let Some(j) = shape.join {
            arm_stop.insert(j);
            self.joins.insert(j, (ctx.map(|c| c.idx), self.early_depth));
        }
        // Тела рук, которые строит этот `switch` (не точка слияния и не блок
        // внешнего `stop`): ветка в чужое тело изнутри руки — `goto`
        // ([`Self::arm`]); раньше она становилась пустой рукой и код тела
        // на этом пути пропадал.
        let mut bodies: Vec<BlockId> = Vec::new();
        if !jump_table {
            for b in shape.cases.iter().map(|&(_, b)| b).chain(shape.default) {
                arm_stop.insert(b);
                if !stop.contains(&b) && shape.join != Some(b) {
                    bodies.push(b);
                    *self.switch_bodies.entry(b).or_default() += 1;
                }
            }
        }
        let table = shape.chain.get(1).copied().unwrap_or(id);
        self.switch_loops.push(ctx.map(|c| c.idx));
        let mut cases: Vec<(SwitchArm, RegionId)> = Vec::new();
        // Arms whose body falls into the default body (no join after the
        // switch: the default is a dead end — a call that never returns —
        // and the arm shares it). `break` there would skip the default's
        // code; the default region is appended to them once it is built.
        let mut into_default: Vec<usize> = Vec::new();
        let default_body = shape
            .default
            .filter(|&d| Some(d) != shape.join && shape.cases.iter().all(|&(_, b)| b != d));
        if jump_table {
            // Каждая рука таблицы — своё тело, как рука `if`: до точки
            // слияния (`break`), `continue`/`break` цикла или выхода. Прежде
            // рукой было только тело, кончающееся `return`, прочие печатались
            // переходом таблицы `goto *v` (RV-H H1c), а продолжение за
            // `switch` строилось в каждой руке заново (RV-H H2).
            for (arm, body) in &shape.cases {
                let mut body_stop = arm_stop.clone();
                // Своё тело — из `stop` (в нём тела всех рук цепочки), но не
                // точка слияния и не блок из внешнего `stop`: туда рука
                // приходит, а не строит его у себя (lua x86-O2 `markmt`:
                // латч цикла внутри руки исполнялся дважды).
                if !stop.contains(body) && shape.join != Some(*body) {
                    body_stop.remove(body);
                }
                let r = self.switch_arm(&shape.chain, *body, &body_stop, ctx);
                let r = self.table_break(r);
                cases.push((arm.clone(), r));
            }
            // Цели вне найденных блоков: переход таблицы, как был.
            for (arm, dest) in std::mem::take(&mut shape.missing) {
                cases.push((arm, self.emit_table_arm(table, dest)));
            }
        } else {
            // Own body (no dispatch prefix). Fall-through is baked into the
            // matched arm so eval does not re-run later `sub`/`cmp` prefixes.
            let mut prepared: Vec<(SwitchArm, RegionId, bool, bool)> = Vec::new();
            for (i, (arm, body)) in shape.cases.iter().enumerate() {
                let next = shape.cases.get(i + 1).map(|(_, b)| *b);
                let mut body_stop = arm_stop.clone();
                // Своё тело — из `stop` (в нём тела всех рук цепочки), но не
                // точка слияния и не блок из внешнего `stop`: туда рука
                // приходит, а не строит его у себя (lua x86-O2 `markmt`:
                // латч цикла внутри руки исполнялся дважды).
                if !stop.contains(body) && shape.join != Some(*body) {
                    body_stop.remove(body);
                }
                let r = self.switch_arm(&shape.chain, *body, &body_stop, ctx);
                // `arm` on a Return in `stop` already inlined the tail; baking
                // the next case would run that leaf twice.
                // По выходам всего региона руки, не только её головы: рука из
                // нескольких блоков (`if` внутри) падает в следующую своим
                // последним блоком (lua_tolstring: case 3 → case 4), и
                // `break` там уводил за `switch` мимо тела следующей руки.
                let exit = self.sole_exit(r);
                let falls = !region_stops(&self.st, r)
                    && (self.falls_to_next(*body, next) || (next.is_some() && exit == next));
                let to_default = !falls
                    && default_body.is_some()
                    && (self.unique_succ(*body) == default_body || exit == default_body)
                    && !region_stops(&self.st, r);
                let r = if falls || to_default {
                    r
                } else {
                    self.maybe_break(r, *body, next, shape.join)
                };
                prepared.push((arm.clone(), r, falls, to_default));
            }
            for i in 0..prepared.len() {
                let mut bodies = vec![prepared[i].1];
                let mut last = i;
                if prepared[i].2 {
                    for (k, succ) in prepared.iter().enumerate().skip(i + 1) {
                        bodies.push(succ.1);
                        last = k;
                        if !succ.2 {
                            break;
                        }
                    }
                }
                if prepared[last].3 {
                    into_default.push(i);
                }
                let r = self.seq(bodies);
                let prefix = shape.prefixes.get(i).cloned().unwrap_or_default();
                cases.push((prepared[i].0.clone(), self.with_prefix(&prefix, r)));
            }
        }
        let default = match shape.default {
            // `default` — сама точка слияния: без руки, мимо `switch`.
            Some(d) if Some(d) == shape.join => None,
            Some(d) => {
                // Jump-table default is the bound-check `ja` body. Sharing a
                // table arm would run the table block on that path (rcx / Stop).
                if !jump_table && let Some(i) = shape.cases.iter().position(|(_, b)| *b == d) {
                    Some(cases[i].1)
                } else if stop.contains(&d)
                    && ctx.is_none_or(|c| {
                        d != c.header && Some(d) != c.after && self.in_loop(c.idx, d)
                    })
                {
                    // In-loop join / do-while latch is already sequenced after
                    // the Switch. Inlining it as default replays that leaf
                    // (High took `ja` to the latch once). Header/after/exit
                    // still go through `arm` (Continue/Break/Goto).
                    None
                } else {
                    let mut ds = arm_stop.clone();
                    ds.remove(&d);
                    let r = self.switch_arm(&shape.chain, d, &ds, ctx);
                    // Default that falls into a case body (lua type-switch:
                    // typeerror then the shared continuation) must bake that
                    // arm; `stop` would otherwise emit an empty Seq and Exit.
                    let r = if !jump_table
                        && let Some(succ) = self.unique_succ(d).or_else(|| {
                            (!region_stops(&self.st, r)).then(|| self.sole_exit(r)).flatten()
                        })
                        && let Some(i) = shape.cases.iter().position(|(_, b)| *b == succ)
                    {
                        let tail = self.copy_switch_exit(cases[i].1);
                        self.seq([r, tail])
                    } else {
                        self.maybe_break(r, d, None, shape.join)
                    };
                    let rest: Vec<BlockId> = if jump_table {
                        Vec::new()
                    } else {
                        shape.chain.iter().skip(1).copied().collect()
                    };
                    Some(self.with_prefix(&rest, r))
                }
            }
            None => None,
        };
        if let Some(dr) = default {
            for i in into_default {
                let (arm, r) = cases[i].clone();
                let tail = self.copy_switch_exit(dr);
                cases[i] = (arm, self.seq([r, tail]));
            }
        }
        self.switch_loops.pop();
        if let Some(j) = shape.join {
            self.joins.remove(&j);
        }
        for b in bodies {
            if let Some(n) = self.switch_bodies.get_mut(&b) {
                *n -= 1;
                if *n == 0 {
                    self.switch_bodies.remove(&b);
                }
            }
        }
        let dispatch = self.dispatcher_kind(&shape);
        let table_dispatch = shape.chain.get(1).copied().filter(|&b| {
            jump_table && matches!(terminator(self.block(b)), Some(Stmt::JumpInd { .. }))
        });
        let sw = self.intern(Region::Switch {
            val: shape.val,
            cases,
            default,
            dispatch: table_dispatch,
        });
        if let Some(kind) = dispatch {
            self.note(kind, self.block(id).start);
        }
        let mut parts: Vec<RegionId> = Vec::new();
        if let Some(l) = leaf {
            parts.push(l);
        }
        for &c in &shape.chain {
            if c == id {
                continue;
            }
            // Chain assigns live in interned leaves for coverage, but must
            // not run before every arm: High only executes them on the
            // taken path (table block) or not at all (cmp/`je` temps).
            let _ = self.leaf(c);
        }
        parts.push(sw);
        if let Some(j) = shape.join
            && !stop.contains(&j)
        {
            // Loop header as join is Continue, not a recursive Goto (extra latch).
            pending.push(Fin::Seq(parts.into()));
            return Step::Tail(Tail::Join(j));
        }
        Step::Done(self.seq(parts))
    }

    /// A default/case suffix is printed again just like an ordinary reentry.
    /// Label only function-exiting tails: moving a fall-through/Break/Continue
    /// to its first occurrence could change the enclosing continuation.
    fn copy_switch_exit(&mut self, rid: RegionId) -> RegionId {
        let cost = self.region_cost(rid);
        if self.may_copy(cost) || !function_exit(&self.st, rid, &mut self.exit_proofs) {
            return rid;
        }
        let label = self
            .st
            .labels
            .iter()
            .filter_map(|(label, &r)| (r == rid).then_some(*label))
            .min_by_key(|l| l.0)
            .unwrap_or_else(|| {
                let label = Label(self.next_label);
                self.next_label += 1;
                self.st.labels.insert(label, rid);
                label
            });
        self.intern(Region::Goto(label))
    }
}

/// Arena children precede parents; count a shared DAG once. Remember which
/// ambient controls escape: loops bind break/continue, switches only break.
pub(super) struct ExitProof {
    escapes: u8,
    exits: bool,
}

fn function_exit(st: &Structured, root: RegionId, proofs: &mut Vec<ExitProof>) -> bool {
    const BREAK: u8 = 1;
    const CONTINUE: u8 = 2;
    const UNKNOWN: u8 = 4;
    while proofs.len() <= root.index() {
        let r = &st.regions[proofs.len()];
        // A final Return does not override an earlier conditional Break or
        // Continue to an outer construct. Exits owned by an inner construct
        // remain bound when the whole tail moves; they must not reject it.
        let escape = |r: RegionId| proofs[r.index()].escapes;
        let escapes = match r {
            Region::Break => BREAK,
            Region::Continue => CONTINUE,
            Region::Opaque { .. } => UNKNOWN,
            Region::Seq(xs) => xs.iter().fold(0, |bits, &r| bits | escape(r)),
            Region::If { then, els, .. } => escape(*then) | els.map_or(0, escape),
            Region::Switch { cases, default, .. } => {
                (cases.iter().fold(0, |bits, (_, r)| bits | escape(*r)) | default.map_or(0, escape))
                    & !BREAK
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => escape(*body) & !(BREAK | CONTINUE),
            _ => 0,
        };
        let yes = escapes == 0
            && match r {
                Region::Return { .. } | Region::JumpInd { .. } | Region::Goto(_) => true,
                Region::Seq(xs) => xs.last().is_some_and(|r| proofs[r.index()].exits),
                Region::If { then, els: Some(els), .. } => {
                    proofs[then.index()].exits && proofs[els.index()].exits
                }
                Region::Switch { cases, default: Some(default), .. } => {
                    proofs[default.index()].exits
                        && cases.iter().all(|(_, r)| proofs[r.index()].exits)
                }
                _ => false,
            };
        proofs.push(ExitProof { escapes, exits: yes });
    }
    proofs[root.index()].exits
}

pub(super) fn coalesce_missing(mut pairs: Vec<(i64, u64)>) -> Vec<(SwitchArm, u64)> {
    pairs.sort_by_key(|p| p.0);
    let mut groups: Vec<(u64, Vec<i64>)> = Vec::new();
    for (v, addr) in pairs {
        if let Some(last) = groups.last_mut()
            && last.0 == addr
            && last.1.last().is_some_and(|p| p.checked_add(1) == Some(v))
        {
            last.1.push(v);
            continue;
        }
        groups.push((addr, vec![v]));
    }
    let mut used = vec![false; groups.len()];
    let mut out = Vec::new();
    for i in 0..groups.len() {
        if used[i] {
            continue;
        }
        let addr = groups[i].0;
        let mut vals = groups[i].1.clone();
        used[i] = true;
        for j in i + 1..groups.len() {
            if !used[j] && groups[j].0 == addr {
                vals.extend_from_slice(&groups[j].1);
                used[j] = true;
            }
        }
        vals.sort_unstable();
        vals.dedup();
        out.push((arm_from_vals(&vals), addr));
    }
    out
}

pub(super) fn arm_from_vals(vals: &[i64]) -> SwitchArm {
    match vals {
        [v] => SwitchArm::Dense(*v),
        xs if xs.len() > 1 && xs.windows(2).all(|w| w[0].checked_add(1) == Some(w[1])) => {
            SwitchArm::Range { lo: xs[0], hi: *xs.last().unwrap() }
        }
        xs => SwitchArm::Cluster(xs.to_vec()),
    }
}

pub(super) fn read_u32(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    let a: [u8; 4] = b[..].try_into().ok()?;
    Some(u32::from_le_bytes(a))
}

pub(super) fn read_u8(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u8> {
    code.bytes_at(addr, 1)?.first().copied()
}

pub(super) fn read_u64(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u64> {
    let b = code.bytes_at(addr, 8)?;
    let a: [u8; 8] = b[..].try_into().ok()?;
    Some(u64::from_le_bytes(a))
}
