//! Непрозрачные предикаты (спек G §5): алгебра по модулю 2, не SMT.
//!
//! `x*(x+1)` чётно на `int`; `% 2 == 0` (и MSVC `cdq`/`and 1`/`xor`/`sub`)
//! всегда истинно. Доказанный `Branch` сворачивается в живую руку; мёртвая
//! удаляется из CFG. Недоказанная ветка остаётся веткой.
//!
//! Правила вывода направленные (DEOBF-7): «ноль» и «не ноль» доказываются
//! отдельно. `~v` не ноль, если `v` — ноль, но из «`v` не ноль» ничего не
//! следует. `Piece(hi, lo)` — ноль, только если ноль обе половины; не ноль —
//! если не ноль хоть одна. `SubPiece(x, k)` — ноль, если ноль `x`, но не
//! наоборот. Младший бит (ANF по модулю 2) снимает `Piece` и сужения: он у
//! них общий.
//!
//! Атом `Load` в ANF — адрес **и эпоха памяти** (блок и число `Store`/`Call`
//! перед чтением): два чтения одного адреса через `Store` — разные атомы
//! (DEOBF-6). ANF больше [`MAX_MONOMIALS`] мономов — «не доказано», а не
//! экспонента (DEOBF-2).
//!
//! Младший бит (RV-H, находка 3): `a << s` — ноль при `s ≠ 0`, `lsb(a)` при
//! `s == 0`, а при неизвестном `s` — атом (раньше — «без сдвига», и
//! `((x << y) ^ x) & 1` «доказывался» нулём). `!v` — инверсия бита только у
//! значения 0/1 (сравнения, логические операции): `!2 == 0`. Значение,
//! зависящее от места (переменная с несколькими определениями — `Assign`
//! или результат `Call`, узел с чтением памяти), — атом своего места; тот
//! же узел в другой точке — другой атом, и `expr_eq` сравнивает его так же.
//! Ключ адреса — точная форма ([`high_util::linear_exact`]), без снятия
//! `Piece` и расширений.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use rustc_hash::{FxHashMap, FxHashSet};
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode};

use crate::high_util::{self, At, Budget, Defs, Peel, Work};

/// Потолок мономов ANF: произведение двух сумм — их произведение по числу
/// мономов, и цепочка `IntMult` без предела растёт экспоненциально.
const MAX_MONOMIALS: usize = 256;

/// Свернуть доказанно-константные условные переходы. [`Meter::tick`] — один
/// проход; [`Meter::spend_ops`] — узлы, обойдённые доказательством, и блоки.
pub(crate) fn apply(high: &mut HighFunc, meter: &mut Meter) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let defs = Defs::new(high);
    let mut w = Work::default();
    let mut diags = Vec::new();
    let mut folds: Vec<(usize, BlockId, u64)> = Vec::new();
    let join = OnceCell::new();
    for i in 0..high.blocks.len() {
        let Some((cond, taken, fall, addr)) = cond_branch(&high.blocks[i]) else {
            continue;
        };
        let at_stmt = high.blocks[i].stmts.len().saturating_sub(1);
        let nonzero = {
            let mut cx =
                Cx { high, defs: &defs, w: &mut w, here: defs.epoch(i, at_stmt), join: &join };
            cx.nz(At { e: cond, def: None })
        };
        w.settle(meter)?;
        let Some(nonzero) = nonzero else {
            continue;
        };
        let live = if nonzero { Some(taken) } else { fall };
        let Some(dest) = live else {
            continue;
        };
        folds.push((i, dest, addr));
    }
    let changed = !folds.is_empty();
    for (i, dest, addr) in folds {
        rewrite_uncond(&mut high.blocks[i], dest, addr);
        diags.push(Diagnostic {
            kind: DiagnosticKind::OpaquePredicate,
            addr,
            message: "opaque predicate recovered".to_owned(),
        });
    }
    if changed {
        high_util::rebuild_preds(high);
    }
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)?;
    Ok(diags)
}

fn cond_branch(
    block: &vect_decomp::high::HighBlock,
) -> Option<(ExprId, BlockId, Option<BlockId>, u64)> {
    match block.stmts.last() {
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, addr }) => {
            Some((*c, *taken, *fall, *addr))
        }
        _ => None,
    }
}

fn rewrite_uncond(block: &mut vect_decomp::high::HighBlock, dest: BlockId, addr: u64) {
    let stmt = Stmt::Branch { cond: None, taken: dest, fall: None, leave: None, addr };
    match block.stmts.iter().rposition(Stmt::is_terminator) {
        Some(i) => block.stmts[i] = stmt,
        None => block.stmts.push(stmt),
    }
    block.succs = vec![dest];
}

/// Контекст доказательства одного условия.
struct Cx<'a> {
    high: &'a HighFunc,
    defs: &'a Defs,
    w: &'a mut Work,
    /// Эпоха памяти самого условия (терминатор блока).
    here: (u32, u32),
    /// [`join_blocks`] — лениво, один раз на проход.
    join: &'a OnceCell<FxHashMap<VarId, usize>>,
}

impl Cx<'_> {
    fn peek(&self, at: At) -> At {
        high_util::peek_at(self.high, at, self.defs)
    }

    /// Снять подстановки, `Copy`, `ZExt`, `SExt` и тождественные сужения —
    /// всё, что не меняет ни «ноль», ни «не ноль».
    fn strict(&self, at: At) -> At {
        let mut cur = self.peek(at);
        for _ in 0..high_util::MAX_DEPTH {
            cur = At { e: high_util::norm(self.high, cur.e, self.defs), def: cur.def };
            match self.high.expr(cur.e) {
                ExprKind::Op {
                    code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
                    args,
                    ..
                } if args.len() == 1 => {
                    cur = self.peek(At { e: args[0], def: cur.def });
                }
                _ => return cur,
            }
        }
        cur
    }

    fn binop(&self, at: At, code: OpCode) -> Option<(At, At)> {
        let p = self.strict(at);
        match self.high.expr(p.e) {
            ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
                Some((At { e: args[0], def: p.def }, At { e: args[1], def: p.def }))
            }
            _ => None,
        }
    }

    /// Как [`Self::binop`], но сквозь обёртки, сохраняющие младшие 32 бита
    /// ([`Self::low32`]): только для вопросов о них.
    fn binop_low(&self, at: At, code: OpCode) -> Option<(At, At)> {
        let p = self.low32(at);
        match self.high.expr(p.e) {
            ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
                Some((At { e: args[0], def: p.def }, At { e: args[1], def: p.def }))
            }
            _ => None,
        }
    }

    /// Снять подстановки и обёртки, у которых младшие 32 бита те же, что у
    /// аргумента: `Copy`, `ZExt`/`SExt`, `SubPiece(x, 0)`, `Piece(hi, lo) →
    /// lo` — только пока ширина не меньше 4 байт. [`Peel::Low`] снимал и
    /// сужения до байта, и `zext(x:1)` выдавал за `x`.
    fn low32(&self, at: At) -> At {
        let high = self.high;
        let mut cur = self.peek(at);
        for _ in 0..high_util::MAX_DEPTH {
            let next = match high.expr(cur.e) {
                ExprKind::Op {
                    code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
                    args,
                    ..
                } if args.len() == 1 => args[0],
                ExprKind::Op { code: OpCode::SubPiece, args, size }
                    if args.len() == 2
                        && *size >= 4
                        && self.is_const(At { e: args[1], def: cur.def }, 0) =>
                {
                    args[0]
                }
                ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => args[1],
                _ => return cur,
            };
            if high_util::size_of(high, high_util::peek(high, next, self.defs)) < 4 {
                return cur;
            }
            cur = self.peek(At { e: next, def: cur.def });
        }
        cur
    }

    fn unop(&self, at: At, code: OpCode) -> Option<At> {
        let p = self.strict(at);
        match self.high.expr(p.e) {
            ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 1 => {
                Some(At { e: args[0], def: p.def })
            }
            _ => None,
        }
    }

    fn is_const(&self, at: At, want: u64) -> bool {
        high_util::is_const(self.high, at.e, self.defs, want)
    }

    fn same(&mut self, a: At, b: At) -> bool {
        high_util::expr_eq_at(self.high, a, b, self.defs, Some(self.here), self.w)
    }

    /// Условие: `Some(true)` — доказанно не ноль, `Some(false)` — ноль.
    fn nz(&mut self, at: At) -> Option<bool> {
        let mut budget = Budget::new();
        let r = self.nz_rec(at, &mut budget);
        self.w.add(u64::from(budget.used()));
        r
    }

    fn nz_rec(&mut self, at: At, budget: &mut Budget) -> Option<bool> {
        if !budget.enter() {
            return None;
        }
        let r = self.nz_step(at, budget);
        budget.leave();
        r
    }

    fn nz_step(&mut self, at: At, budget: &mut Budget) -> Option<bool> {
        let p = self.strict(at);
        if let Some(c) = high_util::const_val(self.high, p.e, self.defs) {
            return Some(c != 0);
        }
        let high = self.high;
        match high.expr(p.e) {
            ExprKind::Op { code: OpCode::BoolNot, args, .. } if args.len() == 1 => {
                self.nz_rec(At { e: args[0], def: p.def }, budget).map(|b| !b)
            }
            // `~v` не ноль, если `v` — ноль; «`v` не ноль» о `~v` молчит.
            ExprKind::Op { code: OpCode::IntNot, args, .. } if args.len() == 1 => {
                (self.nz_rec(At { e: args[0], def: p.def }, budget) == Some(false)).then_some(true)
            }
            ExprKind::Op { code: OpCode::IntEqual, args, .. } if args.len() == 2 => {
                self.eq_zeroish(At { e: args[0], def: p.def }, At { e: args[1], def: p.def })
            }
            ExprKind::Op { code: OpCode::IntNotEqual, args, .. } if args.len() == 2 => self
                .eq_zeroish(At { e: args[0], def: p.def }, At { e: args[1], def: p.def })
                .map(|b| !b),
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
                let hi = self.nz_rec(At { e: args[0], def: p.def }, budget);
                let lo = self.nz_rec(At { e: args[1], def: p.def }, budget);
                match (hi, lo) {
                    (Some(false), Some(false)) => Some(false),
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    _ => None,
                }
            }
            _ if self.identically_zero(p) => Some(false),
            _ => None,
        }
    }

    fn eq_zeroish(&mut self, a: At, b: At) -> Option<bool> {
        if self.identically_zero(a) && self.identically_zero(b) {
            return Some(true);
        }
        if self.is_const(b, 0) {
            return self.is_zero_value(a);
        }
        if self.is_const(a, 0) {
            return self.is_zero_value(b);
        }
        if self.same(a, b) {
            return Some(true);
        }
        None
    }

    /// `Some(true)` — доказанно ноль, `Some(false)` — доказанно не ноль.
    fn is_zero_value(&mut self, at: At) -> Option<bool> {
        if self.identically_zero(at) {
            return Some(true);
        }
        if let Some((x, y)) = self.binop(at, OpCode::IntAnd)
            && self.same(x, y)
        {
            return self.is_zero_value(x);
        }
        // `n % 2` — это 0 или ±1; младший байт ±1 не ноль, так что сужение
        // ответа не меняет.
        let p = self.strict(at);
        let width = high_util::size_of(self.high, p.e);
        let rem_at = match self.high.expr(p.e) {
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && self.is_const(At { e: args[1], def: p.def }, 0) =>
            {
                At { e: args[0], def: p.def }
            }
            _ => p,
        };
        if let Some(n) = self.rem2_of(rem_at, width) {
            return self.lsb_const(n).map(|odd| !odd);
        }
        None
    }

    fn identically_zero(&mut self, at: At) -> bool {
        let mut budget = Budget::new();
        let r = self.iz_rec(at, &mut budget);
        self.w.add(u64::from(budget.used()));
        r
    }

    fn iz_rec(&mut self, at: At, budget: &mut Budget) -> bool {
        if !budget.enter() {
            return false;
        }
        let r = self.iz_step(at, budget);
        budget.leave();
        r
    }

    fn iz_step(&mut self, at: At, budget: &mut Budget) -> bool {
        let p = self.strict(at);
        if self.is_const(p, 0) {
            return true;
        }
        if let Some(n) = self.rem2_of(p, high_util::size_of(self.high, p.e))
            && self.lsb_const(n) == Some(false)
        {
            return true;
        }
        if let Some(n) = self.and1_of(p)
            && self.lsb_const(n) == Some(false)
        {
            return true;
        }
        let high = self.high;
        match high.expr(p.e) {
            ExprKind::Op { code: OpCode::IntAnd | OpCode::IntMult, args, .. }
                if args.len() == 2 =>
            {
                self.iz_rec(At { e: args[0], def: p.def }, budget)
                    || self.iz_rec(At { e: args[1], def: p.def }, budget)
            }
            ExprKind::Op { code: OpCode::IntXor | OpCode::IntSub, args, .. } if args.len() == 2 => {
                self.same(At { e: args[0], def: p.def }, At { e: args[1], def: p.def })
            }
            // Сужение нуля — ноль; обратное неверно.
            ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
                self.iz_rec(At { e: args[0], def: p.def }, budget)
            }
            // Ноль — только если ноль обе половины.
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
                self.iz_rec(At { e: args[0], def: p.def }, budget)
                    && self.iz_rec(At { e: args[1], def: p.def }, budget)
            }
            _ => false,
        }
    }

    /// `n % 2` как `IntSRem`/`IntRem`, MSVC `cdq`: `((n&1)^s)-s`, или x86
    /// `and 0x80000001` + `jns` + `((t-1)|-2)+1`.
    ///
    /// `width` — сколько младших байт `at` смотрит вызывающий: шаблон x86
    /// `/Od` доказывает `n % 2` только для младших 32 бит слота φ (старшая
    /// половина регистра в нём не участвует).
    fn rem2_of(&mut self, at: At, width: u16) -> Option<At> {
        let p = self.strict(at);
        if width <= 4
            && let ExprKind::Var(v) = self.high.expr(p.e)
            && self.high.phi.get(v.index()) == Some(&true)
            && let Some(n) = self.msvc32_srem2(*v)
        {
            return Some(n);
        }
        if let Some((n, d)) =
            self.binop(p, OpCode::IntSRem).or_else(|| self.binop(p, OpCode::IntRem))
            && self.is_const(d, 2)
        {
            return Some(n);
        }
        let (xor_e, sign) = self.binop(p, OpCode::IntSub)?;
        let (a, b) = self.binop(xor_e, OpCode::IntXor)?;
        let n = if let Some(n) = self.and1_of(a)
            && self.same(b, sign)
        {
            n
        } else if let Some(n) = self.and1_of(b)
            && self.same(a, sign)
        {
            n
        } else {
            return None;
        };
        self.is_cdq_sign(sign, n).then_some(n)
    }

    /// MSVC x86 `/Od`: `t = n & 0x80000001; jns join; t = ((t-1)|-2)+1; join: φ`.
    ///
    /// Доказывает, что φ `v` на входе `join` — ноль ровно тогда, когда `n`
    /// чётно. Для этого проверяется вся форма, а не только правка: φ стоит
    /// в `join` (`phi_blocks`), у `join` ровно два предшественника — развилка
    /// и правка; правка — единственный путь развилка → правка → `join`;
    /// значение слота на выходе развилки — само `t`; каждое отрицательное `t`
    /// уходит в правку (неотрицательное `t` ∈ {0, 1} правка не портит: 0 → 0,
    /// 1 → −1); все сравнения — в 32 битах. Места вычисления (`At::def`) —
    /// настоящие операторы развилки и правки, не место вопроса.
    fn msvc32_srem2(&mut self, v: VarId) -> Option<At> {
        let high = self.high;
        let origin = high.vars.get(v.index())?.origin;
        let join_i = self.phi_block(v)?;
        let join = &high.blocks[join_i];
        let mut preds: Vec<_> = if join.preds.is_empty() {
            high.blocks.iter().filter(|b| b.succs.contains(&join.id)).map(|b| b.id).collect()
        } else {
            join.preds.clone()
        };
        preds.sort_unstable();
        preds.dedup();
        if preds.len() != 2 {
            return None;
        }
        let mut fork: Option<usize> = None;
        let mut adjust: Option<usize> = None;
        for &pid in &preds {
            let pi = self.defs.index_of(pid)?;
            match high.blocks[pi].stmts.last() {
                Some(Stmt::Branch { cond: Some(_), .. }) if fork.is_none() => fork = Some(pi),
                _ if adjust.is_none() => adjust = Some(pi),
                _ => return None,
            }
        }
        let (fi, ai) = (fork?, adjust?);
        let (fork, adjust) = (&high.blocks[fi], &high.blocks[ai]);
        // Правка — только между развилкой и `join`.
        if adjust.succs.as_slice() != [join.id] || !only_pred(high, adjust, fork.id) {
            return None;
        }
        let Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) = fork.stmts.last()
        else {
            return None;
        };
        let mut succs = fork.succs.clone();
        succs.sort_unstable();
        succs.dedup();
        let mut want = vec![adjust.id, join.id];
        want.sort_unstable();
        if succs != want {
            return None;
        }
        let cond_at = At { e: *c, def: Some((fi, fork.stmts.len() - 1)) };
        let (t, taken_if_negative) = self.sign_test(cond_at)?;
        let negative_to_adjust =
            if taken_if_negative { *taken == adjust.id } else { *fall == Some(adjust.id) };
        if !negative_to_adjust {
            return None;
        }
        let n = self.and_sign_lsb(t)?;
        // Путь развилка → `join` несёт в слот `t` без правки.
        let (fv, fs) = last_write(high, fork, origin)?;
        let fv = self.low32(At { e: fv, def: Some((fi, fs)) });
        if !self.same(fv, t) {
            return None;
        }
        let (adj, as_) = last_write(high, adjust, origin)?;
        self.is_srem2_adjust(At { e: adj, def: Some((ai, as_)) }, t).then_some(n)
    }

    /// Блок φ `v`: из `phi_blocks` построителя. У High, собранного руками,
    /// их нет вовсе — тогда первый блок, что читает `v` и не пишет её.
    fn phi_block(&self, v: VarId) -> Option<usize> {
        let high = self.high;
        if high.phi_blocks.is_empty() {
            return self.join.get_or_init(|| join_blocks(high)).get(&v).copied();
        }
        let (_, b) = high.phi_blocks.iter().find(|(x, _)| *x == v)?;
        self.defs.index_of(*b)
    }

    /// Условие — проверка знака 32-битного `t`: `t < 0` или `0 < t` (и их
    /// `!`). Второе — берётся ли переход `taken` на **каждом** отрицательном
    /// `t` (иначе на каждом отрицательном берётся `fall`).
    fn sign_test(&mut self, cond: At) -> Option<(At, bool)> {
        let mut cur = cond;
        let mut negated = false;
        while let Some(inner) = self.unop(cur, OpCode::BoolNot) {
            negated = !negated;
            cur = inner;
        }
        // `0 <= t` — ровно `!(t < 0)`: так упрощение High пишет отрицание
        // сравнения (`not-slt`).
        if let Some((a, b)) = self.binop(cur, OpCode::IntSLessEqual)
            && self.is_const(a, 0)
            && high_util::size_of(self.high, self.peek(b).e) == 4
        {
            return Some((b, negated));
        }
        let (a, b) = self.binop(cur, OpCode::IntSLess)?;
        // `t < 0` — истинно на отрицательных; `0 < t` — ложно на них.
        let (t, true_if_negative) = if self.is_const(b, 0) {
            (a, true)
        } else if self.is_const(a, 0) {
            (b, false)
        } else {
            return None;
        };
        if high_util::size_of(self.high, self.peek(t).e) != 4 {
            return None;
        }
        Some((t, true_if_negative != negated))
    }

    fn and_sign_lsb(&mut self, id: At) -> Option<At> {
        if high_util::size_of(self.high, self.strict(id).e) != 4 {
            return None;
        }
        let (a, b) = self.binop(id, OpCode::IntAnd)?;
        if self.is_const(b, SIGN_AND_LSB) {
            Some(a)
        } else if self.is_const(a, SIGN_AND_LSB) {
            Some(b)
        } else {
            None
        }
    }

    /// `((t-1)|-2)+1` в младших 32 битах слота: каждая ступень — 32-битная
    /// операция, завёрнутая в `Piece(старшая половина, результат)`, поэтому
    /// операции ищутся сквозь `Piece` ([`Peel::Low`]) — важны только младшие
    /// биты, которые потом и проверяются.
    fn is_srem2_adjust(&mut self, e: At, t: At) -> bool {
        let Some((x, y)) = self.binop_low(e, OpCode::IntAdd) else {
            return false;
        };
        let or_e = if self.is_const(y, 1) {
            x
        } else if self.is_const(x, 1) {
            y
        } else {
            return false;
        };
        let Some((a, b)) = self.binop_low(or_e, OpCode::IntOr) else {
            return false;
        };
        let sub_e = if self.is_const(b, MINUS_TWO_U32) {
            a
        } else if self.is_const(a, MINUS_TWO_U32) {
            b
        } else {
            return false;
        };
        let Some((s, one)) = self.binop_low(sub_e, OpCode::IntSub) else {
            return false;
        };
        self.is_const(one, 1) && self.same(s, t)
    }

    fn and1_of(&mut self, id: At) -> Option<At> {
        let (a, b) = self.binop(id, OpCode::IntAnd)?;
        if self.is_const(b, 1) {
            Some(a)
        } else if self.is_const(a, 1) {
            Some(b)
        } else {
            None
        }
    }

    fn is_cdq_sign(&mut self, sign: At, n: At) -> bool {
        let s = self.peel_keep_hi(sign);
        match self.high.expr(s.e) {
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.len() == 2 && self.is_const(At { e: args[1], def: s.def }, 4) =>
            {
                let inner = self.peel_keep_hi(At { e: args[0], def: s.def });
                match self.high.expr(inner.e) {
                    ExprKind::Op { code: OpCode::IntSExt, args: a, .. } if a.len() == 1 => {
                        self.same(At { e: a[0], def: inner.def }, n)
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Подстановки, `ZExt` и `SubPiece(x, 0)` — без `SExt`: знак `cdq` живёт
    /// в старшей половине.
    fn peel_keep_hi(&self, at: At) -> At {
        let mut cur = self.peek(at);
        let mut seen = FxHashSet::default();
        loop {
            if !seen.insert(cur.e) {
                return cur;
            }
            match self.high.expr(cur.e) {
                ExprKind::Op { code: OpCode::IntZExt, args, .. } if args.len() == 1 => {
                    cur = self.peek(At { e: args[0], def: cur.def });
                }
                ExprKind::Op { code: OpCode::SubPiece, args, .. }
                    if args.len() == 2 && self.is_const(At { e: args[1], def: cur.def }, 0) =>
                {
                    cur = self.peek(At { e: args[0], def: cur.def });
                }
                _ => return cur,
            }
        }
    }

    fn lsb_const(&mut self, id: At) -> Option<bool> {
        let mut memo = FxHashMap::default();
        let mut budget = Budget::new();
        let anf = self.lsb_anf(id, &mut memo, &mut budget);
        self.w.add(u64::from(budget.used()));
        let anf = anf?;
        anf_const(&anf)
    }

    /// ANF младшего бита `id`; `None` — предел мономов или узлов.
    fn lsb_anf(&mut self, id: At, memo: &mut AnfMemo, budget: &mut Budget) -> Option<Rc<Anf>> {
        let e = high_util::peel_at(self.high, id, self.defs, Peel::Low);
        let key = (e.e, e.def);
        if let Some(hit) = memo.get(&key) {
            return Some(Rc::clone(hit));
        }
        if !budget.enter() {
            return None;
        }
        let high = self.high;
        let at = |x: ExprId| At { e: x, def: e.def };
        // Значение, зависящее от места (чтение памяти, переменная с
        // несколькими определениями), — атом этого места: тот же узел в
        // другой точке — другой атом.
        let place = self.place(e);
        let anf: Anf = match high.expr(e.e) {
            ExprKind::Const { value, .. } => bit(*value & 1 != 0),
            ExprKind::Var(v) => atom(Atom::Var {
                var: v.index() as u32,
                place: self.defs.is_multi(*v).then_some(place),
            }),
            ExprKind::Load { addr, size, .. } => atom(self.load_atom(e, *addr, *size)),
            ExprKind::Op { code, args, .. } => match (*code, args.as_slice()) {
                (OpCode::IntAdd | OpCode::IntXor | OpCode::IntSub, [a, b]) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    let y = self.lsb_anf(at(*b), memo, budget)?;
                    anf_xor(&x, &y)
                }
                (OpCode::IntMult | OpCode::IntAnd, [a, b]) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    let y = self.lsb_anf(at(*b), memo, budget)?;
                    anf_and(&x, &y)?
                }
                (OpCode::IntOr, [a, b]) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    let y = self.lsb_anf(at(*b), memo, budget)?;
                    anf_xor(&anf_xor(&x, &y), &anf_and(&x, &y)?)
                }
                (OpCode::IntNot, [a]) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    anf_xor(&x, &bit(true))
                }
                // `!v` — это `v == 0`, а не `v ^ 1`: младший бит `!2` — 0, а
                // не 1. Инверсия бита верна, только если `v` — 0 или 1.
                (OpCode::BoolNot, [a]) if self.is_bool(at(*a)) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    anf_xor(&x, &bit(true))
                }
                (OpCode::IntNegate | OpCode::IntZExt | OpCode::IntSExt, [a]) => {
                    (*self.lsb_anf(at(*a), memo, budget)?).clone()
                }
                // Младший бит `a << s` — `lsb(a)`, только если `s == 0`;
                // при `s ≠ 0` (и при `s` не меньше ширины) — ноль. Сдвиг на
                // неизвестное — не «без сдвига», а атом.
                (OpCode::IntLeft, [a, s]) => match high_util::const_val(high, *s, self.defs) {
                    Some(0) => (*self.lsb_anf(at(*a), memo, budget)?).clone(),
                    Some(_) => bit(false),
                    None if self.count_nonzero(at(*s)) => bit(false),
                    None => atom(self.expr_atom(e, place)),
                },
                (OpCode::SubPiece, [a, off]) if self.is_const(at(*off), 0) => {
                    (*self.lsb_anf(at(*a), memo, budget)?).clone()
                }
                (OpCode::Piece, [_, lo]) => (*self.lsb_anf(at(*lo), memo, budget)?).clone(),
                _ => atom(self.expr_atom(e, place)),
            },
        };
        budget.leave();
        if anf.len() > MAX_MONOMIALS {
            return None;
        }
        let anf = Rc::new(anf);
        memo.insert(key, Rc::clone(&anf));
        Some(anf)
    }

    /// Атом чтения: адрес (база + смещение) и эпоха памяти места, где
    /// значение вычислено. Адрес не разобран — сам узел `Load` в той же
    /// эпохе; если в адресе переменная с несколькими определениями — в том
    /// же месте, эпохи мало.
    fn load_atom(&mut self, load: At, addr: ExprId, size: u16) -> Atom {
        let epoch = match load.def {
            Some((b, s)) => self.defs.epoch(b, s),
            None => self.here,
        };
        match self.addr_key(At { e: addr, def: load.def }) {
            Some((base, offset)) => Atom::Load { base, offset, size, epoch },
            None => Atom::LoadAt {
                expr: load.e.index() as u32,
                epoch,
                place: self.defs.has_multi_var(self.high, addr).then(|| self.place(load)),
            },
        }
    }

    /// Точная форма адреса ([`high_util::linear_exact`]): константа или
    /// переменная с единственным определением плюс смещение. Раньше —
    /// [`Peel::Low`], и `[Piece(a, p)]` с `[Piece(b, p)]` (или `zext(p + 1)`
    /// с `p + 1`) давали один атом.
    fn addr_key(&mut self, id: At) -> Option<(u32, i64)> {
        let (k, terms) = high_util::linear_exact(self.high, id.e, self.defs, self.w);
        match terms.as_slice() {
            [] => Some((u32::MAX, k as i64)),
            [(t, 1)] => match self.high.expr(*t) {
                ExprKind::Var(v) if !self.defs.is_multi(*v) => Some((v.index() as u32, k as i64)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Место, где вычислено значение `at`: оператор определения или место
    /// вопроса.
    fn place(&self, at: At) -> (u32, u32) {
        match at.def {
            Some((b, s)) => (b as u32, s as u32),
            None => HERE,
        }
    }

    /// Атом неразобранного узла: сам узел, а если его значение зависит от
    /// места ([`Defs::relocatable`]) — ещё и место.
    fn expr_atom(&self, at: At, place: (u32, u32)) -> Atom {
        Atom::Expr {
            expr: at.e.index() as u32,
            place: (!self.defs.relocatable(self.high, at.e)).then_some(place),
        }
    }

    /// Значение — 0 или 1: сравнение или логическая операция.
    fn is_bool(&self, at: At) -> bool {
        let p = self.strict(at);
        matches!(
            self.high.expr(p.e),
            ExprKind::Op {
                code: OpCode::IntEqual
                    | OpCode::IntNotEqual
                    | OpCode::IntLess
                    | OpCode::IntLessEqual
                    | OpCode::IntSLess
                    | OpCode::IntSLessEqual
                    | OpCode::IntCarry
                    | OpCode::IntSCarry
                    | OpCode::IntSBorrow
                    | OpCode::BoolAnd
                    | OpCode::BoolOr
                    | OpCode::BoolNot,
                ..
            }
        )
    }

    /// Счётчик сдвига доказанно не ноль: ненулевая константа или `x | c` с
    /// ненулевой `c` (без рекурсии: вопрос задают изнутри ANF).
    fn count_nonzero(&self, at: At) -> bool {
        let p = self.strict(at);
        if let Some(c) = high_util::const_val(self.high, p.e, self.defs) {
            return c != 0;
        }
        match self.high.expr(p.e) {
            ExprKind::Op { code: OpCode::IntOr, args, .. } if args.len() == 2 => args
                .iter()
                .any(|&a| high_util::const_val(self.high, a, self.defs).is_some_and(|c| c != 0)),
            _ => false,
        }
    }
}

/// Место вопроса ([`Cx::place`] при `At::def == None`).
const HERE: (u32, u32) = (u32::MAX, u32::MAX);

const SIGN_AND_LSB: u64 = 0x8000_0001;
const MINUS_TWO_U32: u64 = 0xFFFF_FFFE;

/// Последняя запись слота `origin` в блоке: источник `Assign` и номер
/// оператора. `None` — слот в блоке не пишут, или после записи стоит вызов
/// (он портит регистр — результатом или по модели вызова).
fn last_write(high: &HighFunc, block: &HighBlock, origin: VarOrigin) -> Option<(ExprId, usize)> {
    for (i, s) in block.stmts.iter().enumerate().rev() {
        match s {
            Stmt::Assign { dst, src, .. }
                if high.vars.get(dst.index()).is_some_and(|v| v.origin == origin) =>
            {
                return Some((*src, i));
            }
            Stmt::Call { .. } => return None,
            _ => {}
        }
    }
    None
}

/// Единственный предшественник `block` — `pred`.
fn only_pred(high: &HighFunc, block: &HighBlock, pred: BlockId) -> bool {
    let mut preds: Vec<BlockId> = if block.preds.is_empty() {
        high.blocks.iter().filter(|b| b.succs.contains(&block.id)).map(|b| b.id).collect()
    } else {
        block.preds.clone()
    };
    preds.sort_unstable();
    preds.dedup();
    preds.as_slice() == [pred]
}

/// Первый по порядку блок, который читает переменную и не пишет её —
/// для каждой переменной разом (DEC-12: раньше — обход всех блоков и их
/// выражений на каждый вопрос [`Cx::msvc32_srem2`]).
///
/// «Читает» — `Var` в выражении `Assign` (источник), `Store`, аргументе
/// `Call`, условии `Branch`, значении `Return`; «пишет» — `Assign` в неё.
fn join_blocks(high: &HighFunc) -> FxHashMap<VarId, usize> {
    let mut join = FxHashMap::default();
    let mut used: FxHashSet<VarId> = FxHashSet::default();
    let mut assigned: FxHashSet<VarId> = FxHashSet::default();
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    let mut stack: Vec<ExprId> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        used.clear();
        assigned.clear();
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    assigned.insert(*dst);
                    stack.push(*src);
                }
                Stmt::Store { addr, val, .. } => stack.extend([*addr, *val]),
                Stmt::Call { args, .. } => stack.extend(args.iter().copied()),
                Stmt::Branch { cond: Some(c), .. } => stack.push(*c),
                Stmt::Return { val: Some(e), .. } | Stmt::JumpInd { target: e, .. } => {
                    stack.push(*e)
                }
                _ => {}
            }
            // Стеком и с множеством обойдённых: DAG без этого — экспонента.
            seen.clear();
            while let Some(e) = stack.pop() {
                if !seen.insert(e) {
                    continue;
                }
                match high.expr(e) {
                    ExprKind::Var(x) => {
                        used.insert(*x);
                    }
                    ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                    ExprKind::Load { addr, .. } => stack.push(*addr),
                    _ => {}
                }
            }
        }
        for &v in &used {
            if !assigned.contains(&v) {
                join.entry(v).or_insert(bi);
            }
        }
    }
    join
}

/// XOR мономов над LSB атомов. Пустое множество — 0; `{∅}` — 1.
type Anf = BTreeSet<BTreeSet<Atom>>;

/// ANF по узлу и месту его вычисления.
type AnfMemo = FxHashMap<(ExprId, Option<(usize, usize)>), Rc<Anf>>;

/// Атом ANF. `place` — место вычисления (оператор или [`HERE`]) у значений,
/// зависящих от места: переменная с несколькими определениями, узел с
/// чтением памяти или такой переменной. `None` — значение от места не
/// зависит.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    Var {
        var: u32,
        place: Option<(u32, u32)>,
    },
    /// Чтение `base + offset` шириной `size` в эпохе памяти `epoch`.
    Load {
        base: u32,
        offset: i64,
        size: u16,
        epoch: (u32, u32),
    },
    /// Чтение с неразобранным адресом — сам узел в своей эпохе.
    LoadAt {
        expr: u32,
        epoch: (u32, u32),
        place: Option<(u32, u32)>,
    },
    Expr {
        expr: u32,
        place: Option<(u32, u32)>,
    },
}

fn anf_const(anf: &Anf) -> Option<bool> {
    if anf.is_empty() {
        Some(false)
    } else if anf.len() == 1 && anf.iter().next().is_some_and(|m| m.is_empty()) {
        Some(true)
    } else {
        None
    }
}

fn bit(v: bool) -> Anf {
    if v {
        let mut s = Anf::new();
        s.insert(BTreeSet::new());
        s
    } else {
        Anf::new()
    }
}

fn atom(a: Atom) -> Anf {
    let mut m = BTreeSet::new();
    m.insert(a);
    let mut s = Anf::new();
    s.insert(m);
    s
}

fn anf_xor(a: &Anf, b: &Anf) -> Anf {
    let mut out = a.clone();
    for m in b {
        if !out.remove(m) {
            out.insert(m.clone());
        }
    }
    out
}

/// Произведение; `None`, если мономов вышло бы больше [`MAX_MONOMIALS`].
fn anf_and(a: &Anf, b: &Anf) -> Option<Anf> {
    if a.len().saturating_mul(b.len()) > MAX_MONOMIALS * MAX_MONOMIALS {
        return None;
    }
    let mut out = Anf::new();
    for m1 in a {
        for m2 in b {
            let mut m = m1.clone();
            m.extend(m2.iter().copied());
            if !out.remove(&m) {
                out.insert(m);
            }
        }
    }
    (out.len() <= MAX_MONOMIALS).then_some(out)
}
