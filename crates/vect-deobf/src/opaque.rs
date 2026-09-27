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

    /// Как [`Self::binop`], но сквозь `Piece` и сужения: только для вопросов
    /// о младших битах.
    fn binop_low(&self, at: At, code: OpCode) -> Option<(At, At)> {
        let p = high_util::peel_at(self.high, at, self.defs, Peel::Low);
        match self.high.expr(p.e) {
            ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
                Some((At { e: args[0], def: p.def }, At { e: args[1], def: p.def }))
            }
            _ => None,
        }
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
    fn msvc32_srem2(&mut self, v: VarId) -> Option<At> {
        let high = self.high;
        let origin = high.vars.get(v.index())?.origin;
        let join = &high.blocks[*self.join.get_or_init(|| join_blocks(high)).get(&v)?];
        let preds: Vec<_> = if join.preds.len() >= 2 {
            join.preds.clone()
        } else {
            high.blocks.iter().filter(|b| b.succs.contains(&join.id)).map(|b| b.id).collect()
        };
        if preds.len() != 2 {
            return None;
        }
        let mut fork: Option<&HighBlock> = None;
        let mut adjust: Option<&HighBlock> = None;
        for &pid in &preds {
            let pb = high_util::block(high, self.defs, pid)?;
            match pb.stmts.last() {
                Some(Stmt::Branch { cond: Some(_), .. }) if fork.is_none() => fork = Some(pb),
                _ if adjust.is_none() => adjust = Some(pb),
                _ => return None,
            }
        }
        let fork = fork?;
        let adjust = adjust?;
        let Some(Stmt::Branch { cond: Some(c), .. }) = fork.stmts.last() else {
            return None;
        };
        let t = self.sless_arg(At { e: *c, def: None })?;
        let n = self.and_sign_lsb(t)?;
        let adj = last_def(high, adjust, origin)?;
        self.is_srem2_adjust(At { e: adj, def: None }, t).then_some(n)
    }

    fn sless_arg(&mut self, cond: At) -> Option<At> {
        let inner = self.unop(cond, OpCode::BoolNot).unwrap_or(cond);
        let (a, b) = self.binop(inner, OpCode::IntSLess)?;
        if self.is_const(b, 0) {
            Some(a)
        } else if self.is_const(a, 0) {
            Some(b)
        } else {
            None
        }
    }

    fn and_sign_lsb(&mut self, id: At) -> Option<At> {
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
        let anf: Anf = match high.expr(e.e) {
            ExprKind::Const { value, .. } => bit(*value & 1 != 0),
            ExprKind::Var(v) => atom(Atom::Var(v.index() as u32)),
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
                (OpCode::IntNot | OpCode::BoolNot, [a]) => {
                    let x = self.lsb_anf(at(*a), memo, budget)?;
                    anf_xor(&x, &bit(true))
                }
                (OpCode::IntNegate | OpCode::IntZExt | OpCode::IntSExt, [a]) => {
                    (*self.lsb_anf(at(*a), memo, budget)?).clone()
                }
                (OpCode::IntLeft, [a, s]) => match high_util::const_val(high, *s, self.defs) {
                    Some(sh) if sh >= 1 => bit(false),
                    _ => (*self.lsb_anf(at(*a), memo, budget)?).clone(),
                },
                (OpCode::SubPiece, [a, off]) if self.is_const(at(*off), 0) => {
                    (*self.lsb_anf(at(*a), memo, budget)?).clone()
                }
                (OpCode::Piece, [_, lo]) => (*self.lsb_anf(at(*lo), memo, budget)?).clone(),
                _ => atom(Atom::Expr(e.e.index() as u32)),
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
    /// значение вычислено. Адрес не разобран — сам узел `Load` в той же эпохе.
    fn load_atom(&mut self, load: At, addr: ExprId, size: u16) -> Atom {
        let epoch = match load.def {
            Some((b, s)) => self.defs.epoch(b, s),
            None => self.here,
        };
        match self.addr_key(At { e: addr, def: load.def }) {
            Some((base, offset)) => Atom::Load { base, offset, size, epoch },
            None => Atom::LoadAt { expr: load.e.index() as u32, epoch },
        }
    }

    fn addr_key(&mut self, id: At) -> Option<(u32, i64)> {
        let (k, terms) =
            high_util::linear(self.high, id.e, self.defs, self.w, Peel::Low, &|_| None);
        match terms.as_slice() {
            [] => Some((u32::MAX, k as i64)),
            [(t, 1)] => match self.high.expr(*t) {
                ExprKind::Var(v) => Some((v.index() as u32, k as i64)),
                _ => None,
            },
            _ => None,
        }
    }
}

const SIGN_AND_LSB: u64 = 0x8000_0001;
const MINUS_TWO_U32: u64 = 0xFFFF_FFFE;

fn last_def(high: &HighFunc, block: &HighBlock, origin: VarOrigin) -> Option<ExprId> {
    for s in block.stmts.iter().rev() {
        if let Stmt::Assign { dst, src, .. } = s
            && high.vars.get(dst.index()).is_some_and(|v| v.origin == origin)
        {
            return Some(*src);
        }
    }
    None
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Atom {
    Var(u32),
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
    },
    Expr(u32),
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
