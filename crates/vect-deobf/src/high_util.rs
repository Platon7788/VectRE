//! Общие помощники проходов деобфускатора над High (DEOBF-1).
//!
//! Раньше каждый проход (`mba`, `opaque`, `indirect`, `unflatten`, `vm`)
//! держал свою копию `unique_assigns`/`peel`/`linear`/`expr_eq`, и копии
//! разошлись: одни снимали `Piece`, другие нет, одни подставляли источник
//! переменной через `Load` и `Store`, другие проверяли константу по своей
//! ширине. Здесь — одна реализация с явными правилами.
//!
//! **Подстановка переменной.** `peek` заменяет не-φ переменную с
//! единственным `Assign` его источником. High строится из SSA: такая
//! переменная — одно SSA-значение, её определение доминирует над каждым
//! использованием, и значения φ внутри источника на месте использования те
//! же, что на месте определения (иначе использование не было бы под
//! доминатором). Поэтому подстановка корректна для **вопросов о значении**
//! (предикат, адрес таблицы). Для **переписи** выражения (MBA переносит
//! поддерево на место использования) этого мало: `Load` в поддереве читал
//! память в точке определения — [`Defs::relocatable`] разрешает перенос
//! только дереву без `Load` и без переменных с несколькими `Assign`.
//!
//! **Снятие обёрток.** [`Peel::Low`] снимает `Copy`, `ZExt`, `SExt`,
//! `SubPiece(x, 0)` и `Piece(hi, lo) → lo`: результат — те же **младшие
//! биты**. Это верно там, где потребителю важны только они (LSB-алгебра,
//! индекс таблицы, чей результат потом проверяется чтением таблицы).
//! [`Peel::Whole`] не снимает `Piece`: старшая половина — часть значения.
//! Ни один из них не годится для вывода «равно нулю» / «равны» — для этого
//! [`const_val`] и [`expr_eq`] считают точно, с учётом ширины.
//!
//! **Пределы.** Каждый обход — стеком или с глубиной не больше
//! [`MAX_DEPTH`] и узлами не больше бюджета [`Work`]: деревья после
//! подстановки — DAG, и без предела обход экспоненциален. Исчерпание — не
//! паника, а «не доказано».

use rustc_hash::{FxHashMap, FxHashSet};
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId};
use vect_decomp::{Exhausted, Meter};
use vect_ir::{BlockId, ImageHashSet, OpCode};

/// Глубина рекурсивного обхода выражения.
pub(crate) const MAX_DEPTH: u32 = 96;

/// Узлов на один вопрос (одно `expr_eq`, одна `linear`, одна ANF).
pub(crate) const MAX_NODES: u32 = 4096;

/// Счётчик работы прохода: узлы, обойдённые помощниками, списываются с
/// [`Meter`] пачкой — деобфускатор тратит бюджет по факту, а не по числу
/// блоков.
#[derive(Default)]
pub(crate) struct Work {
    nodes: u64,
}

impl Work {
    pub(crate) fn add(&mut self, n: u64) {
        self.nodes = self.nodes.saturating_add(n);
    }

    /// Списать накопленное с `meter`.
    pub(crate) fn settle(&mut self, meter: &mut Meter) -> Result<(), Exhausted> {
        let n = std::mem::take(&mut self.nodes);
        if n == 0 { Ok(()) } else { meter.spend_ops(n) }
    }
}

/// Бюджет одного вопроса: узлы и глубина.
pub(crate) struct Budget {
    nodes: u32,
    depth: u32,
    used: u32,
    /// Эпоха памяти места вопроса: значения «на месте» (`At::def == None`)
    /// вычислены в ней. `None` — место неизвестно.
    here: Option<(u32, u32)>,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Budget { nodes: MAX_NODES, depth: 0, used: 0, here: None }
    }

    /// Войти в узел; `false` — бюджет кончился, ответ «не доказано».
    pub(crate) fn enter(&mut self) -> bool {
        if self.nodes == 0 || self.depth >= MAX_DEPTH {
            return false;
        }
        self.nodes -= 1;
        self.used += 1;
        self.depth += 1;
        true
    }

    pub(crate) fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub(crate) fn used(&self) -> u32 {
        self.used
    }
}

/// Где определена переменная с единственным `Assign`.
#[derive(Clone, Copy)]
pub(crate) struct Def {
    pub(crate) src: ExprId,
    pub(crate) block: usize,
    pub(crate) stmt: usize,
}

/// Определения High одним проходом.
pub(crate) struct Defs {
    unique: FxHashMap<VarId, Def>,
    /// Переменные, которым присваивают больше одного раза (не SSA).
    multi: FxHashSet<VarId>,
    /// Блок по `BlockId` и по `start`.
    by_id: FxHashMap<BlockId, usize>,
    /// `mem_before[b][i]` — сколько `Store`/`Call` в блоке `b` до оператора
    /// `i` (эпоха памяти: два `Load` одного адреса в одной эпохе читают одно
    /// и то же).
    mem_before: Vec<Vec<u32>>,
}

impl Defs {
    pub(crate) fn new(high: &HighFunc) -> Self {
        let mut unique: FxHashMap<VarId, Def> = FxHashMap::default();
        // Сколько раз переменную определяют: `Assign` и результат `Call`.
        // Результат вызова — тоже определение: переменная, которую пишут два
        // вызова (или вызов и `Assign`), в разных точках держит разное, и
        // подставлять ей источник `Assign` нельзя.
        let mut count: FxHashMap<VarId, u32> = FxHashMap::default();
        let mut mem_before = Vec::with_capacity(high.blocks.len());
        for (bi, b) in high.blocks.iter().enumerate() {
            let mut n = 0u32;
            let mut row = Vec::with_capacity(b.stmts.len() + 1);
            for (si, s) in b.stmts.iter().enumerate() {
                row.push(n);
                match s {
                    Stmt::Assign { dst, src, .. } => {
                        if high.phi.get(dst.index()) == Some(&true) {
                            continue;
                        }
                        *count.entry(*dst).or_default() += 1;
                        unique.insert(*dst, Def { src: *src, block: bi, stmt: si });
                    }
                    Stmt::Call { ret, .. } => {
                        n += 1;
                        if let Some(r) = ret
                            && high.phi.get(r.index()) != Some(&true)
                        {
                            *count.entry(*r).or_default() += 1;
                            unique.remove(r);
                        }
                    }
                    Stmt::Store { .. } => n += 1,
                    _ => {}
                }
            }
            row.push(n);
            mem_before.push(row);
        }
        let multi: FxHashSet<VarId> =
            count.iter().filter(|&(_, &c)| c > 1).map(|(&v, _)| v).collect();
        unique.retain(|v, _| count.get(v) == Some(&1));
        let by_id = high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        Defs { unique, multi, by_id, mem_before }
    }

    /// Переменную определяют больше одного раза (`Assign` или результат
    /// `Call`): её значение зависит от места чтения.
    pub(crate) fn is_multi(&self, v: VarId) -> bool {
        self.multi.contains(&v)
    }

    /// Единственное определение не-φ переменной.
    pub(crate) fn def(&self, v: VarId) -> Option<Def> {
        self.unique.get(&v).copied()
    }

    pub(crate) fn index_of(&self, id: BlockId) -> Option<usize> {
        self.by_id.get(&id).copied()
    }

    /// Эпоха памяти оператора `stmt` блока `block`.
    pub(crate) fn epoch(&self, block: usize, stmt: usize) -> (u32, u32) {
        let n = self.mem_before.get(block).and_then(|r| r.get(stmt)).copied().unwrap_or(u32::MAX);
        (block as u32, n)
    }

    /// В дереве `e` есть переменная с несколькими определениями (чтения
    /// памяти не в счёт).
    pub(crate) fn has_multi_var(&self, high: &HighFunc, e: ExprId) -> bool {
        let mut stack = vec![e];
        let mut seen = FxHashSet::default();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if seen.len() > MAX_NODES as usize {
                return true;
            }
            match high.expr(x) {
                ExprKind::Var(v) if self.multi.contains(v) => return true,
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Load { addr, .. } => stack.push(*addr),
                _ => {}
            }
        }
        false
    }

    /// Можно ли перенести дерево `e` на другое место программы, не меняя
    /// значения: нет `Load` (читал бы память в другой точке) и нет
    /// переменных с несколькими `Assign` (значение зависит от места).
    pub(crate) fn relocatable(&self, high: &HighFunc, e: ExprId) -> bool {
        let mut stack = vec![e];
        let mut seen = FxHashSet::default();
        let mut left = MAX_NODES;
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if left == 0 {
                return false;
            }
            left -= 1;
            match high.expr(x) {
                ExprKind::Load { .. } => return false,
                ExprKind::Var(v) if self.multi.contains(v) => return false,
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                _ => {}
            }
        }
        true
    }
}

/// Сколько обёрток снимает [`peel`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Peel {
    /// `Copy`, `ZExt`, `SExt`, `SubPiece(x, 0)`, `Piece(hi, lo) → lo`: те же
    /// младшие биты.
    Low,
    /// Как [`Peel::Low`], но `Piece` остаётся: старшая половина — часть
    /// значения.
    Whole,
}

/// Результат подстановки: узел и место, где его значение вычислено
/// (`None` — на месте вопроса; иначе — у `Assign` переменной).
#[derive(Clone, Copy)]
pub(crate) struct At {
    pub(crate) e: ExprId,
    pub(crate) def: Option<(usize, usize)>,
}

/// Подставить источник не-φ переменной с единственным `Assign`, пока это
/// переменная. Петли переменных (`v = v`) не вешают: множество увиденных.
pub(crate) fn peek(high: &HighFunc, id: ExprId, defs: &Defs) -> ExprId {
    peek_at(high, At { e: id, def: None }, defs).e
}

pub(crate) fn peek_at(high: &HighFunc, at: At, defs: &Defs) -> At {
    let mut cur = at;
    let mut seen: FxHashSet<VarId> = FxHashSet::default();
    loop {
        match high.expr(cur.e) {
            ExprKind::Var(v) if high.phi.get(v.index()) != Some(&true) => {
                if !seen.insert(*v) {
                    return cur;
                }
                match defs.def(*v) {
                    Some(d) => cur = At { e: d.src, def: Some((d.block, d.stmt)) },
                    None => return cur,
                }
            }
            _ => return cur,
        }
    }
}

/// Снять обёртки `mode` и подстановки переменных.
pub(crate) fn peel(high: &HighFunc, id: ExprId, defs: &Defs, mode: Peel) -> ExprId {
    peel_at(high, At { e: id, def: None }, defs, mode).e
}

pub(crate) fn peel_at(high: &HighFunc, at: At, defs: &Defs, mode: Peel) -> At {
    let mut cur = peek_at(high, at, defs);
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    loop {
        if !seen.insert(cur.e) {
            return cur;
        }
        let next = match high.expr(cur.e) {
            ExprKind::Op {
                code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy, args, ..
            } if args.len() == 1 => args[0],
            ExprKind::Op { code: OpCode::SubPiece, args, size }
                if args.len() == 2 && const_val(high, args[1], defs) == Some(0) =>
            {
                // `SubPiece(Piece(hi, lo), 0)` шириной `lo` — это `lo` и для
                // [`Peel::Whole`]: старшая половина отрезана. Место `lo` —
                // место `Piece` (оно могло прийти из определения переменной).
                let inner = peek_at(high, At { e: args[0], def: cur.def }, defs);
                match high.expr(inner.e) {
                    ExprKind::Op { code: OpCode::Piece, args: pa, .. }
                        if pa.len() == 2 && size_of(high, pa[1]) == *size =>
                    {
                        cur = peek_at(high, At { e: pa[1], def: inner.def }, defs);
                        continue;
                    }
                    _ => args[0],
                }
            }
            ExprKind::Op { code: OpCode::Piece, args, .. }
                if args.len() == 2 && mode == Peel::Low =>
            {
                args[1]
            }
            _ => return cur,
        };
        cur = peek_at(high, At { e: next, def: cur.def }, defs);
    }
}

/// Ширина выражения в байтах.
pub(crate) fn size_of(high: &HighFunc, id: ExprId) -> u16 {
    match high.expr(id) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => high.vars.get(v.index()).map_or(0, |x| match x.hint {
            vect_decomp::TypeHint::Unsigned { size }
            | vect_decomp::TypeHint::Signed { size }
            | vect_decomp::TypeHint::Pointer { size }
            | vect_decomp::TypeHint::Unknown { size } => size,
        }),
    }
}

pub(crate) fn mask(size: u16) -> u64 {
    match size {
        0 => 0,
        1..=7 => (1u64 << (8 * u32::from(size))) - 1,
        _ => u64::MAX,
    }
}

fn sext(value: u64, size: u16) -> u64 {
    match size {
        1 => value as u8 as i8 as i64 as u64,
        2 => value as u16 as i16 as i64 as u64,
        4 => value as u32 as i32 as i64 as u64,
        _ => value,
    }
}

/// Точное значение константного выражения по ширине `id`: `Const`,
/// расширения, `SubPiece`, `Piece`, `Copy` и подстановки переменных.
/// `SubPiece(0x100, 0)` в байт — это 0, а не 0x100.
pub(crate) fn const_val(high: &HighFunc, id: ExprId, defs: &Defs) -> Option<u64> {
    const_rec(high, id, defs, 0)
}

fn const_rec(high: &HighFunc, id: ExprId, defs: &Defs, depth: u32) -> Option<u64> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let id = peek(high, id, defs);
    let size = size_of(high, id);
    let v = match high.expr(id) {
        ExprKind::Const { value, .. } => *value,
        ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } if args.len() == 1 => {
            const_rec(high, args[0], defs, depth + 1)?
        }
        ExprKind::Op { code: OpCode::IntSExt, args, .. } if args.len() == 1 => {
            let inner = const_rec(high, args[0], defs, depth + 1)?;
            sext(inner, size_of(high, args[0]))
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. } if args.len() == 2 => {
            let x = const_rec(high, args[0], defs, depth + 1)?;
            let off = const_rec(high, args[1], defs, depth + 1)?;
            let sh = off.checked_mul(8)?;
            if sh >= 64 { 0 } else { x >> sh }
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => {
            let hi = const_rec(high, args[0], defs, depth + 1)?;
            let lo = const_rec(high, args[1], defs, depth + 1)?;
            let sh = u32::from(size_of(high, args[1])) * 8;
            (if sh >= 64 { 0 } else { hi << sh }) | lo
        }
        _ => return None,
    };
    Some(v & mask(size))
}

/// `id` — константа `want` на своей ширине.
pub(crate) fn is_const(high: &HighFunc, id: ExprId, defs: &Defs, want: u64) -> bool {
    let size = size_of(high, peek(high, id, defs));
    const_val(high, id, defs).is_some_and(|v| v == want & mask(size))
}

/// Точная нормализация для равенства: подстановки, `Copy` и тождественные
/// сужения (`SubPiece(x, 0)` той же ширины, что `x`; `SubPiece(Piece(hi,
/// lo), 0)` шириной `lo`; `SubPiece(ZExt/SExt(x), 0)` шириной `x`).
pub(crate) fn norm(high: &HighFunc, id: ExprId, defs: &Defs) -> ExprId {
    let mut cur = peek(high, id, defs);
    for _ in 0..MAX_DEPTH {
        let next =
            match high.expr(cur) {
                ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => args[0],
                ExprKind::Op { code: OpCode::SubPiece, args, size }
                    if args.len() == 2 && const_val(high, args[1], defs) == Some(0) =>
                {
                    let inner = peek(high, args[0], defs);
                    match high.expr(inner) {
                        _ if size_of(high, inner) == *size => inner,
                        ExprKind::Op { code: OpCode::Piece, args: pa, .. }
                            if pa.len() == 2 && size_of(high, pa[1]) == *size =>
                        {
                            pa[1]
                        }
                        ExprKind::Op {
                            code: OpCode::IntZExt | OpCode::IntSExt, args: ea, ..
                        } if ea.len() == 1 && size_of(high, ea[0]) == *size => ea[0],
                        _ => return cur,
                    }
                }
                _ => return cur,
            };
        cur = peek(high, next, defs);
    }
    cur
}

/// Точное структурное равенство после [`norm`]: ширины и коды должны
/// совпасть, `Load` — один и тот же узел или один адрес **в одной эпохе
/// памяти** (иначе между чтениями мог быть `Store`/`Call`). Бюджет исчерпан —
/// «не равны».
/// Точное структурное равенство для узлов, взятых из определений
/// переменных: место вычисления каждой стороны известно ([`At::def`]).
pub(crate) fn expr_eq_at(
    high: &HighFunc,
    a: At,
    b: At,
    defs: &Defs,
    here: Option<(u32, u32)>,
    w: &mut Work,
) -> bool {
    let mut budget = Budget::new();
    budget.here = here;
    let eq = eq_rec(high, a, b, defs, &mut budget);
    w.add(u64::from(budget.used()));
    eq
}

fn eq_rec(high: &HighFunc, a: At, b: At, defs: &Defs, budget: &mut Budget) -> bool {
    if !budget.enter() {
        return false;
    }
    let r = eq_step(high, a, b, defs, budget);
    budget.leave();
    r
}

fn norm_at(high: &HighFunc, at: At, defs: &Defs) -> At {
    let p = peek_at(high, at, defs);
    At { e: norm(high, p.e, defs), def: p.def }
}

fn eq_step(high: &HighFunc, a: At, b: At, defs: &Defs, budget: &mut Budget) -> bool {
    let a = norm_at(high, a, defs);
    let b = norm_at(high, b, defs);
    // Тот же узел в той же точке — одно значение. В разных точках — только
    // если значение от места не зависит (нет `Load` и переменных с
    // несколькими определениями); иначе — поэлементно ниже: `Load` сверит
    // эпохи памяти, переменная — место.
    if a.e == b.e && (a.def == b.def || defs.relocatable(high, a.e)) {
        return true;
    }
    match (high.expr(a.e), high.expr(b.e)) {
        (ExprKind::Const { value: va, size: sa }, ExprKind::Const { value: vb, size: sb }) => {
            sa == sb && (va & mask(*sa)) == (vb & mask(*sb))
        }
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y && (!defs.is_multi(*x) || a.def == b.def),
        (
            ExprKind::Op { code: ca, args: aa, size: sa },
            ExprKind::Op { code: cb, args: ab, size: sb },
        ) => {
            ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(&x, &y)| {
                    eq_rec(high, At { e: x, def: a.def }, At { e: y, def: b.def }, defs, budget)
                })
        }
        (
            ExprKind::Load { addr: aa, size: sa, class: ca },
            ExprKind::Load { addr: ab, size: sb, class: cb },
        ) => {
            sa == sb
                && ca == cb
                && same_epoch(defs, a, b, budget.here)
                && eq_rec(high, At { e: *aa, def: a.def }, At { e: *ab, def: b.def }, defs, budget)
        }
        _ => false,
    }
}

/// Два значения вычислены в одной эпохе памяти: оба на месте вопроса, или
/// у `Assign` одного блока (или у `Assign` и на месте вопроса) без
/// `Store`/`Call` между ними.
fn same_epoch(defs: &Defs, a: At, b: At, here: Option<(u32, u32)>) -> bool {
    let epoch = |x: At| match x.def {
        Some((blk, st)) => Some(defs.epoch(blk, st)),
        None => here,
    };
    match (a.def, b.def) {
        (None, None) => true,
        _ => matches!((epoch(a), epoch(b)), (Some(x), Some(y)) if x == y),
    }
}

/// Линейная форма адреса: `const + Σ term·scale`. `IntAdd`, `IntSub`,
/// сдвиг и умножение на константу раскрываются, прочее — терм. `Piece` не
/// снимается (адрес — всё значение). Бюджет исчерпан — остаток терм.
pub(crate) fn linear(
    high: &HighFunc,
    id: ExprId,
    defs: &Defs,
    w: &mut Work,
    mode: Peel,
    leaf: &dyn Fn(ExprId) -> Option<u64>,
) -> (u64, Vec<(ExprId, i64)>) {
    let mut budget = Budget::new();
    let mut terms = Vec::new();
    let mut k = 0u64;
    let mut cx = LinCx { high, defs, mode, leaf, budget: &mut budget };
    linear_rec(&mut cx, id, 1, &mut k, &mut terms);
    w.add(u64::from(budget.used()));
    (k, terms)
}

struct LinCx<'a> {
    high: &'a HighFunc,
    defs: &'a Defs,
    mode: Peel,
    leaf: &'a dyn Fn(ExprId) -> Option<u64>,
    budget: &'a mut Budget,
}

fn linear_rec(cx: &mut LinCx, id: ExprId, scale: i64, k: &mut u64, terms: &mut Vec<(ExprId, i64)>) {
    let (high, defs) = (cx.high, cx.defs);
    let id = peel(high, id, defs, cx.mode);
    if !cx.budget.enter() {
        terms.push((id, scale));
        return;
    }
    match high.expr(id) {
        ExprKind::Const { value, .. } => *k = k.wrapping_add(value.wrapping_mul(scale as u64)),
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            linear_rec(cx, args[0], scale, k, terms);
            linear_rec(cx, args[1], scale, k, terms);
        }
        ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
            linear_rec(cx, args[0], scale, k, terms);
            linear_rec(cx, args[1], scale.wrapping_neg(), k, terms);
        }
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 => {
            match const_val(high, args[1], defs) {
                Some(sh) if sh < 8 => {
                    linear_rec(cx, args[0], scale.wrapping_mul(1i64 << sh), k, terms)
                }
                _ => terms.push((id, scale)),
            }
        }
        ExprKind::Op { code: OpCode::IntMult, args, .. } if args.len() == 2 => {
            match (const_val(high, args[0], defs), const_val(high, args[1], defs)) {
                (Some(c), _) => linear_rec(cx, args[1], scale.wrapping_mul(c as i64), k, terms),
                (_, Some(c)) => linear_rec(cx, args[0], scale.wrapping_mul(c as i64), k, terms),
                _ => terms.push((id, scale)),
            }
        }
        _ => match (cx.leaf)(id) {
            Some(c) => *k = k.wrapping_add(c.wrapping_mul(scale as u64)),
            None => terms.push((id, scale)),
        },
    }
    cx.budget.leave();
}

/// Точная линейная форма адреса по модулю его ширины: `(k, [(терм,
/// масштаб)])`, где `id ≡ k + Σ терм·масштаб (mod 2^(8·ширина id))`.
///
/// В отличие от [`linear`], не снимает расширения и `Piece` (они меняют
/// значение) и не входит в арифметику уже корня: `zext((p + 1):4):8` — это
/// не `p + 1`, у 4-байтной суммы свой перенос. Снимаются только `Copy` и
/// `SubPiece(x, 0)` не уже корня — по модулю ширины корня это `x`. Две
/// формы с одинаковыми `k` и термами — одно значение (термы — узлы, их
/// значения на месте вычисления сравнивает вызывающий).
pub(crate) fn linear_exact(
    high: &HighFunc,
    id: ExprId,
    defs: &Defs,
    w: &mut Work,
) -> (u64, Vec<(ExprId, i64)>) {
    let width = size_of(high, peek(high, id, defs));
    let mut budget = Budget::new();
    let mut terms = Vec::new();
    let mut k = 0u64;
    linear_exact_rec(high, defs, id, 1, width, &mut budget, &mut k, &mut terms);
    w.add(u64::from(budget.used()));
    (k & mask(width), terms)
}

#[allow(clippy::too_many_arguments)]
fn linear_exact_rec(
    high: &HighFunc,
    defs: &Defs,
    id: ExprId,
    scale: i64,
    width: u16,
    budget: &mut Budget,
    k: &mut u64,
    terms: &mut Vec<(ExprId, i64)>,
) {
    let mut id = peek(high, id, defs);
    for _ in 0..MAX_DEPTH {
        id = match congruent_arg(high, id, defs, width) {
            Some(next) => peek(high, next, defs),
            None => break,
        };
    }
    if !budget.enter() {
        terms.push((id, scale));
        return;
    }
    let wide = size_of(high, id) >= width;
    match high.expr(id) {
        ExprKind::Const { value, .. } => *k = k.wrapping_add(value.wrapping_mul(scale as u64)),
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 && wide => {
            linear_exact_rec(high, defs, args[0], scale, width, budget, k, terms);
            linear_exact_rec(high, defs, args[1], scale, width, budget, k, terms);
        }
        ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 && wide => {
            linear_exact_rec(high, defs, args[0], scale, width, budget, k, terms);
            linear_exact_rec(high, defs, args[1], scale.wrapping_neg(), width, budget, k, terms);
        }
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 && wide => {
            match const_val(high, args[1], defs) {
                Some(sh) if sh < 8 => linear_exact_rec(
                    high,
                    defs,
                    args[0],
                    scale.wrapping_mul(1i64 << sh),
                    width,
                    budget,
                    k,
                    terms,
                ),
                _ => terms.push((id, scale)),
            }
        }
        ExprKind::Op { code: OpCode::IntMult, args, .. } if args.len() == 2 && wide => {
            match (const_val(high, args[0], defs), const_val(high, args[1], defs)) {
                (Some(c), _) => linear_exact_rec(
                    high,
                    defs,
                    args[1],
                    scale.wrapping_mul(c as i64),
                    width,
                    budget,
                    k,
                    terms,
                ),
                (_, Some(c)) => linear_exact_rec(
                    high,
                    defs,
                    args[0],
                    scale.wrapping_mul(c as i64),
                    width,
                    budget,
                    k,
                    terms,
                ),
                _ => terms.push((id, scale)),
            }
        }
        _ => terms.push((id, scale)),
    }
    budget.leave();
}

/// Аргумент обёртки `id`, равный ей по модулю `2^(8·width)`: `Copy`;
/// `SubPiece(x, 0)`, `ZExt`/`SExt` и `Piece(hi, lo) → lo`, если аргумент не
/// уже `width` (младшие `width` байт у них — младшие байты аргумента).
fn congruent_arg(high: &HighFunc, id: ExprId, defs: &Defs, width: u16) -> Option<ExprId> {
    let wide = |x: ExprId| size_of(high, peek(high, x, defs)) >= width;
    match high.expr(id) {
        ExprKind::Op { code: OpCode::Copy, args, .. } if args.len() == 1 => Some(args[0]),
        ExprKind::Op { code: OpCode::IntZExt | OpCode::IntSExt, args, .. }
            if args.len() == 1 && wide(args[0]) =>
        {
            Some(args[0])
        }
        ExprKind::Op { code: OpCode::SubPiece, args, .. }
            if args.len() == 2 && const_val(high, args[1], defs) == Some(0) && wide(args[0]) =>
        {
            Some(args[0])
        }
        ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 && wide(args[1]) => {
            Some(args[1])
        }
        _ => None,
    }
}

/// Точное значение `id` по семантике P-code (ширины, перенос, сдвиг не
/// меньше ширины — ноль), когда неизвестные листья заданы `leaf`: узел, для
/// которого `leaf` вернул значение, дальше не раскрывается. `None` — есть
/// неизвестный лист (чтение памяти, переменная без единственного
/// определения, φ), операция вне списка или ширина больше восьми байт.
///
/// Так доказательства таблиц (индекс переходов, цель вызова) считают адрес
/// записи для каждого значения индекса точно, а не по линейной форме,
/// которая теряет перенос узкой арифметики и старшие половины `Piece`.
pub(crate) fn eval_exact(
    high: &HighFunc,
    id: ExprId,
    defs: &Defs,
    leaf: &dyn Fn(ExprId) -> Option<u64>,
    w: &mut Work,
) -> Option<u64> {
    let mut budget = Budget::new();
    let r = eval_exact_rec(high, id, defs, leaf, &mut budget);
    w.add(u64::from(budget.used()));
    r
}

fn eval_exact_rec(
    high: &HighFunc,
    id: ExprId,
    defs: &Defs,
    leaf: &dyn Fn(ExprId) -> Option<u64>,
    budget: &mut Budget,
) -> Option<u64> {
    if let Some(v) = leaf(id) {
        return Some(v & mask(size_of(high, id)));
    }
    if !budget.enter() {
        return None;
    }
    let r = eval_exact_step(high, id, defs, leaf, budget);
    budget.leave();
    r
}

fn eval_exact_step(
    high: &HighFunc,
    id: ExprId,
    defs: &Defs,
    leaf: &dyn Fn(ExprId) -> Option<u64>,
    budget: &mut Budget,
) -> Option<u64> {
    let size = size_of(high, id);
    if size == 0 || size > 8 {
        return None;
    }
    let bits = u32::from(size) * 8;
    let mut ev = |e: ExprId| eval_exact_rec(high, e, defs, leaf, budget);
    let v = match high.expr(id) {
        ExprKind::Const { value, .. } => *value,
        ExprKind::Var(v) if high.phi.get(v.index()) != Some(&true) => {
            let d = defs.def(*v)?;
            ev(d.src)?
        }
        ExprKind::Var(_) | ExprKind::Load { .. } => return None,
        ExprKind::Op { code, args, .. } => {
            let in_size = args.first().map_or(0, |&a| size_of(high, a));
            match (*code, args.as_slice()) {
                (OpCode::Copy, [a]) => ev(*a)?,
                (OpCode::IntZExt, [a]) => ev(*a)?,
                (OpCode::IntSExt, [a]) => sext(ev(*a)?, in_size),
                (OpCode::IntNegate, [a]) => ev(*a)?.wrapping_neg(),
                (OpCode::IntNot, [a]) => !ev(*a)?,
                (OpCode::IntAdd, [a, b]) => ev(*a)?.wrapping_add(ev(*b)?),
                (OpCode::IntSub, [a, b]) => ev(*a)?.wrapping_sub(ev(*b)?),
                (OpCode::IntMult, [a, b]) => ev(*a)?.wrapping_mul(ev(*b)?),
                (OpCode::IntAnd, [a, b]) => ev(*a)? & ev(*b)?,
                (OpCode::IntOr, [a, b]) => ev(*a)? | ev(*b)?,
                (OpCode::IntXor, [a, b]) => ev(*a)? ^ ev(*b)?,
                (OpCode::IntLeft, [a, b]) => {
                    let (x, s) = (ev(*a)?, ev(*b)?);
                    if s >= u64::from(bits) { 0 } else { x << s }
                }
                (OpCode::IntRight, [a, b]) => {
                    let (x, s) = (ev(*a)? & mask(in_size), ev(*b)?);
                    if s >= u64::from(u32::from(in_size) * 8) { 0 } else { x >> s }
                }
                // Младшие байты не требуют старших: `SubPiece(Piece(hi, lo),
                // 0)` шириной `lo` — это `lo`, даже если `hi` неизвестна.
                (OpCode::SubPiece, [a, b])
                    if const_val(high, *b, defs) == Some(0)
                        && let Some(x) = congruent_arg(high, peek(high, *a, defs), defs, size) =>
                {
                    ev(x)?
                }
                (OpCode::SubPiece, [a, b]) => {
                    let (x, off) = (ev(*a)?, ev(*b)?);
                    let sh = off.checked_mul(8)?;
                    if sh >= 64 { 0 } else { x >> sh }
                }
                (OpCode::Piece, [a, b]) => {
                    let (hi, lo) = (ev(*a)?, ev(*b)?);
                    let lo_size = size_of(high, *b);
                    let sh = u32::from(lo_size) * 8;
                    (if sh >= 64 { 0 } else { hi << sh }) | (lo & mask(lo_size))
                }
                _ => return None,
            }
        }
    };
    Some(v & mask(size))
}

/// Снять только то, что значение не меняет: подстановки, `Copy`, `ZExt`
/// (беззнаковое значение то же) и `SubPiece(x, 0)` не уже `x`. `SExt`,
/// сужение и `Piece` значение меняют — на них остановка.
pub(crate) fn peel_value(high: &HighFunc, id: ExprId, defs: &Defs) -> ExprId {
    let mut cur = peek(high, id, defs);
    for _ in 0..MAX_DEPTH {
        cur = match high.expr(cur) {
            ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } if args.len() == 1 => {
                peek(high, args[0], defs)
            }
            ExprKind::Op { code: OpCode::SubPiece, args, size }
                if args.len() == 2 && const_val(high, args[1], defs) == Some(0) =>
            {
                let inner = peek(high, args[0], defs);
                if size_of(high, inner) <= *size {
                    inner
                } else {
                    // Сужение — тождество, только если отрезать нечего:
                    // `SubPiece(Piece(hi, lo), 0)` шириной `lo`,
                    // `SubPiece(ext(x), 0)` шириной `x`.
                    match high.expr(inner) {
                        ExprKind::Op {
                            code: OpCode::Piece | OpCode::IntZExt | OpCode::IntSExt,
                            args: ia,
                            ..
                        } if size_of(high, *ia.last().expect("non-empty")) == *size => {
                            peek(high, *ia.last().expect("non-empty"), defs)
                        }
                        _ => return cur,
                    }
                }
            }
            _ => return cur,
        };
    }
    cur
}

/// Собрать предшественников заново по `succs`.
pub(crate) fn rebuild_preds(high: &mut HighFunc) {
    for b in &mut high.blocks {
        b.preds.clear();
    }
    let edges: Vec<(BlockId, BlockId)> =
        high.blocks.iter().flat_map(|b| b.succs.iter().map(|&s| (b.id, s))).collect();
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for (from, to) in edges {
        if let Some(&i) = ix.get(&to) {
            high.blocks[i].preds.push(from);
        }
    }
}

/// Блоки, достижимые от входа по `succs`.
pub(crate) fn reachable(high: &HighFunc) -> FxHashSet<BlockId> {
    let mut seen = FxHashSet::default();
    let Some(entry) = high.entry else {
        return seen;
    };
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let mut q = vec![entry];
    while let Some(id) = q.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(&i) = ix.get(&id) {
            q.extend_from_slice(&high.blocks[i].succs);
        }
    }
    seen
}

/// Блок по идентификатору — индексом, не поиском.
pub(crate) fn block<'h>(high: &'h HighFunc, defs: &Defs, id: BlockId) -> Option<&'h HighBlock> {
    defs.index_of(id).and_then(|i| high.blocks.get(i))
}

/// Слот кадра, чьё значение — `e` (чтение слота или его переменная) за
/// расширениями и сужениями ([`Peel::Low`]).
pub(crate) fn frame_slot_of(high: &HighFunc, defs: &Defs, e: ExprId) -> Option<i64> {
    let e = peel(high, e, defs, Peel::Low);
    match high.expr(e) {
        ExprKind::Load { class: vect_decomp::AliasClass::Frame { offset }, .. } => Some(*offset),
        ExprKind::Var(v) => match high.vars.get(v.index()).map(|x| x.origin) {
            Some(vect_decomp::VarOrigin::Frame { offset }) => Some(offset),
            _ => None,
        },
        _ => None,
    }
}

/// Все значения, записанные в слот кадра `off`: `Store` в слот и `Assign`
/// переменной слота.
pub(crate) fn slot_writes(high: &HighFunc, off: i64) -> Vec<ExprId> {
    let mut out = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Store { class: vect_decomp::AliasClass::Frame { offset }, val, .. }
                    if *offset == off =>
                {
                    out.push(*val);
                }
                Stmt::Assign { dst, src, .. }
                    if matches!(
                        high.vars.get(dst.index()).map(|x| x.origin),
                        Some(vect_decomp::VarOrigin::Frame { offset }) if offset == off
                    ) =>
                {
                    out.push(*src);
                }
                _ => {}
            }
        }
    }
    out
}

/// Значение `e` — это `pred` через цепочку копий слотов кадра (не глубже
/// четырёх): `/Od` гонит значение через временные слоты
/// (`mov [tmp], eax; mov eax, [tmp]`). Слот годится, только если **каждая**
/// запись в него сама удовлетворяет условию.
pub(crate) fn through_slot_copies(
    high: &HighFunc,
    defs: &Defs,
    e: ExprId,
    pred: &mut dyn FnMut(ExprId) -> bool,
) -> bool {
    fn go(
        high: &HighFunc,
        defs: &Defs,
        e: ExprId,
        pred: &mut dyn FnMut(ExprId) -> bool,
        depth: u32,
        seen: &mut ImageHashSet<i64>,
    ) -> bool {
        if pred(e) {
            return true;
        }
        if depth >= 4 {
            return false;
        }
        let Some(o) = frame_slot_of(high, defs, e) else {
            return false;
        };
        if !seen.insert(o) {
            return false;
        }
        let writes = slot_writes(high, o);
        !writes.is_empty() && writes.iter().all(|&w| go(high, defs, w, pred, depth + 1, seen))
    }
    go(high, defs, e, pred, 0, &mut ImageHashSet::default())
}
