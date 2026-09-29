//! Построитель дерева регионов из VIR-High (B3, задачи 3–7).
//!
//! Deopt §4.1: jump-thread (пустой блок / константный `cbranch`), отказ
//! схлопывать одинаковые `Return` в общий хвост, дерево `cmp`/`jcc` в
//! [`Region::Switch`] до каскада [`Region::If`]. Циклы — свой Havlak
//! (в petgraph его нет); доминаторы — [`petgraph::algo::dominators::simple_fast`].
//! Неприводимый цикл — [`Region::Goto`] или [`Region::Opaque`], не притворный
//! [`Region::While`]. Таблицы `switch` — SSA + [`vect_analysis::CodeSource`].
//! Диспетчер конечного автомата — `switch` в цикле по локальной переменной
//! состояния, которую руки пишут метками `case`, —
//! [`DiagnosticKind::Flattening`]; по байту байткода из образа со счётчиком —
//! [`DiagnosticKind::VmDispatcher`] ([`crate::dispatcher`]). Не G.

use petgraph::algo::dominators::simple_fast;
use petgraph::graph::DiGraph;
use petgraph::visit::Reversed;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use vect_ir::{BlockId, ImageHashMap, ImageHashSet, OpCode, Operand, SsaFunc, SsaOp, ValueId};

use crate::Partial;
use crate::budget::{Budget, Meter};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, VarId, VarOrigin};
use crate::structure::{Label, Region, RegionId, Structured, SwitchArm};
use crate::structure_eval::expr_signed;
use crate::switch_sel::{Chain, Cmp, Rel, case_key, mask, sign_ext};

/// Deopt §4.1.1: пустой блок и константный `cbranch` схлопываются в ребро.
/// High после прохода даёт тот же 2′ (смысл не меняется).
pub fn deopt_jump_thread(high: &HighFunc) -> HighFunc {
    let mut h = high.clone();
    if h.blocks.is_empty() {
        return h;
    }
    for i in 0..h.blocks.len() {
        let id = h.blocks[i].id;
        let Some(term) = terminator(&h.blocks[i]).cloned() else { continue };
        match term {
            Stmt::Branch { cond: Some(c), taken, fall, leave: None, addr } => {
                let (new_taken, new_fall, new_cond) = if let Some(v) = const_value(&h, c) {
                    let live = if v != 0 { taken } else { fall.unwrap_or(taken) };
                    (follow(&h, live), None, None)
                } else {
                    (follow(&h, taken), fall.map(|f| follow(&h, f)), Some(c))
                };
                rewrite_branch(&mut h.blocks[i], new_cond, new_taken, new_fall, addr);
            }
            Stmt::Branch { cond: None, taken, leave: None, addr, .. } => {
                let t = follow(&h, taken);
                rewrite_branch(&mut h.blocks[i], None, t, None, addr);
            }
            _ => {
                h.blocks[i].succs = live_succs(&h, id);
            }
        }
    }
    rebuild_preds(&mut h);
    h
}

/// Deopt §4.1.2: одинаковые `Return` не схлопываются в общий хвост, если это
/// вводит неприводимость. Предпочесть два `Return`.
///
/// **Тождество**: High не переписывается — построитель сам не сливает
/// одинаковые `Return` (каждый блок структурируется своим регионом), так что
/// переписывать нечего. Функция остаётся точкой входа для тестов 2′ (DEC-22).
pub fn deopt_tail_merge(high: &HighFunc) -> HighFunc {
    high.clone()
}

/// Deopt §4.1.4: дерево `cmp`/`jcc` с общим значением — группировка в
/// [`Region::Switch`], не перепись High (ветвление High остаётся двоичным).
/// Смысл на 2′ не меняется.
///
/// **Тождество**: группировку делает построитель (`discover_cmp_switch`) в
/// дереве регионов; High здесь не меняется (DEC-22).
pub fn deopt_cmp_tree(high: &HighFunc) -> HighFunc {
    high.clone()
}

/// Есть ли в CFG High неприводимый цикл (у цикла больше одного входа) — по
/// тому же Havlak, что у построителя. Ворота структуры сверяют по нему
/// класс именного остатка: `goto` в приводимом графе — предел построителя,
/// а не неприводимость.
pub fn has_irreducible_loop(high: &HighFunc) -> bool {
    havlak(high, &Overlay::new(high)).iter().any(|l| l.irreducible)
}

/// Построить дерево регионов из High. Пустой High — пустое дерево, `done`.
pub fn build_structure(
    high: &HighFunc,
    ssa: Option<&SsaFunc>,
    code: Option<&dyn vect_analysis::CodeSource>,
    budget: Budget,
) -> Partial<Structured> {
    if high.blocks.is_empty() {
        return Partial::complete(Structured::empty());
    }
    let overlay = Overlay::new(high);
    let loops = havlak(high, &overlay);
    let mut b = Builder::new(high, overlay, loops, budget, ssa, code);
    b.tick_walk();
    let entry = follow(high, high.entry.unwrap_or(high.blocks[0].id));
    let root = b.structure_from(entry, &FxHashSet::default(), None);
    let leftover: Vec<BlockId> = high
        .blocks
        .iter()
        .map(|bl| bl.id)
        .filter(|id| !b.seen.contains(id) && !b.leaves.contains_key(id))
        .collect();
    for id in leftover {
        if !has_non_terminal(b.block(id)) {
            b.seen.insert(id);
            continue;
        }
        let _ = b.structure_from(id, &FxHashSet::default(), None);
    }
    // A lone Leaf with no Return in High is fall-off (`Stop::Exit`), not
    // `Return { None }` (`Left(0)`). `structure_block` already emits Return
    // when the terminator is `Stmt::Return`.
    b.st.root = Some(root);
    // Инвариант: у каждого `goto` дерева метка стоит на регионе в дереве.
    // Иначе C ссылается на метку, которой нет, а исполнение дерева уходит
    // мимо — сказать, а не молчать.
    if let Some(l) = dangling_goto(&b.st) {
        let addr = high.block(entry).map_or(0, |bl| bl.start);
        b.push_diagnostic(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr,
            message: format!("структурирование: goto L_{} — метки нет в дереве", l.0),
        });
    }
    if b.diagnostics.is_empty() {
        Partial::complete(b.st)
    } else {
        Partial { value: b.st, done: false, diagnostics: b.diagnostics }
    }
}

/// Первая метка `goto` дерева, которой нет или чей регион не в дереве
/// (регионы — DAG, обход от корня с памятью).
fn dangling_goto(st: &Structured) -> Option<Label> {
    let root = st.root?;
    let mut inside: FxHashSet<RegionId> = FxHashSet::default();
    let mut gotos: Vec<Label> = Vec::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !inside.insert(id) {
            continue;
        }
        match st.region(id) {
            Region::Goto(l) => gotos.push(*l),
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|c| c.1));
                stack.extend(*default);
            }
            _ => {}
        }
    }
    gotos.into_iter().find(|l| st.labels.get(l).is_none_or(|r| !inside.contains(r)))
}

/// Каждый не-терминальный [`Stmt`] High ровно один раз в дереве: в [`Region::Leaf`]
/// или в `cond`/`val`/`init`/`step`, если листа нет.
pub fn stmt_coverage(high: &HighFunc, st: &Structured) -> Result<(), String> {
    let mut counts: FxHashMap<(u32, usize), u32> = FxHashMap::default();
    let mut need: Vec<(BlockId, usize, Stmt)> = Vec::new();
    for b in &high.blocks {
        for (si, s) in b.stmts.iter().enumerate() {
            if is_terminator(s) {
                continue;
            }
            need.push((b.id, si, s.clone()));
            counts.insert(key(b.id, si), 0);
        }
    }

    let mut extras: Vec<ExprId> = Vec::new();
    for r in &st.regions {
        match r {
            Region::Leaf(id) => {
                if let Some(b) = high.block(*id) {
                    for (si, s) in b.stmts.iter().enumerate() {
                        if is_terminator(s) {
                            continue;
                        }
                        *counts.entry(key(*id, si)).or_insert(0) += 1;
                    }
                }
            }
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                extras.push(*cond)
            }
            Region::For { init, cond, step, .. } => {
                extras.push(*cond);
                extras.extend(*init);
                extras.extend(*step);
            }
            Region::Switch { val, .. } => extras.push(*val),
            Region::Opaque { blocks, .. } => {
                for id in blocks {
                    if st.regions.iter().any(|r| matches!(r, Region::Leaf(x) if x == id)) {
                        continue;
                    }
                    if let Some(b) = high.block(*id) {
                        for (si, s) in b.stmts.iter().enumerate() {
                            if is_terminator(s) {
                                continue;
                            }
                            *counts.entry(key(*id, si)).or_insert(0) += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for e in extras {
        for b in &high.blocks {
            for (si, s) in b.stmts.iter().enumerate() {
                if is_terminator(s) {
                    continue;
                }
                let k = key(b.id, si);
                if counts.get(&k) == Some(&0) && stmt_expr(s) == Some(e) {
                    counts.insert(k, 1);
                }
            }
        }
    }

    for (id, si, s) in need {
        match counts.get(&key(id, si)).copied().unwrap_or(0) {
            1 => {}
            0 => {
                return Err(format!("нет в дереве: блок {} stmt {si}: {s:?}", id.index()));
            }
            n => {
                return Err(format!("stmt блока {} #{si} встречается {n} раз: {s:?}", id.index()));
            }
        }
    }
    Ok(())
}

fn key(id: BlockId, si: usize) -> (u32, usize) {
    (id.index() as u32, si)
}

fn is_terminator(s: &Stmt) -> bool {
    s.is_terminator()
}

fn stmt_expr(s: &Stmt) -> Option<ExprId> {
    match s {
        Stmt::Assign { src, .. } => Some(*src),
        Stmt::Store { val, .. } => Some(*val),
        _ => None,
    }
}

fn terminator(block: &HighBlock) -> Option<&Stmt> {
    block.stmts.iter().rev().find(|s| is_terminator(s))
}

fn const_value(high: &HighFunc, e: ExprId) -> Option<u64> {
    match high.expr(e) {
        ExprKind::Const { value, .. } => Some(*value),
        _ => None,
    }
}

fn nonzero_const(high: &HighFunc) -> Option<ExprId> {
    high.exprs.iter().enumerate().find_map(|(i, k)| match k {
        ExprKind::Const { value, .. } if *value != 0 => Some(ExprId(i as u32)),
        _ => None,
    })
}

fn has_non_terminal(block: &HighBlock) -> bool {
    block.stmts.iter().any(|s| !is_terminator(s))
}

fn is_skippable(high: &HighFunc, id: BlockId) -> bool {
    let Some(b) = high.block(id) else {
        return false;
    };
    if has_non_terminal(b) {
        return false;
    }
    match terminator(b) {
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) if *taken != id => true,
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            match const_value(high, *c) {
                Some(0) => fall.is_some_and(|f| f != id),
                Some(_) => *taken != id,
                None => false,
            }
        }
        _ => false,
    }
}

fn uncond_target(high: &HighFunc, id: BlockId) -> Option<BlockId> {
    let b = high.block(id)?;
    match terminator(b) {
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => Some(*taken),
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            match const_value(high, *c) {
                Some(0) => *fall,
                Some(_) => Some(*taken),
                None => None,
            }
        }
        _ => None,
    }
}

fn follow(high: &HighFunc, mut id: BlockId) -> BlockId {
    let mut seen = FxHashSet::default();
    while is_skippable(high, id) && seen.insert(id) {
        match uncond_target(high, id) {
            Some(t) if t != id => id = t,
            _ => break,
        }
    }
    id
}

fn live_succs(high: &HighFunc, id: BlockId) -> Vec<BlockId> {
    let Some(b) = high.block(id) else {
        return Vec::new();
    };
    let raw = match terminator(b) {
        Some(Stmt::Branch { cond: Some(c), taken, fall, leave: None, .. }) => {
            if let Some(v) = const_value(high, *c) {
                if v != 0 { vec![*taken] } else { fall.iter().copied().collect() }
            } else {
                let mut s = vec![*taken];
                if let Some(f) = *fall
                    && f != *taken
                {
                    s.push(f);
                }
                s
            }
        }
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => vec![*taken],
        Some(Stmt::Branch { leave: Some(_), .. }) => Vec::new(),
        _ => b.succs.clone(),
    };
    let mut out = Vec::new();
    for t in raw {
        let t = follow(high, t);
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn rewrite_branch(
    block: &mut HighBlock,
    cond: Option<ExprId>,
    taken: BlockId,
    fall: Option<BlockId>,
    addr: u64,
) {
    let stmt = Stmt::Branch { cond, taken, fall, leave: None, addr };
    if let Some(i) = block.stmts.iter().rposition(is_terminator) {
        block.stmts[i] = stmt;
    } else {
        block.stmts.push(stmt);
    }
    let mut succs = vec![taken];
    if let Some(f) = fall
        && f != taken
    {
        succs.push(f);
    }
    block.succs = succs;
}

fn rebuild_preds(high: &mut HighFunc) {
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

struct Overlay {
    succs: FxHashMap<BlockId, Vec<BlockId>>,
    preds: FxHashMap<BlockId, Vec<BlockId>>,
}

impl Overlay {
    fn new(high: &HighFunc) -> Self {
        let mut succs = FxHashMap::default();
        let mut preds: FxHashMap<BlockId, Vec<BlockId>> = FxHashMap::default();
        for b in &high.blocks {
            succs.insert(b.id, live_succs(high, b.id));
            preds.entry(b.id).or_default();
        }
        for (id, ss) in &succs {
            for &s in ss {
                preds.entry(s).or_default().push(*id);
            }
        }
        Overlay { succs, preds }
    }

    fn succs(&self, id: BlockId) -> &[BlockId] {
        self.succs.get(&id).map_or(&[], Vec::as_slice)
    }

    fn preds(&self, id: BlockId) -> &[BlockId] {
        self.preds.get(&id).map_or(&[], Vec::as_slice)
    }
}

struct Loop {
    header: BlockId,
    nodes: FxHashSet<BlockId>,
    irreducible: bool,
}

fn havlak(high: &HighFunc, overlay: &Overlay) -> Vec<Loop> {
    let n = high.blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let ix: FxHashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let ids: Vec<BlockId> = high.blocks.iter().map(|b| b.id).collect();
    let mut number = vec![0i32; n];
    let mut last = vec![0i32; n];
    let mut counter = 1i32;
    let entry = follow(high, high.entry.unwrap_or(ids[0]));
    let Some(&ei) = ix.get(&entry) else {
        return Vec::new();
    };
    // Прямая нумерация DFS стеком (узел, следующий преемник), не рекурсией:
    // глубина DFS — длина пути в CFG, то есть вход (DEC-7). Порядок номеров
    // тот же, что у рекурсивного обхода.
    number[ei] = counter;
    counter += 1;
    let mut stack: Vec<(usize, usize)> = vec![(ei, 0)];
    while let Some(top) = stack.last_mut() {
        let (u, next) = *top;
        let succs = overlay.succs(ids[u]);
        if next < succs.len() {
            top.1 += 1;
            if let Some(&v) = ix.get(&succs[next])
                && number[v] == 0
            {
                number[v] = counter;
                counter += 1;
                stack.push((v, 0));
            }
        } else {
            last[u] = counter - 1;
            stack.pop();
        }
    }

    let is_anc = |w: usize, v: usize, number: &[i32], last: &[i32]| {
        number[w] > 0 && number[v] > 0 && number[w] <= number[v] && number[v] <= last[w]
    };

    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            let p = parent[x];
            parent[x] = parent[p];
            x = p;
        }
        x
    }

    let mut loops: Vec<Loop> = Vec::new();
    let mut loop_of_header: FxHashMap<BlockId, usize> = FxHashMap::default();
    let mut order: Vec<usize> = (0..n).filter(|&i| number[i] > 0).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(number[i]));

    for w in order {
        let mut back: Vec<usize> = Vec::new();
        for &p in overlay.preds(ids[w]) {
            let Some(&vi) = ix.get(&p) else { continue };
            if is_anc(w, vi, &number, &last) {
                back.push(find(&mut parent, vi));
            }
        }
        if back.is_empty() {
            continue;
        }
        let mut seen: FxHashSet<usize> = back.iter().copied().collect();
        seen.insert(w);
        let mut work = back;
        let mut irreducible = false;
        while let Some(x) = work.pop() {
            for &p in overlay.preds(ids[x]) {
                let Some(&yi) = ix.get(&p) else { continue };
                if number[yi] == 0 {
                    continue;
                }
                let y = find(&mut parent, yi);
                if !is_anc(w, y, &number, &last) {
                    if x != w {
                        irreducible = true;
                    }
                    continue;
                }
                if seen.insert(y) {
                    work.push(y);
                }
            }
        }
        let mut nodes = FxHashSet::default();
        for &x in &seen {
            nodes.insert(ids[x]);
            if let Some(&inner) = loop_of_header.get(&ids[x]) {
                nodes.extend(loops[inner].nodes.iter().copied());
            }
        }
        nodes.insert(ids[w]);
        for &x in &seen {
            if x != w {
                let rx = find(&mut parent, x);
                let rw = find(&mut parent, w);
                if rx != rw {
                    parent[rx] = rw;
                }
            }
        }
        let idx = loops.len();
        loop_of_header.insert(ids[w], idx);
        loops.push(Loop { header: ids[w], nodes, irreducible });
    }
    loops
}

#[derive(Clone, Copy)]
struct LoopCtx {
    idx: usize,
    header: BlockId,
    after: Option<BlockId>,
}

impl LoopCtx {
    /// Копия хвоста кончается здесь: `continue` или `break` этого цикла.
    fn ends_copy(&self, b: BlockId) -> bool {
        b == self.header || Some(b) == self.after
    }
}

enum LoopKind {
    While { cond: ExprId, inverted: bool, body: BlockId },
    DoWhile { cond: ExprId, inverted: bool },
    Infinite,
    Irreducible,
}

/// Шаг батута построителя: готовый регион или хвостовое продолжение.
enum Step {
    Done(RegionId),
    Tail(Tail),
}

/// Хвостовое продолжение — всегда в тех же `stop`/`ctx`, что у шага.
#[derive(Clone, Copy)]
enum Tail {
    /// Как [`Builder::arm`].
    Arm(BlockId),
    /// `loop_jump` или блок: хвост за `if`/`switch`.
    Join(BlockId),
    /// Как [`Builder::structure_from`] (без предела вложенности: цепочка).
    From(BlockId),
}

/// Что доделать с хвостом, когда он готов.
enum Fin {
    /// `seq(parts ++ [хвост])`.
    Seq(SmallVec<[RegionId; 4]>),
    /// Метка блока на регион и снятие `in_progress`.
    Block(BlockId),
}

struct SwitchShape {
    val: ExprId,
    /// Сравниваемое выражение первого звена, как оно стоит в условии, —
    /// для классификации диспетчера ([`Builder::dispatcher_kind`]).
    raw: ExprId,
    chain: Vec<BlockId>,
    cases: Vec<(SwitchArm, BlockId)>,
    /// Cmp-tree blocks after the head that High executed before this arm.
    prefixes: Vec<Vec<BlockId>>,
    missing: Vec<(SwitchArm, u64)>,
    default: Option<BlockId>,
    join: Option<BlockId>,
}

struct Builder<'a> {
    high: &'a HighFunc,
    overlay: Overlay,
    loops: Vec<Loop>,
    innermost: FxHashMap<BlockId, usize>,
    ipdom: FxHashMap<BlockId, BlockId>,
    /// Блоки, из которых нет пути к выходу функции: каждый их путь кончается
    /// тупиком ([`is_dead_end`] — вызов, который не возвращается). У
    /// функции без выхода — все блоки.
    doomed: FxHashSet<BlockId>,
    meter: Meter,
    st: Structured,
    by_id: FxHashMap<BlockId, usize>,
    leaves: FxHashMap<BlockId, RegionId>,
    seen: FxHashSet<BlockId>,
    in_progress: FxHashSet<BlockId>,
    diagnostics: Vec<Diagnostic>,
    /// `(kind, addr)` каждой записи [`Self::diagnostics`] — проверка повтора
    /// без линейного поиска (DEC-21). Порядок вывода — у вектора.
    noted: ImageHashSet<(DiagnosticKind, u64)>,
    ssa: Option<&'a SsaFunc>,
    code: Option<&'a dyn vect_analysis::CodeSource>,
    depth: u32,
    /// Предел [`MAX_STRUCTURE_DEPTH`] уже назван в диагностиках.
    depth_capped: bool,
    /// Сколько ещё операторов High можно напечатать копиями малых хвостов
    /// (страховка, [`dup_budget`]). Исчерпан — копия становится `goto`.
    dup_left: u64,
    /// Регион цикла по его заголовку (первый разбор) — цель `goto` при
    /// повторном входе в цикл: циклы не копируются.
    loop_regions: FxHashMap<BlockId, RegionId>,
    /// Метка региона цикла, когда метка заголовка уже занята регионом
    /// внутри тела (заголовок `do`/`for (;;)` разобран как блок тела).
    loop_labels: FxHashMap<BlockId, Label>,
    /// Следующая свободная метка вне номеров блоков.
    next_label: u32,
    /// Точки слияния `if`/`switch`, чьи руки строятся сейчас, → цикл, в
    /// теле которого стоит конструкция. Рука, дошедшая до такой точки в том
    /// же цикле, — пустая: продолжение за конструкцией строится один раз
    /// ([`Self::arm_stopped`]).
    joins: FxHashMap<BlockId, (Option<usize>, u32)>,
    /// Глубина рук-ранних выходов ([`Self::early_edge`]), которые строятся
    /// сейчас. Точка слияния из [`Self::joins`] пуста для руки только на
    /// той глубине, где её завели: ранний выход в малый хвост доходит до
    /// общего `return`, который может быть точкой слияния объемлющего `if`,
    /// но в продолжение за ним он не падает.
    early_depth: u32,
    /// Строится побочный выход из цикла ([`Self::enclosing_goto`]) — регион
    /// на месте руки внутреннего цикла без его контекста. Пустой конец
    /// такого региона продолжил бы тело внутреннего цикла, поэтому блок из
    /// `stop` там — `goto` или разбор на месте ([`Self::stop_fallthrough`]).
    side: u32,
    /// Заголовки циклов, чьё дерево строится сейчас ([`Self::structure_loop`]).
    /// Вход в такой заголовок не из его тела — `goto` на заголовок, а не
    /// второй разбор цикла внутри самого себя.
    building_loops: FxHashSet<BlockId>,
    /// Продолжения циклов, чьё дерево строится сейчас (`after` или выход
    /// латча), со счётчиком: их строит сам цикл, `goto` на них не повиснет.
    loop_conts: FxHashMap<BlockId, u32>,
    /// Цикл (индекс; `None` — вне цикла), в теле которого строятся руки
    /// `switch`, — стек по вложенности `switch`. `break` в руке выходит из
    /// `switch`, а не из цикла ([`Self::loop_jump`]).
    switch_loops: Vec<Option<usize>>,
    /// Малые хвосты ([`small_tails`]): ранние выходы постдоминирования.
    small: FxHashMap<BlockId, u32>,
    /// Частные хвосты ([`private_regions`]): ранние выходы тоже.
    private: FxHashMap<BlockId, u32>,
    /// Рёбра выхода из цикла — не ранние выходы ([`Early`]).
    loop_exits: FxHashSet<(BlockId, BlockId)>,
    /// Определения переменных — лениво.
    var_defs: std::cell::OnceCell<crate::dispatcher::Defs>,
    /// Класс диспетчера по голове `switch` — см. [`Self::dispatcher_kind`].
    dispatch_memo: FxHashMap<BlockId, Option<DiagnosticKind>>,
    /// Индекс SSA для чтения таблиц `switch` — лениво.
    ssa_view: std::cell::OnceCell<SsaView<'a>>,
    /// [`Self::ktrue`] — лениво.
    ktrue: std::cell::OnceCell<Option<ExprId>>,
    /// φ-переменные по блоку их φ ([`HighFunc::phi_blocks`]) — лениво.
    phi_at: std::cell::OnceCell<FxHashMap<BlockId, Vec<VarId>>>,
}

impl<'a> Builder<'a> {
    fn new(
        high: &'a HighFunc,
        overlay: Overlay,
        loops: Vec<Loop>,
        budget: Budget,
        ssa: Option<&'a SsaFunc>,
        code: Option<&'a dyn vect_analysis::CodeSource>,
    ) -> Self {
        let by_id = high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let mut innermost = FxHashMap::default();
        for (i, lp) in loops.iter().enumerate() {
            for &n in &lp.nodes {
                match innermost.get(&n).copied() {
                    None => {
                        innermost.insert(n, i);
                    }
                    Some(j) if lp.nodes.len() < loops[j].nodes.len() => {
                        innermost.insert(n, i);
                    }
                    _ => {}
                }
            }
        }
        let small = small_tails(high, &overlay);
        let private = private_regions(high, &overlay);
        // Рёбра выхода из цикла ранним выходом не бывают: без такого ребра
        // из латча у цикла пропадал естественный выход, и постдоминатором
        // первой развилки тела становилась другая её рука (lua x64-O2
        // `str_format`: `if (c == '%')` сходился на разборе формата).
        let mut loop_exits: FxHashSet<(BlockId, BlockId)> = FxHashSet::default();
        for lp in &loops {
            for &n in &lp.nodes {
                for &s in overlay.succs(n) {
                    if !lp.nodes.contains(&s) {
                        loop_exits.insert((n, s));
                    }
                }
            }
        }
        let early = Early { small: &small, private: &private, loop_exits: &loop_exits };
        let (ipdom, doomed) = postdoms(high, &overlay, &early);
        let next_label = high.blocks.iter().map(|b| b.id.index() as u32 + 1).max().unwrap_or(0);
        Builder {
            high,
            overlay,
            loops,
            innermost,
            ipdom,
            doomed,
            meter: Meter::new(budget),
            st: Structured::empty(),
            by_id,
            leaves: FxHashMap::default(),
            seen: FxHashSet::default(),
            in_progress: FxHashSet::default(),
            diagnostics: Vec::new(),
            noted: ImageHashSet::default(),
            ssa,
            code,
            depth: 0,
            depth_capped: false,
            dup_left: dup_budget(high),
            loop_regions: FxHashMap::default(),
            loop_labels: FxHashMap::default(),
            next_label,
            joins: FxHashMap::default(),
            early_depth: 0,
            side: 0,
            building_loops: FxHashSet::default(),
            loop_conts: FxHashMap::default(),
            switch_loops: Vec::new(),
            small,
            private,
            loop_exits,
            var_defs: std::cell::OnceCell::new(),
            dispatch_memo: FxHashMap::default(),
            ssa_view: std::cell::OnceCell::new(),
            ktrue: std::cell::OnceCell::new(),
            phi_at: std::cell::OnceCell::new(),
        }
    }

    fn block(&self, id: BlockId) -> &HighBlock {
        &self.high.blocks[self.by_id[&id]]
    }

    fn label(id: BlockId) -> Label {
        Label(id.index() as u32)
    }

    fn tick_walk(&mut self) {
        if let Err(e) = self.meter.tick() {
            let addr = self
                .high
                .entry
                .and_then(|id| self.by_id.get(&id).copied())
                .map(|i| self.high.blocks[i].start)
                .unwrap_or(self.high.blocks[0].start);
            self.push_diagnostic(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr,
                message: e.to_string(),
            });
        }
    }

    fn spend(&mut self, addr: u64) -> bool {
        // Исчерпание — у счётчика, не поиском по диагностикам (DEC-21):
        // диагностика предела вложенности бюджет не тратит.
        if self.meter.exhausted().is_some() {
            return false;
        }
        match self.meter.spend_ops(1) {
            Ok(()) => true,
            Err(e) => {
                self.push_diagnostic(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr,
                    message: e.to_string(),
                });
                false
            }
        }
    }

    /// Политика копий (RV-H H2). Повторный вход в уже разобранный блок
    /// `id` копирует его хвост только если хвост малый ([`small_tails`]:
    /// без цикла, до выхода или вызова, который не возвращается, не больше
    /// [`SMALL_TAIL_STMTS`] операторов и [`SMALL_TAIL_CALLS`] вызовов) и
    /// страховка [`dup_budget`] не исчерпана; цена списывается. Иначе —
    /// `false`: вход становится `goto` на метку **первого** разбора. Так
    /// печатают Hex-Rays (копия эпилога/`return`, иначе `goto LABEL_n`) и
    /// Ghidra (копия только тривиального `return`). Прежний бюджет «первым
    /// пришёл» копировал большие хвосты у корня и ставил `goto` малым
    /// ниже: kernel32 `0x1800066c0` печатал 88 МБ C.
    fn may_copy(&mut self, cost: Option<u32>) -> bool {
        let Some(cost) = cost else { return false };
        let cost = u64::from(cost).max(1);
        if self.dup_left < cost {
            return false;
        }
        self.dup_left -= cost;
        true
    }

    /// Цена копии разбора с `id` до `stop` ([`Self::may_copy`]): операторы
    /// и вызовы блоков, которые разбор пройдёт, как у дерева (общий
    /// преемник двух рук — дважды). Блок из `stop` (кроме самого `id`) —
    /// конец копии: там продолжает объемлющий разбор. `None` — не малый:
    /// дальше [`SMALL_TAIL_STMTS`]/[`SMALL_TAIL_CALLS`], заголовок цикла
    /// (циклы не копируются) или больше [`COPY_WALK`] шагов обхода.
    fn copy_cost(
        &self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> Option<u32> {
        let mut stack = vec![id];
        let (mut stmts, mut calls, mut steps) = (0u32, 0u32, 0u32);
        while let Some(b) = stack.pop() {
            steps += 1;
            if steps > COPY_WALK {
                return None;
            }
            if b != id && (stop.contains(&b) || ctx.is_some_and(|c| c.ends_copy(b))) {
                continue;
            }
            if self.innermost.get(&b).is_some_and(|&li| self.loops[li].header == b) {
                return None;
            }
            let (s, c) = block_cost(self.high, b);
            stmts = stmts.saturating_add(s);
            calls = calls.saturating_add(c);
            if stmts > SMALL_TAIL_STMTS || calls > SMALL_TAIL_CALLS {
                return None;
            }
            stack.extend(self.overlay.succs(b).iter().copied());
        }
        Some(stmts)
    }

    /// Цена повтора готового региона `r` ([`Self::may_copy`]): операторы и
    /// вызовы его листьев в печати. `None` — не малый или в нём цикл либо
    /// `switch` (такое не повторяется).
    fn region_cost(&self, r: RegionId) -> Option<u32> {
        let mut stack = vec![r];
        let (mut stmts, mut calls, mut steps) = (0u32, 0u32, 0u32);
        while let Some(id) = stack.pop() {
            steps += 1;
            if steps > COPY_WALK {
                return None;
            }
            match self.st.region(id) {
                Region::Seq(xs) => stack.extend(xs.iter().copied()),
                Region::If { then, els, .. } => {
                    stack.push(*then);
                    stack.extend(*els);
                }
                Region::Leaf(b) => {
                    let (s, c) = block_cost(self.high, *b);
                    stmts = stmts.saturating_add(s);
                    calls = calls.saturating_add(c);
                    if stmts > SMALL_TAIL_STMTS || calls > SMALL_TAIL_CALLS {
                        return None;
                    }
                }
                Region::While { .. }
                | Region::DoWhile { .. }
                | Region::For { .. }
                | Region::Switch { .. }
                | Region::Opaque { .. } => return None,
                Region::Break
                | Region::Continue
                | Region::Return { .. }
                | Region::JumpInd { .. }
                | Region::Goto(_) => {}
            }
        }
        Some(stmts)
    }

    /// Метка первого разбора `id`, если вход повторный и копия не
    /// разрешена ([`Self::may_copy`] по [`Self::copy_cost`] до `stop`):
    /// готовый `goto`. `None` — первый вход или разрешённая копия.
    fn reenter(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> Option<RegionId> {
        let label = Self::label(id);
        if !self.seen.contains(&id) || !self.st.labels.contains_key(&label) {
            return None;
        }
        let cost = self.copy_cost(id, stop, ctx);
        if self.may_copy(cost) {
            return None;
        }
        Some(self.intern(Region::Goto(label)))
    }

    /// Метка блока `id` на регион `r` — только если метки ещё нет: `goto`
    /// ведёт к первому разбору, а не к последней копии.
    fn set_label(&mut self, id: BlockId, r: RegionId) {
        self.st.labels.entry(Self::label(id)).or_insert(r);
    }

    /// `goto` на регион цикла с заголовком `header` (циклы не копируются).
    /// Метка заголовка может быть уже занята регионом внутри тела (заголовок
    /// `do`/`for (;;)` разобран блоком тела) — тогда у цикла своя метка вне
    /// номеров блоков: `goto` в тело не повторял бы цикл.
    fn loop_goto(&mut self, header: BlockId, r: RegionId) -> RegionId {
        let own = Self::label(header);
        let label = match self.st.labels.get(&own) {
            None => {
                self.st.labels.insert(own, r);
                own
            }
            Some(&x) if x == r => own,
            Some(_) => match self.loop_labels.get(&header) {
                Some(&l) => l,
                None => {
                    let l = Label(self.next_label);
                    self.next_label += 1;
                    self.st.labels.insert(l, r);
                    self.loop_labels.insert(header, l);
                    l
                }
            },
        };
        self.intern(Region::Goto(label))
    }

    fn intern(&mut self, r: Region) -> RegionId {
        self.st.intern(r)
    }

    fn is_nop(&self, id: RegionId) -> bool {
        matches!(self.st.region(id), Region::Seq(xs) if xs.is_empty())
    }

    fn seq(&mut self, parts: impl IntoIterator<Item = RegionId>) -> RegionId {
        let parts: Vec<RegionId> = parts.into_iter().filter(|&p| !self.is_nop(p)).collect();
        match parts.len() {
            0 => self.intern(Region::Seq(Vec::new())),
            1 => parts[0],
            _ => self.intern(Region::Seq(parts)),
        }
    }

    fn leaf(&mut self, id: BlockId) -> Option<RegionId> {
        if !self.by_id.contains_key(&id) || !has_non_terminal(self.block(id)) {
            return None;
        }
        Some(self.leaf_always(id))
    }

    fn leaf_always(&mut self, id: BlockId) -> RegionId {
        if let Some(&rid) = self.leaves.get(&id) {
            return rid;
        }
        let rid = self.intern(Region::Leaf(id));
        self.leaves.insert(id, rid);
        rid
    }

    /// Истина для `while (1)`: первая ненулевая константа арены — один раз
    /// на функцию, а не проход по всей арене на каждый цикл (DEC-16).
    /// [`crate::build_high`] кладёт в арену `Const 1`, так что у построенного
    /// High ответ есть всегда; `None` — только у собранного руками без единой
    /// ненулевой константы.
    fn ktrue(&self) -> Option<ExprId> {
        *self.ktrue.get_or_init(|| nonzero_const(self.high))
    }

    fn in_loop(&self, li: usize, id: BlockId) -> bool {
        self.loops[li].nodes.contains(&id)
    }

    fn classify(&self, li: usize) -> LoopKind {
        let lp = &self.loops[li];
        if lp.irreducible {
            return LoopKind::Irreducible;
        }
        let header = lp.header;
        // Заголовок — охрана диапазона таблицы переходов (`for (;;) switch`
        // с `default` вон из цикла; сырой диспетчер `trap_flatten`/`trap_vm`
        // до деобфускатора): тело цикла — `switch` самого заголовка, а не
        // `while (охрана) { goto *таблица; }` с руками вне дерева (RV-H H1c).
        if self.ktrue().is_some() && self.discover_table_switch(header).is_some() {
            return LoopKind::Infinite;
        }
        let hs: Vec<BlockId> = self.overlay.succs(header).to_vec();
        let inside: Vec<BlockId> = hs.iter().copied().filter(|s| self.in_loop(li, *s)).collect();
        let outside: Vec<BlockId> = hs.iter().copied().filter(|s| !self.in_loop(li, *s)).collect();
        let cond = self.cond_of(header);
        if let (Some(c), 1, 1) = (cond, inside.len(), outside.len()) {
            if inside[0] == header {
                let taken = self.taken_of(header).unwrap_or(header);
                return LoopKind::DoWhile { cond: c, inverted: taken != header };
            }
            let taken = self.taken_of(header).unwrap_or(inside[0]);
            let inverted = !self.in_loop(li, taken);
            return LoopKind::While { cond: c, inverted, body: inside[0] };
        }
        if lp.nodes.len() == 1
            && let Some(c) = cond
        {
            let taken = self.taken_of(header);
            let inverted = taken.is_some_and(|t| t != header);
            return LoopKind::DoWhile { cond: c, inverted };
        }
        let latches: Vec<BlockId> =
            self.overlay.preds(header).iter().copied().filter(|p| self.in_loop(li, *p)).collect();
        if let Some(&latch) = latches.first()
            && let Some(c) = self.cond_of(latch)
        {
            let ls: Vec<BlockId> = self.overlay.succs(latch).to_vec();
            let to_header = ls.contains(&header);
            let to_exit = ls.iter().any(|&s| !self.in_loop(li, s));
            if to_header && to_exit {
                let taken = self.taken_of(latch).unwrap_or(header);
                let inverted = taken != header;
                return LoopKind::DoWhile { cond: c, inverted };
            }
        }
        if inside.is_empty() && outside.is_empty() && cond.is_none() {
            return LoopKind::Infinite;
        }
        if !inside.is_empty() && outside.is_empty() {
            return LoopKind::Infinite;
        }
        LoopKind::Infinite
    }

    fn has_skip_preheader(&self, li: usize) -> bool {
        let header = self.loops[li].header;
        let mut seen = FxHashSet::default();
        let mut stack: Vec<BlockId> =
            self.overlay.preds(header).iter().copied().filter(|&p| !self.in_loop(li, p)).collect();
        while let Some(p) = stack.pop() {
            if !seen.insert(p) {
                continue;
            }
            let skips = self.overlay.succs(p).iter().any(|&s| !self.in_loop(li, s));
            if skips && self.cond_of(p).is_some() {
                return true;
            }
            for &pp in self.overlay.preds(p) {
                if !self.in_loop(li, pp) {
                    stack.push(pp);
                }
            }
        }
        false
    }

    fn cond_of(&self, id: BlockId) -> Option<ExprId> {
        match terminator(self.block(id)) {
            Some(Stmt::Branch { cond, leave: None, .. }) => *cond,
            _ => None,
        }
    }

    fn taken_of(&self, id: BlockId) -> Option<BlockId> {
        match terminator(self.block(id)) {
            Some(Stmt::Branch { taken, leave: None, .. }) => Some(follow(self.high, *taken)),
            _ => None,
        }
    }

    fn loop_after(&self, li: usize) -> Option<BlockId> {
        let header = self.loops[li].header;
        let mut outs = Vec::new();
        for &n in &self.loops[li].nodes {
            for &s in self.overlay.succs(n) {
                if !self.in_loop(li, s) && !outs.contains(&s) {
                    outs.push(s);
                }
            }
        }
        // Выходы в обречённые блоки (проверка с ошибкой: `error()` не
        // возвращается) — не продолжение за циклом, когда живой выход ровно
        // один: он и `after`, а обречённые руки строятся на месте
        // ([`Self::loop_break`], `enclosing_goto`). Живых больше одного —
        // правило прежнее: выхода, общего всем, всё равно нет.
        let live: Vec<BlockId> =
            outs.iter().copied().filter(|s| !self.doomed.contains(s)).collect();
        if live.len() == 1 && live.len() < outs.len() {
            return Some(live[0]);
        }
        let hs: Vec<BlockId> =
            self.overlay.succs(header).iter().copied().filter(|s| !self.in_loop(li, *s)).collect();
        if hs.len() == 1 {
            return Some(hs[0]);
        }
        if outs.len() == 1 {
            return Some(outs[0]);
        }
        if let Some(e) = self.latch_exit(li) {
            return Some(e);
        }
        self.ipdom.get(&header).copied().filter(|j| !self.in_loop(li, *j))
    }

    /// Latch: the in-loop predecessor of the header (the header itself for a
    /// one-block loop) — the same choice as [`Self::latch_exit`].
    fn latch_of(&self, li: usize) -> BlockId {
        let header = self.loops[li].header;
        self.overlay.preds(header).iter().copied().find(|&p| self.in_loop(li, p)).unwrap_or(header)
    }

    /// Exit of the loop condition at `node`: `break` to `after` — unless the
    /// condition leaves to a doomed block (a call that never returns) and
    /// `after` is another, live exit ([`Self::loop_after`] skips doomed
    /// exits). Then `break` would skip the doomed code; the doomed block is
    /// built in place instead — it never comes back, so it needs no `break`.
    fn loop_break(
        &mut self,
        node: BlockId,
        li: usize,
        stop: &FxHashSet<BlockId>,
        after: Option<BlockId>,
        ctx: LoopCtx,
    ) -> RegionId {
        let outs: Vec<BlockId> =
            self.overlay.succs(node).iter().copied().filter(|&s| !self.in_loop(li, s)).collect();
        if let [e] = outs.as_slice()
            && Some(*e) != after
            && self.doomed.contains(e)
        {
            let e = *e;
            return self.arm(e, stop, Some(ctx));
        }
        self.intern(Region::Break)
    }

    /// Cond-false target of the latch, even when other nodes `Return`/`leave`
    /// (those are not CFG succs, so `outs` can look empty or ambiguous).
    fn latch_exit(&self, li: usize) -> Option<BlockId> {
        let header = self.loops[li].header;
        let latch = self
            .overlay
            .preds(header)
            .iter()
            .copied()
            .find(|&p| self.in_loop(li, p))
            .unwrap_or(header);
        let exits: Vec<BlockId> =
            self.overlay.succs(latch).iter().copied().filter(|&s| !self.in_loop(li, s)).collect();
        match exits.as_slice() {
            [e] => Some(*e),
            _ => None,
        }
    }

    fn loop_stop(
        &self,
        li: usize,
        outer: &FxHashSet<BlockId>,
        after: Option<BlockId>,
    ) -> FxHashSet<BlockId> {
        let mut s = outer.clone();
        if let Some(a) = after {
            s.insert(a);
        }
        for &n in &self.loops[li].nodes {
            for &t in self.overlay.succs(n) {
                if !self.in_loop(li, t) {
                    s.insert(t);
                }
            }
        }
        s.insert(self.loops[li].header);
        s
    }

    fn structure_from(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if stop.contains(&id) {
            return self.stopped_exit(id, stop, ctx);
        }
        if self.depth > MAX_STRUCTURE_DEPTH {
            // Хвост с `id` не разобран: в дереве он — Opaque, а блоки за ним
            // структурирует обход остатка без привязки к корню (печать их
            // не покажет). Это неполный ответ, не молчаливый: диагностика
            // снимает `done` (DEC-3).
            let start = self.block(id).start;
            if !self.depth_capped {
                self.depth_capped = true;
                self.push_diagnostic(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: start,
                    message: format!(
                        "структурирование: вложенность глубже {MAX_STRUCTURE_DEPTH} — хвост с \
                         {start:#x} не разобран (Opaque)"
                    ),
                });
            }
            let rid = self.intern(Region::Opaque {
                blocks: vec![id],
                reason: DiagnosticKind::BudgetExhausted,
            });
            self.set_label(id, rid);
            return rid;
        }
        self.depth += 1;
        let rid = self.drive(Step::Tail(Tail::From(id)), stop, ctx, Vec::new());
        self.depth -= 1;
        rid
    }

    /// Батут построителя (DEC-3): хвостовые продолжения (`seq([leaf, next])`,
    /// хвост за `if`/циклом/`switch`) не углубляют стек Rust, а крутятся здесь
    /// же; `pending` — что доделать с хвостом, когда он готов. Порядок
    /// `intern` и побочных эффектов (метки, `in_progress`) тот же, что у
    /// рекурсии: хвост строится после головы, `Seq` и метка — после хвоста.
    /// Цепочка блоков любой длины больше не упирается в предел вложенности.
    fn drive(
        &mut self,
        mut step: Step,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        mut pending: Vec<Fin>,
    ) -> RegionId {
        let mut r = loop {
            match step {
                Step::Done(r) => break r,
                Step::Tail(t) => step = self.step(t, stop, ctx, &mut pending),
            }
        };
        while let Some(f) = pending.pop() {
            r = match f {
                Fin::Seq(parts) => self.seq(parts.into_iter().chain([r])),
                Fin::Block(id) => {
                    self.set_label(id, r);
                    self.in_progress.remove(&id);
                    r
                }
            };
        }
        r
    }

    /// Один шаг батута: продолжение `t` в том же `stop`/`ctx`.
    fn step(
        &mut self,
        t: Tail,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        match t {
            // То же, что `arm`, но переход в блок — шаг батута.
            Tail::Arm(target) => {
                if let Some(r) = self.loop_jump(target, ctx) {
                    return Step::Done(r);
                }
                if stop.contains(&target) {
                    return Step::Done(self.arm_stopped(target, stop, ctx));
                }
                self.step_from(target, stop, ctx, pending)
            }
            // Хвост за `if`/`switch`: `loop_jump` или блок.
            Tail::Join(j) => match self.loop_jump(j, ctx) {
                Some(r) => Step::Done(r),
                None => self.step_from(j, stop, ctx, pending),
            },
            Tail::From(id) => self.step_from(id, stop, ctx, pending),
        }
    }

    /// `structure_from` без рекурсии: цикл — [`Self::structure_loop`],
    /// блок — [`Self::structure_block`] с отложенной меткой.
    fn step_from(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        if stop.contains(&id) {
            return Step::Done(self.stopped_exit(id, stop, ctx));
        }
        if let Some(li) = self.innermost.get(&id).copied()
            && self.loops[li].header == id
            && ctx.is_none_or(|c| c.idx != li)
        {
            // BranchInd-диспетчер (flatten/vm): Switch, не While+If.
            // Цикл с таблицей в теле (`apply_all`) — обычный While.
            let table_dispatcher = matches!(terminator(self.block(id)), Some(Stmt::JumpInd { .. }))
                && self.discover_switch(id).is_some();
            if !table_dispatcher {
                if let Some(&r) = self.loop_regions.get(&id) {
                    return Step::Done(self.loop_goto(id, r));
                }
                if self.building_loops.contains(&id) {
                    // `continue` объемлющего цикла из вложенного: в C только
                    // `goto`. Метку заголовка ставит сам цикл, когда готов.
                    return Step::Done(self.intern(Region::Goto(Self::label(id))));
                }
                return self.structure_loop(li, stop, ctx, pending);
            }
        }
        match self.enter_block(id, stop, ctx) {
            Some(r) => Step::Done(r),
            None => {
                pending.push(Fin::Block(id));
                self.structure_block(id, stop, ctx, pending)
            }
        }
    }

    /// Вход в блок: выход функции, `goto` на блок в работе или Opaque по
    /// бюджету — готовый регион; `None` — блок взят в работу (`in_progress`),
    /// метку и снятие `in_progress` сделает [`Fin::Block`].
    fn enter_block(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> Option<RegionId> {
        if self.in_progress.contains(&id) {
            return Some(self.intern(Region::Goto(Self::label(id))));
        }
        if let Some(r) = self.reenter(id, stop, ctx) {
            return Some(r);
        }
        if let Some(r) = self.emit_exit(id) {
            return Some(r);
        }
        self.in_progress.insert(id);
        self.seen.insert(id);
        let start = self.block(id).start;
        if !self.spend(start) {
            let rid = self.intern(Region::Opaque {
                blocks: vec![id],
                reason: DiagnosticKind::BudgetExhausted,
            });
            self.set_label(id, rid);
            self.in_progress.remove(&id);
            return Some(rid);
        }
        None
    }

    fn structure_loop(
        &mut self,
        li: usize,
        stop: &FxHashSet<BlockId>,
        outer: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        let header = self.loops[li].header;
        self.seen.insert(header);
        self.building_loops.insert(header);
        let after = self.loop_after(li);
        let cont = after.or_else(|| self.latch_exit(li));
        if let Some(c) = cont {
            *self.loop_conts.entry(c).or_default() += 1;
        }
        let ctx = LoopCtx { idx: li, header, after };
        let kind = self.classify(li);
        let loop_r = match kind {
            LoopKind::Irreducible => self.structure_cfg(header, stop, outer),
            LoopKind::While { cond, inverted, body } => {
                let body_stop = self.loop_stop(li, stop, after);
                let body_r = self.structure_from(body, &body_stop, Some(ctx));
                let hleaf = self.leaf_always(header);
                let ktrue = self.ktrue().unwrap_or(cond);
                let brk = self.loop_break(header, li, stop, after, ctx);
                let iff = if inverted {
                    self.intern(Region::If { cond, then: brk, els: Some(body_r) })
                } else {
                    self.intern(Region::If { cond, then: body_r, els: Some(brk) })
                };
                let inner = self.seq([hleaf, iff]);
                self.intern(Region::While { cond: ktrue, body: inner })
            }
            LoopKind::DoWhile { cond, inverted } => {
                let mut body_stop = self.loop_stop(li, stop, after);
                body_stop.remove(&header);
                let body_r = self.structure_from(header, &body_stop, Some(ctx));
                // Preheader skip + latch-cond is a rotated while (spec §2.2:
                // sum_to → While). True do-while (count_down) has no skip.
                let rotated = self.has_skip_preheader(li);
                let latch = self.latch_of(li);
                if inverted {
                    let ktrue = self.ktrue().unwrap_or(cond);
                    let brk = self.loop_break(latch, li, stop, after, ctx);
                    let iff = self.intern(Region::If { cond, then: brk, els: None });
                    let inner = self.seq([body_r, iff]);
                    if rotated {
                        self.intern(Region::While { cond: ktrue, body: inner })
                    } else {
                        self.intern(Region::DoWhile { cond: ktrue, body: inner })
                    }
                } else if rotated {
                    let ktrue = self.ktrue().unwrap_or(cond);
                    let brk = self.loop_break(latch, li, stop, after, ctx);
                    let nop = self.intern(Region::Seq(Vec::new()));
                    let iff = self.intern(Region::If { cond, then: nop, els: Some(brk) });
                    let inner = self.seq([body_r, iff]);
                    self.intern(Region::While { cond: ktrue, body: inner })
                } else {
                    self.intern(Region::DoWhile { cond, body: body_r })
                }
            }
            LoopKind::Infinite => match self.ktrue() {
                Some(k) => {
                    let body_stop = self.loop_stop(li, stop, after);
                    let mut body_stop = body_stop;
                    body_stop.remove(&header);
                    let body_r = self.structure_from(header, &body_stop, Some(ctx));
                    self.intern(Region::While { cond: k, body: body_r })
                }
                None => self.structure_cfg(header, stop, outer),
            },
        };
        self.building_loops.remove(&header);
        if let Some(c) = cont
            && let Some(n) = self.loop_conts.get_mut(&c)
        {
            *n -= 1;
            if *n == 0 {
                self.loop_conts.remove(&c);
            }
        }
        self.loop_regions.entry(header).or_insert(loop_r);
        // Цель `goto` из вложенного цикла ([`Self::step_from`]): у `do`/`for
        // (;;)` метку уже дал разбор тела с заголовка, у `while` — цикл.
        self.set_label(header, loop_r);
        let after = after.or_else(|| self.latch_exit(li));
        match after {
            Some(a) => {
                // Продолжение за циклом — как рука в `a`: `a` может быть
                // выходом и объемлющего цикла (`continue`/`break` его, побочный
                // выход). Прежде `Tail::From` делал такой блок из `stop`
                // пустым — внутренний `break` падал в чужой код тела внешнего
                // цикла, а сам выход в дерево не попадал (kernel32
                // `0x1800392a0`: `goto L_4` без метки).
                pending.push(Fin::Seq(smallvec::smallvec![loop_r]));
                Step::Tail(Tail::Arm(a))
            }
            None => {
                let rest = self.intern(Region::Seq(Vec::new()));
                Step::Done(self.seq([loop_r, rest]))
            }
        }
    }

    fn structure_cfg(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if stop.contains(&id) {
            return self.stopped_exit(id, stop, ctx);
        }
        if let Some(r) = self.enter_block(id, stop, ctx) {
            return r;
        }
        let mut pending = vec![Fin::Block(id)];
        let step = self.structure_block(id, stop, ctx, &mut pending);
        self.drive(step, stop, ctx, pending)
    }

    fn structure_block(
        &mut self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        if let Some(shape) = self.discover_switch(id) {
            let leaf = self.leaf_always(id);
            return self.emit_switch(id, Some(leaf), shape, stop, ctx, pending);
        }
        if self.has_null_store(id) {
            return self.emit_trap_opaque(id, DiagnosticKind::ExceptionFlow, stop, ctx, pending);
        }
        let leaf = self.leaf_always(id);
        let term = terminator(self.block(id)).cloned();
        Step::Done(match term {
            Some(Stmt::Return { val, .. }) => {
                let ret = self.intern(Region::Return { val });
                self.seq([leaf, ret])
            }
            Some(Stmt::JumpInd { target, .. }) => {
                let jump = self.intern(Region::JumpInd { target });
                self.seq([leaf, jump])
            }
            Some(Stmt::Branch { cond, taken, fall, leave, .. }) => {
                if let Some(addr) = leave {
                    let leave_r = self.leave_region(id, addr);
                    return Step::Done(match (cond, fall) {
                        (Some(c), Some(f)) => {
                            let els = self.arm(f, stop, ctx);
                            let iff =
                                self.intern(Region::If { cond: c, then: leave_r, els: Some(els) });
                            self.seq([leaf, iff])
                        }
                        (Some(c), None) => {
                            let iff = self.intern(Region::If { cond: c, then: leave_r, els: None });
                            self.seq([leaf, iff])
                        }
                        _ => self.seq([leaf, leave_r]),
                    });
                }
                let taken = follow(self.high, taken);
                let fall = fall.map(|f| follow(self.high, f));
                match (cond, fall) {
                    (Some(c), Some(f)) if self.overlay.succs(id).len() > 1 => {
                        return self.structure_if(id, c, (taken, f), stop, ctx, pending);
                    }
                    (Some(c), None) => {
                        let then_r = self.arm(taken, stop, ctx);
                        let iff = self.intern(Region::If { cond: c, then: then_r, els: None });
                        self.seq([leaf, iff])
                    }
                    _ => {
                        pending.push(Fin::Seq(smallvec::smallvec![leaf]));
                        return Step::Tail(Tail::Arm(taken));
                    }
                }
            }
            _ => {
                let succs = self.overlay.succs(id).to_vec();
                match succs.len() {
                    1 => {
                        pending.push(Fin::Seq(smallvec::smallvec![leaf]));
                        return Step::Tail(Tail::Arm(succs[0]));
                    }
                    _ => leaf,
                }
            }
        })
    }

    fn structure_if(
        &mut self,
        id: BlockId,
        cond: ExprId,
        (taken, fall): (BlockId, BlockId),
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        // Cond-only blocks have no non-terminal stmts, but eval still needs
        // the Leaf so φ refresh happens at this block (High does it too).
        let leaf = self.leaf_always(id);
        if self.is_do_while_latch(id, ctx) {
            return Step::Done(leaf);
        }
        let join = self.join_of(id, stop, ctx);
        let mut arm_stop = stop.clone();
        if let Some(j) = join {
            arm_stop.insert(j);
            self.joins.insert(j, (ctx.map(|c| c.idx), self.early_depth));
        }
        let then_r = self.early_arm(id, taken, &arm_stop, ctx);
        let els_r = self.early_arm(id, fall, &arm_stop, ctx);
        if let Some(j) = join {
            self.joins.remove(&j);
        }
        let els = if self.is_nop(els_r) { None } else { Some(els_r) };
        let iff = self.intern(Region::If { cond, then: then_r, els });
        self.finish_ctrl(Some(leaf), iff, join, stop, pending)
    }

    fn finish_ctrl(
        &mut self,
        leaf: Option<RegionId>,
        inner: RegionId,
        join: Option<BlockId>,
        stop: &FxHashSet<BlockId>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        let head = match leaf {
            Some(l) => self.seq([l, inner]),
            None => inner,
        };
        match join {
            Some(j) if !stop.contains(&j) => {
                pending.push(Fin::Seq(smallvec::smallvec![head]));
                Step::Tail(Tail::Join(j))
            }
            _ => Step::Done(head),
        }
    }

    fn is_do_while_latch(&self, id: BlockId, ctx: Option<LoopCtx>) -> bool {
        let Some(ctx) = ctx else { return false };
        match self.classify(ctx.idx) {
            LoopKind::DoWhile { .. } => {
                let succs = self.overlay.succs(id);
                succs.contains(&ctx.header)
                    && succs.iter().any(|&s| Some(s) == ctx.after || !self.in_loop(ctx.idx, s))
            }
            _ => false,
        }
    }

    fn join_of(
        &self,
        id: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> Option<BlockId> {
        let j = *self.ipdom.get(&id)?;
        if stop.contains(&j) {
            return None;
        }
        if let Some(c) = ctx {
            if j == c.header || Some(j) == c.after {
                return None;
            }
            if !self.in_loop(c.idx, j) {
                return None;
            }
        }
        Some(j)
    }

    /// Рука развилки `from` в `target`: ранний выход ([`Self::early_edge`])
    /// строится на следующей глубине [`Self::early_depth`].
    fn early_arm(
        &mut self,
        from: BlockId,
        target: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if !self.early_edge(from, target) {
            return self.arm(target, stop, ctx);
        }
        self.early_depth += 1;
        let r = self.arm(target, stop, ctx);
        self.early_depth -= 1;
        r
    }

    /// Рука `switch` в `body`: ранний выход ([`Self::early_edge`]) из звена
    /// цепочки (головы, блока таблицы, сравнения), что ведёт в `body`, —
    /// на следующей глубине, как рука `if` ([`Self::early_arm`]).
    fn switch_arm(
        &mut self,
        chain: &[BlockId],
        body: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        let from = chain.iter().copied().find(|&c| self.overlay.succs(c).contains(&body));
        match from {
            Some(from) => self.early_arm(from, body, stop, ctx),
            None => self.arm(body, stop, ctx),
        }
    }

    /// Ребро `from → target` — ранний выход постдоминирования ([`postdoms`]):
    /// `target` — малый или частный хвост, а у `from` есть рука, которая им
    /// не является (или частная с бо́льшим хвостом).
    fn early_edge(&self, from: BlockId, target: BlockId) -> bool {
        let early =
            Early { small: &self.small, private: &self.private, loop_exits: &self.loop_exits };
        !early.succs(from, self.overlay.succs(from)).contains(&target)
    }

    fn arm(
        &mut self,
        target: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if let Some(r) = self.loop_jump(target, ctx) {
            return r;
        }
        if stop.contains(&target) {
            return self.arm_stopped(target, stop, ctx);
        }
        self.structure_from(target, stop, ctx)
    }

    /// Рука в блок из `stop`: точка слияния объемлющей конструкции того же
    /// цикла — пусто (продолжение за конструкцией); иначе переиспользовать
    /// уже выходящий регион, выход функции, `goto` за объемлющий цикл или
    /// пусто. Раньше рука в точку слияния, которая сама — выход (`return`),
    /// строила его копию, а за конструкцией он строился ещё раз: `if (c) {
    /// …; return x; } else { …; return x; } return x;` (RV-H H2).
    fn arm_stopped(
        &mut self,
        target: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if self.is_join_here(target, ctx) {
            return self.intern(Region::Seq(Vec::new()));
        }
        if let Some(r) = self.reuse_stopping(target) {
            return r;
        }
        if let Some(r) = self.emit_exit(target) {
            return r;
        }
        // Малый хвост — ранний выход ([`postdoms`]): каждый его путь кончается
        // выходом, продолжения за рукой у него нет. Пустая рука упала бы в
        // продолжение конструкции (`switch`: тело `default` в `stop`, а рука
        // в него — ранний выход развилки), поэтому хвост строится здесь —
        // первый раз или копией по политике копий.
        if self.small.contains_key(&target) {
            let mut inner = stop.clone();
            inner.remove(&target);
            self.early_depth += 1;
            let r = self.structure_from(target, &inner, ctx);
            self.early_depth -= 1;
            return r;
        }
        if let Some(ctx) = ctx
            && self.is_enclosing_exit(target, ctx)
        {
            return self.enclosing_goto(target, stop, ctx);
        }
        self.stop_fallthrough(target, stop)
    }

    /// Пустой регион для блока из `stop`: продолжение за конструкцией. Внутри
    /// побочного выхода ([`Self::side`]) продолжения нет: продолжение
    /// конструкции или цикла, которое строится сейчас (его построят и
    /// пометят), — `goto`; прочий блок (выход цикла не в `after`, тело руки
    /// `switch`) — строится здесь же: `goto` на него повис бы без метки.
    fn stop_fallthrough(&mut self, target: BlockId, stop: &FxHashSet<BlockId>) -> RegionId {
        if self.side == 0 {
            return self.intern(Region::Seq(Vec::new()));
        }
        if self.joins.contains_key(&target) || self.loop_conts.contains_key(&target) {
            return self.intern(Region::Goto(Self::label(target)));
        }
        let mut inner = stop.clone();
        inner.remove(&target);
        self.structure_from(target, &inner, None)
    }

    /// Блок из `stop`, уже разобранный регионом, который не продолжается
    /// (`return`, `break`, `continue`, `goto` в конце): этот регион ещё раз,
    /// если хвост малый ([`Self::may_copy`]), иначе `goto` на него. Регион
    /// повторяется в печати целиком — это копия, как и разбор заново.
    fn reuse_stopping(&mut self, target: BlockId) -> Option<RegionId> {
        let label = Self::label(target);
        let rid = *self.st.labels.get(&label)?;
        if !region_stops(&self.st, rid) {
            return None;
        }
        let cost = self.region_cost(rid);
        if self.may_copy(cost) {
            return Some(rid);
        }
        Some(self.intern(Region::Goto(label)))
    }

    /// Stop-set target: `Return`/`leave` instead of empty Seq (`Exit` vs High `Left`).
    fn stopped_exit(
        &mut self,
        target: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
    ) -> RegionId {
        if self.is_join_here(target, ctx) {
            return self.intern(Region::Seq(Vec::new()));
        }
        if let Some(r) = self.reuse_stopping(target) {
            return r;
        }
        if let Some(r) = self.emit_exit(target) {
            return r;
        }
        self.stop_fallthrough(target, stop)
    }

    /// `target` — точка слияния конструкции, чьи руки строятся сейчас, в
    /// том же цикле и на той же глубине ранних выходов ([`Self::joins`]).
    fn is_join_here(&self, target: BlockId, ctx: Option<LoopCtx>) -> bool {
        self.joins.get(&target) == Some(&(ctx.map(|c| c.idx), self.early_depth))
    }

    fn emit_exit(&mut self, id: BlockId) -> Option<RegionId> {
        if self.has_null_store(id) {
            return None;
        }
        let r = match terminator(self.block(id)).cloned() {
            Some(Stmt::Return { val, .. }) => {
                let ret = self.intern(Region::Return { val });
                match self.leaf(id) {
                    Some(l) => self.seq([l, ret]),
                    None => ret,
                }
            }
            Some(Stmt::JumpInd { target, .. }) => {
                let jump = self.intern(Region::JumpInd { target });
                match self.leaf(id) {
                    Some(l) => self.seq([l, jump]),
                    None => jump,
                }
            }
            Some(Stmt::Branch { leave: Some(addr), cond: None, .. }) => {
                let leave_r = self.leave_region(id, addr);
                if self.const_of(addr).is_some() {
                    match self.leaf(id) {
                        Some(l) => self.seq([l, leave_r]),
                        None => leave_r,
                    }
                } else {
                    leave_r
                }
            }
            _ => return None,
        };
        self.seen.insert(id);
        self.set_label(id, r);
        Some(r)
    }

    fn is_enclosing_exit(&self, target: BlockId, ctx: LoopCtx) -> bool {
        if target == ctx.header || Some(target) == ctx.after {
            return false;
        }
        !self.in_loop(ctx.idx, target)
    }

    fn outermost_after(&self, ctx: LoopCtx) -> Option<BlockId> {
        let mut best = ctx.after;
        let mut best_sz = self.loops[ctx.idx].nodes.len();
        for (i, lp) in self.loops.iter().enumerate() {
            if i != ctx.idx && lp.nodes.contains(&ctx.header) && lp.nodes.len() >= best_sz {
                best_sz = lp.nodes.len();
                best = self.loop_after(i);
            }
        }
        best
    }

    fn enclosing_goto(
        &mut self,
        target: BlockId,
        stop: &FxHashSet<BlockId>,
        ctx: LoopCtx,
    ) -> RegionId {
        // Side exit already structured (utf8_decode B5→B6 vs loop `after`
        // B16): resume at that block, not the header's outside succ.
        if self.seen.contains(&target) {
            // Обречённый блок (дальше только вызов, который не
            // возвращается) уже построен: его регион не продолжается, и
            // повторить его на этом пути — то же, что было в исходнике
            // (`error(...)` в двух местах, слитые компилятором в один хвост),
            // без `goto`.
            if self.doomed.contains(&target)
                && let Some(&rid) = self.st.labels.get(&Self::label(target))
                && self_contained(&self.st, rid)
                && {
                    let cost = self.region_cost(rid);
                    self.may_copy(cost)
                }
            {
                return rid;
            }
            return self.intern(Region::Goto(Self::label(target)));
        }
        // `goto` — только на продолжение за внешним циклом: его строит сам
        // цикл. Нет продолжения — выход строится здесь: прежде
        // `unwrap_or(target)` делал `goto` из любого выхода цикла без
        // `after`, и цель в дерево не попадала вовсе (lua x64-O2
        // `0x140015610`: `goto L_22` без метки, хвост функции потерян).
        if Some(target) == self.outermost_after(ctx) {
            return self.intern(Region::Goto(Self::label(target)));
        }
        let mut inner_stop = stop.clone();
        inner_stop.remove(&target);
        self.side += 1;
        self.early_depth += 1;
        let r = self.structure_from(target, &inner_stop, None);
        self.early_depth -= 1;
        self.side -= 1;
        r
    }

    fn loop_jump(&mut self, target: BlockId, ctx: Option<LoopCtx>) -> Option<RegionId> {
        let ctx = ctx?;
        if target == ctx.header {
            return Some(self.intern(Region::Continue));
        }
        if Some(target) == ctx.after {
            // Внутри руки `switch` этого же цикла `break` вышел бы из
            // `switch`, и `for (;;) switch` крутился бы вечно (lua `/Od`
            // `llex`, `suffixedexp` — RV-H H1c): выход из цикла — копия малого
            // хвоста выхода или `goto` за цикл (метку ставит продолжение за
            // циклом, [`Self::structure_loop`]).
            if self.switch_loops.last() == Some(&Some(ctx.idx)) {
                if self.small.contains_key(&target) {
                    self.early_depth += 1;
                    let r = self.structure_from(target, &FxHashSet::default(), None);
                    self.early_depth -= 1;
                    return Some(r);
                }
                return Some(self.intern(Region::Goto(Self::label(target))));
            }
            return Some(self.intern(Region::Break));
        }
        None
    }

    fn discover_switch(&self, id: BlockId) -> Option<SwitchShape> {
        if let Some(shape) = self.discover_table_switch(id) {
            return Some(shape);
        }
        self.discover_cmp_switch(id)
    }

    /// φ-переменные, чей φ стоит на входе блока `id` (см. [`Chain::enter`]).
    fn phis_at(&self, id: BlockId) -> &[VarId] {
        self.phi_at
            .get_or_init(|| {
                let mut m: FxHashMap<BlockId, Vec<VarId>> = FxHashMap::default();
                for &(v, b) in &self.high.phi_blocks {
                    m.entry(b).or_default().push(v);
                }
                m
            })
            .get(&id)
            .map_or(&[], Vec::as_slice)
    }

    /// Войти в блок цепочки: φ и операторы до терминатора.
    fn enter_chain(&self, chain: &mut Chain, id: BlockId) {
        let stmts = &self.block(id).stmts;
        let end = stmts.iter().rposition(is_terminator).unwrap_or(stmts.len());
        chain.enter(self.high, &stmts[..end], self.phis_at(id));
    }

    /// Селектор `switch` и сдвиг ключей: лист, если сравниваемое — `лист −
    /// off` без обёрток (ключ `r` становится `r + off`), иначе само
    /// сравниваемое выражение. Ключ в представлении [`case_key`].
    fn switch_selector(&self, cmp: &Cmp) -> (ExprId, impl Fn(u64) -> i64 + use<>) {
        let (val, shift) = match cmp.sel.plain_leaf() {
            Some(leaf) => (leaf, cmp.sel.off),
            None => (cmp.raw, 0),
        };
        let width = cmp.sel.width;
        let signed = expr_signed(self.high, val);
        (val, move |r: u64| case_key(r.wrapping_add(shift), width, signed))
    }

    /// Таблица переходов за охраной диапазона: `raw ◇ k` отсекает всё, кроме
    /// `raw ∈ 0..=hi`, и слот `r` таблицы — значение самого `raw` (RV-H,
    /// находка 30). Связь сравнения и индекса — в SSA: сравниваемое
    /// значение условия перехода и индекс адреса слота раскладываются в одни
    /// и те же термы ([`SelTerms`]); иначе это не доказанная таблица.
    fn discover_table_switch(&self, id: BlockId) -> Option<SwitchShape> {
        let ssa = self.ssa?;
        let code = self.code?;
        let cond = self.cond_of(id)?;
        let mut chain = Chain::default();
        self.enter_chain(&mut chain, id);
        let cmp = chain.parse(self.high, cond)?;
        let (hi, out_is_taken) = cmp.in_range()?;
        if hi >= MAX_SWITCH_SLOTS as u64 {
            return None;
        }
        let nslots = usize::try_from(hi).ok()? + 1;
        let taken = self.taken_of(id)?;
        let fall = match terminator(self.block(id)) {
            Some(Stmt::Branch { fall: Some(f), .. }) => follow(self.high, *f),
            _ => return None,
        };
        let (default, table_blk) = if out_is_taken { (taken, fall) } else { (fall, taken) };
        let view = self.ssa_view(ssa);
        let head_ssa = view.block_at(self.block(id).start)?;
        let sel = ssa_selector(view, head_ssa, hi, cmp.sel.width)?;
        let ssa_blk = view.block_at(self.block(table_blk).start)?;
        let sel = with_load_aliases(view, sel, head_ssa, ssa_blk);
        let slots = read_jump_table(view, code, ssa_blk, &sel, nslots)?;
        // DEC-17: граница таблицы доказана сравнением, но само сравнение
        // может быть неверно прочитано (или таблица — чужие данные): первая
        // цель вне исполняемой секции обрывает таблицу — дальше не адреса.
        // Диапазон функции как граница не годится: тела `case`, до которых
        // CFG не дошёл (переход по `BranchInd` он не прослеживает), лежат вне
        // её блоков законно.
        let slots: Vec<(u64, u64)> =
            slots.into_iter().take_while(|&(_, addr)| code.is_executable(addr)).collect();
        if slots.len() < 2 {
            return None;
        }
        let (val, key) = self.switch_selector(&cmp);
        let mut pairs: Vec<(i64, BlockId)> = Vec::new();
        let mut missing: Vec<(i64, u64)> = Vec::new();
        for (r, addr) in slots {
            if let Some(b) = self.block_at(addr) {
                pairs.push((key(r), follow(self.high, b)));
            } else {
                missing.push((key(r), addr));
            }
        }
        let cases = coalesce_arms(pairs);
        let miss_arms = coalesce_missing(missing);
        if cases.is_empty() && miss_arms.is_empty() {
            return None;
        }
        let join = self.switch_join(id, &[id, table_blk], &cases, Some(default));
        let prefixes = vec![Vec::new(); cases.len()];
        Some(SwitchShape {
            val,
            raw: cmp.raw,
            chain: vec![id, table_blk],
            cases,
            prefixes,
            missing: miss_arms,
            default: Some(default),
            join,
        })
    }

    /// Цепочка сравнений одного значения с константами (RV-H, находка 25).
    /// Звено входит в цепочку, только если сравнивает то же значение, что
    /// первое ([`Sel::same_value`]: обёртки, ширина, версии переменных и
    /// эпоха памяти). Первым звеном может быть охрана диапазона: сравнения,
    /// которые она делает невозможными, рук не дают; её `default` обязан
    /// совпасть с концом цепочки, а блоки после неё — не менять ничего,
    /// что видно на пути охраны в `default` (там они не исполняются, а в
    /// дереве `default` идёт после них). Повтор значения недостижим и руки
    /// не даёт.
    fn discover_cmp_switch(&self, id: BlockId) -> Option<SwitchShape> {
        struct Guard {
            /// Значения охраны (в её собственных терминах), что идут дальше.
            hi: u64,
            off: u64,
            default: BlockId,
        }
        let mut chain_state = Chain::default();
        let mut chain = Vec::new();
        let mut pairs: Vec<(u64, BlockId, usize)> = Vec::new();
        let mut key: Option<Cmp> = None;
        let mut guard: Option<Guard> = None;
        let mut taken_vals: ImageHashSet<u64> = ImageHashSet::default();
        let mut cur = id;
        let mut default = None;
        for _ in 0..256 {
            if chain.contains(&cur) {
                break;
            }
            self.enter_chain(&mut chain_state, cur);
            let Some(cond) = self.cond_of(cur) else {
                default = Some(cur);
                break;
            };
            let Some(cmp) = chain_state.parse(self.high, cond) else {
                default = Some(cur);
                break;
            };
            let taken = self.taken_of(cur).unwrap_or(cur);
            let fall = match terminator(self.block(cur)) {
                Some(Stmt::Branch { fall: Some(f), .. }) => follow(self.high, *f),
                _ => {
                    default = Some(cur);
                    break;
                }
            };
            if let Some(k) = &key
                && !k.sel.same_value(self.high, &cmp.sel)
            {
                default = Some(cur);
                break;
            }
            let key_cmp = key.get_or_insert_with(|| cmp.clone());
            let (w, key_off) = (key_cmp.sel.width, key_cmp.sel.off);
            let m = mask(w);
            match cmp.rel {
                Rel::Eq | Rel::Ne => {
                    chain.push(cur);
                    let (case_t, other) =
                        if cmp.rel == Rel::Eq { (taken, fall) } else { (fall, taken) };
                    // v_i = u + off_key − off_i: `v_i == k` ⇔ `u == k − off_key + off_i`.
                    let u = cmp.k.wrapping_sub(key_off).wrapping_add(cmp.sel.off) & m;
                    let admitted = guard
                        .as_ref()
                        .is_none_or(|g| (u.wrapping_add(key_off).wrapping_sub(g.off) & m) <= g.hi);
                    if admitted && taken_vals.insert(u) {
                        pairs.push((u, case_t, chain.len() - 1));
                    }
                    cur = other;
                }
                Rel::UGt | Rel::UGe | Rel::ULt | Rel::ULe
                    if pairs.is_empty() && guard.is_none() =>
                {
                    let (hi, out_is_taken) = cmp.in_range()?;
                    chain.push(cur);
                    let (def, next) = if out_is_taken { (taken, fall) } else { (fall, taken) };
                    guard = Some(Guard { hi, off: cmp.sel.off, default: def });
                    cur = next;
                }
                _ => {
                    default = Some(cur);
                    break;
                }
            }
        }
        if pairs.len() < 2 {
            return None;
        }
        let key_cmp = key?;
        let default = default.unwrap_or(cur);
        if let Some(g) = &guard {
            // Путь охраны в `default` минует блоки цепочки после неё.
            let quiet = chain.iter().skip(1).all(|&b| self.is_quiet_chain_block(b));
            if g.default != default || !quiet {
                return None;
            }
        }
        let (val, case) = self.switch_selector(&key_cmp);
        let pairs: Vec<(i64, BlockId, usize)> =
            pairs.into_iter().map(|(u, b, i)| (case(u), b, i)).collect();
        let (cases, prefixes) = coalesce_arms_prefixed(&chain, pairs);
        let default = Some(default);
        let join = self.switch_join(id, &chain, &cases, default);
        Some(SwitchShape {
            val,
            raw: key_cmp.raw,
            chain,
            cases,
            prefixes,
            missing: Vec::new(),
            default,
            join,
        })
    }

    /// Блок цепочки, лишний прогон которого не виден: ни записи, ни вызова,
    /// присваивания — только временным (не регистр на выходе, не параметр,
    /// не слот кадра), а у временной одно определение — читать её там, где
    /// блок не исполнялся, некому.
    fn is_quiet_chain_block(&self, id: BlockId) -> bool {
        self.block(id).stmts.iter().all(|s| match s {
            Stmt::Assign { dst, .. } => {
                matches!(
                    self.high.vars.get(dst.index()).map(|v| v.origin),
                    Some(VarOrigin::Scratch)
                ) && !self.high.phi.get(dst.index()).copied().unwrap_or(true)
                    && self.defs().assign_count(*dst) == 1
            }
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => true,
            Stmt::Store { .. } | Stmt::Call { .. } => false,
        })
    }

    fn switch_join(
        &self,
        head: BlockId,
        chain: &[BlockId],
        cases: &[(SwitchArm, BlockId)],
        default: Option<BlockId>,
    ) -> Option<BlockId> {
        if let Some(j) = self.chain_ipdom(head, chain) {
            let is_arm = cases.iter().any(|&(_, b)| b == j) || default == Some(j);
            if !is_arm {
                return Some(j);
            }
        }
        let mut bodies: Vec<BlockId> = cases.iter().map(|&(_, b)| b).collect();
        if let Some(d) = default {
            bodies.push(d);
        }
        let mut common: Option<Vec<BlockId>> = None;
        for b in bodies {
            let ss = self.overlay.succs(b).to_vec();
            common = Some(match common {
                None => ss,
                Some(cur) => cur.into_iter().filter(|s| ss.contains(s)).collect(),
            });
        }
        common.and_then(|c| c.into_iter().find(|&s| cases.iter().all(|&(_, b)| b != s)))
    }

    fn block_at(&self, addr: u64) -> Option<BlockId> {
        self.high.blocks.iter().find(|b| b.start == addr).map(|b| b.id)
    }

    fn is_jump_table(&self, shape: &SwitchShape) -> bool {
        if !shape.missing.is_empty() {
            return true;
        }
        shape
            .chain
            .get(1)
            .is_some_and(|&b| matches!(terminator(self.block(b)), Some(Stmt::JumpInd { .. })))
    }

    /// Рука таблицы, чья цель не среди блоков функции (CFG до неё не
    /// дошёл): переход самой таблицы (`JumpInd` её блока), иначе переход по
    /// константе цели или уход `leave`. Assigns таблицы живут на
    /// `Switch.dispatch` (только eval) — лист диспетчера в руку не ставится
    /// (C грузил бы абсолютную таблицу PE).
    fn emit_table_arm(&mut self, table: BlockId, dest: u64) -> RegionId {
        match terminator(self.block(table)).cloned() {
            Some(Stmt::JumpInd { target, .. }) => self.intern(Region::JumpInd { target }),
            _ => match self.const_of(dest) {
                Some(target) => self.intern(Region::JumpInd { target }),
                None => self.leave_region(table, dest),
            },
        }
    }

    /// Постдоминатор головы `switch` за пределами его цепочки: с ранними
    /// выходами ([`postdoms`]) постдоминатор звена — часто следующее звено
    /// (рука — ранний выход), а точка слияния — постдоминатор последнего
    /// (lua x64-Od `lua_getmetatable`: звено `== 7` печаталось за `switch`).
    fn chain_ipdom(&self, head: BlockId, chain: &[BlockId]) -> Option<BlockId> {
        let mut j = *self.ipdom.get(&head)?;
        for _ in 0..=chain.len() {
            if !chain.contains(&j) {
                return Some(j);
            }
            j = *self.ipdom.get(&j)?;
        }
        None
    }

    /// Точка слияния `switch` по таблице: постдоминатор головы за цепочкой
    /// ([`Self::chain_ipdom`]; `default` — ранний выход — оставляет
    /// постдоминатором сам блок таблицы).
    fn table_join(
        &self,
        head: BlockId,
        shape: &SwitchShape,
        ctx: Option<LoopCtx>,
    ) -> Option<BlockId> {
        let j = self.chain_ipdom(head, &shape.chain)?;
        // В цикле — как у `if` ([`Self::join_of`]): заголовок и выход цикла —
        // `continue`/`break`, блок вне цикла — не продолжение в нём.
        if let Some(c) = ctx
            && (c.ends_copy(j) || !self.in_loop(c.idx, j))
        {
            return None;
        }
        // Рука или `default`, ведущие прямо в точку слияния, — пустая рука
        // (`break`) и отсутствующий `default`: охрана диапазона уходит
        // сразу в продолжение (lua x86-O2 `markmt`: `default` и руки 7..33 —
        // латч цикла). Звено цепочки точкой слияния не бывает.
        (!shape.chain.contains(&j)).then_some(j)
    }

    /// Рука таблицы, которая не кончается выходом из конструкции, — с
    /// `break`: руки таблицы в C идут подряд, и без него рука упала бы в
    /// следующую.
    fn table_break(&mut self, arm: RegionId) -> RegionId {
        if region_stops(&self.st, arm) {
            return arm;
        }
        let br = self.intern(Region::Break);
        self.seq([arm, br])
    }

    fn emit_switch(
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
        if !jump_table {
            for &(_, b) in &shape.cases {
                arm_stop.insert(b);
            }
            if let Some(d) = shape.default {
                arm_stop.insert(d);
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
                        self.seq([r, cases[i].1])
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
                cases[i] = (arm, self.seq([r, dr]));
            }
        }
        self.switch_loops.pop();
        if let Some(j) = shape.join {
            self.joins.remove(&j);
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

    fn with_prefix(&mut self, prefix: &[BlockId], body: RegionId) -> RegionId {
        let mut parts: Vec<RegionId> = prefix.iter().filter_map(|&c| self.leaf(c)).collect();
        if parts.is_empty() {
            return body;
        }
        parts.push(body);
        self.seq(parts)
    }

    /// Единственный блок, в который выходит регион `r`: преемники его
    /// листьев вне самого региона. `None` — выходов нет, их несколько или
    /// в регионе есть `goto`/`break`/`continue` (куда уходит такой путь,
    /// листья не говорят).
    fn sole_exit(&self, r: RegionId) -> Option<BlockId> {
        let mut blocks: FxHashSet<BlockId> = FxHashSet::default();
        let mut stack = vec![r];
        while let Some(id) = stack.pop() {
            match self.st.region(id) {
                Region::Seq(xs) => stack.extend(xs.iter().copied()),
                Region::If { then, els, .. } => {
                    stack.push(*then);
                    stack.extend(*els);
                }
                Region::While { body, .. }
                | Region::DoWhile { body, .. }
                | Region::For { body, .. } => stack.push(*body),
                Region::Switch { cases, default, dispatch, .. } => {
                    stack.extend(cases.iter().map(|&(_, c)| c));
                    stack.extend(*default);
                    blocks.extend(*dispatch);
                }
                Region::Leaf(b) => {
                    blocks.insert(*b);
                }
                Region::Opaque { blocks: bs, .. } => blocks.extend(bs.iter().copied()),
                // `return` кончает свой путь и выхода не даёт; цель косвенного
                // перехода — преемник его листа, он учтён ниже.
                Region::Return { .. } | Region::JumpInd { .. } => {}
                Region::Break | Region::Continue | Region::Goto(_) => return None,
            }
        }
        let mut exit = None;
        for &b in &blocks {
            for &s in self.overlay.succs(b) {
                if blocks.contains(&s) {
                    continue;
                }
                match exit {
                    None => exit = Some(s),
                    Some(e) if e == s => {}
                    Some(_) => return None,
                }
            }
        }
        exit
    }

    fn unique_succ(&self, body: BlockId) -> Option<BlockId> {
        match self.overlay.succs(body) {
            [s] => Some(*s),
            _ => None,
        }
    }

    fn falls_to_next(&self, body: BlockId, next: Option<BlockId>) -> bool {
        let Some(n) = next else {
            return false;
        };
        self.unique_succ(body) == Some(n)
    }

    fn maybe_break(
        &mut self,
        arm: RegionId,
        body: BlockId,
        next: Option<BlockId>,
        join: Option<BlockId>,
    ) -> RegionId {
        if region_stops(&self.st, arm) {
            return arm;
        }
        let ss = self.overlay.succs(body);
        if ss.is_empty() {
            return arm;
        }
        if let Some(n) = next
            && ss.len() == 1
            && ss[0] == n
        {
            return arm;
        }
        if join.is_some() || next.is_some() {
            let br = self.intern(Region::Break);
            return self.seq([arm, br]);
        }
        arm
    }

    fn const_of(&self, addr: u64) -> Option<ExprId> {
        self.high.exprs.iter().enumerate().find_map(|(i, k)| match k {
            ExprKind::Const { value, .. } if *value == addr => Some(ExprId(i as u32)),
            _ => None,
        })
    }

    /// Уход `leave` на адрес вне блоков High: переход, не возврат (RV-G) —
    /// `JumpInd` на константу адреса, иначе `Opaque`.
    fn leave_region(&mut self, id: BlockId, addr: u64) -> RegionId {
        if let Some(val) = self.const_of(addr) {
            return self.intern(Region::JumpInd { target: val });
        }
        if !self.noted.contains(&(DiagnosticKind::IndirectUnresolved, addr)) {
            self.push_diagnostic(Diagnostic {
                kind: DiagnosticKind::IndirectUnresolved,
                addr,
                message: format!("leave {addr:#x}: в High нет Const адреса"),
            });
        }
        self.intern(Region::Opaque { blocks: vec![id], reason: DiagnosticKind::IndirectUnresolved })
    }

    /// Запись диагностики — только через эту функцию, чтобы [`Self::noted`]
    /// знал о каждой.
    fn push_diagnostic(&mut self, d: Diagnostic) {
        self.noted.insert((d.kind.clone(), d.addr));
        self.diagnostics.push(d);
    }

    fn note(&mut self, kind: DiagnosticKind, addr: u64) {
        if self.noted.contains(&(kind.clone(), addr)) {
            return;
        }
        let message = match kind {
            DiagnosticKind::Flattening => {
                "уплощение: переменная состояния и switch в цикле".to_owned()
            }
            DiagnosticKind::VmDispatcher => {
                "диспетчер VM: выборка байткода и switch в цикле".to_owned()
            }
            DiagnosticKind::IndirectUnresolved => {
                format!("косвенный переход или вызов не разрешён @{addr:#x}")
            }
            DiagnosticKind::ExceptionFlow => {
                "поток управления через обработку исключений".to_owned()
            }
            _ => format!("{kind:?}"),
        };
        self.push_diagnostic(Diagnostic { kind, addr, message });
    }

    fn has_null_store(&self, id: BlockId) -> bool {
        self.block(id).stmts.iter().any(|s| match s {
            Stmt::Store { addr, .. } => {
                matches!(
                    self.high.expr(peel_expr(self.high, *addr)),
                    ExprKind::Const { value: 0, .. }
                )
            }
            _ => false,
        })
    }

    fn emit_trap_opaque(
        &mut self,
        id: BlockId,
        kind: DiagnosticKind,
        stop: &FxHashSet<BlockId>,
        ctx: Option<LoopCtx>,
        pending: &mut Vec<Fin>,
    ) -> Step {
        self.note(kind.clone(), self.block(id).start);
        let opaque = self.intern(Region::Opaque { blocks: vec![id], reason: kind });
        Step::Done(match terminator(self.block(id)).cloned() {
            Some(Stmt::Return { .. } | Stmt::JumpInd { .. }) => opaque,
            Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => {
                pending.push(Fin::Seq(smallvec::smallvec![opaque]));
                return Step::Tail(Tail::Arm(follow(self.high, taken)));
            }
            Some(Stmt::Branch { cond: None, leave: Some(addr), .. }) => {
                let leave_r = self.leave_region(id, addr);
                self.seq([opaque, leave_r])
            }
            Some(Stmt::Branch { cond: Some(c), taken, fall, leave, .. }) => {
                let then_r = match leave {
                    Some(addr) => self.leave_region(id, addr),
                    None => self.arm(follow(self.high, taken), stop, ctx),
                };
                let els = fall.map(|f| self.arm(follow(self.high, f), stop, ctx));
                let iff = self.intern(Region::If { cond: c, then: then_r, els });
                self.seq([opaque, iff])
            }
            _ => {
                let succs = self.overlay.succs(id).to_vec();
                match succs.as_slice() {
                    [s] => {
                        pending.push(Fin::Seq(smallvec::smallvec![opaque]));
                        return Step::Tail(Tail::Arm(*s));
                    }
                    _ => opaque,
                }
            }
        })
    }

    /// Класс `switch` ([`crate::dispatcher`]): диспетчер конечного автомата
    /// или обычный `switch`. Цикл — самый внутренний, в котором стоит голова
    /// `switch` (не `ctx`: заголовок-диспетчер `JumpInd` разбирается вне
    /// своего цикла); вне цикла автомата нет — руки не возвращаются к
    /// диспетчеру. Ответ кэшируется по голове: хвост, разобранный копией,
    /// спрашивает о том же `switch` снова.
    fn dispatcher_kind(&mut self, shape: &SwitchShape) -> Option<DiagnosticKind> {
        let head = *shape.chain.first()?;
        if let Some(k) = self.dispatch_memo.get(&head) {
            return k.clone();
        }
        let kind = self.innermost.get(&head).copied().and_then(|li| {
            let lp = &self.loops[li];
            let site = crate::dispatcher::Site {
                val: shape.val,
                raw: shape.raw,
                arms: &shape.cases,
                head,
                header: lp.header,
                nodes: &lp.nodes,
            };
            let succs = |b: BlockId| self.overlay.succs(b).to_vec();
            crate::dispatcher::classify(self.high, self.defs(), &succs, self.code, &site)
        });
        self.dispatch_memo.insert(head, kind.clone());
        kind
    }

    fn ssa_view(&self, ssa: &'a SsaFunc) -> &SsaView<'a> {
        self.ssa_view.get_or_init(|| SsaView::new(ssa))
    }

    fn defs(&self) -> &crate::dispatcher::Defs {
        self.var_defs.get_or_init(|| crate::dispatcher::Defs::new(self.high))
    }
}

/// Шагов по цепочке одной ветки (`Piece` → младшая половина и т. п.).
const MAX_PEEL_CHAIN: usize = 4096;

/// Тупик: блок без преемников и без оператора выхода (`Return`, хвостовой
/// `Branch`) — он кончается вызовом, который не возвращается (CFG режет на
/// нём блок), или ловушкой. Управление из функции через него не уходит.
fn is_dead_end(high: &HighFunc, overlay: &Overlay, id: BlockId) -> bool {
    overlay.succs(id).is_empty()
        && high.block(id).is_some_and(|b| !b.stmts.iter().any(is_terminator))
}

/// Блок уходит из функции «падением» за свой конец, а не оператором
/// выхода: преемников нет, а терминатор — не `return`, не косвенный
/// переход, не безусловный `leave` (условный `leave` без `fall`, переход
/// за пределы функции), и это не тупик. В дереве такой уход — конец
/// региона, то есть продолжение того, что стоит за ним; ранним выходом
/// ([`small_tails`], [`private_regions`]) такой хвост быть не может — рука
/// упала бы в продолжение развилки (lua x64-O2 `adjustlocalvars`, RV-H H2).
fn falls_off(high: &HighFunc, overlay: &Overlay, id: BlockId) -> bool {
    overlay.succs(id).is_empty()
        && !is_dead_end(high, overlay, id)
        && !matches!(
            high.block(id).and_then(terminator),
            Some(
                Stmt::Return { .. }
                    | Stmt::JumpInd { .. }
                    | Stmt::Branch { leave: Some(_), cond: None, .. }
            )
        )
}

/// Непосредственные постдоминаторы. Выход — виртуальный узел, в который ведут
/// блоки выхода; тупики ([`is_dead_end`]) в него **не** ведут: путь через
/// `error(); /* не возвращается */` не доходит до выхода, и развилка `if
/// (bad) error(); rest` сходится на `rest`, а не на выходе (иначе каждая
/// проверка с ошибкой — `goto`; так же постдоминаторы строят IDA и
/// Ghidra).
///
/// Блоки, из которых выхода нет вовсе (обречённые: каждый путь кончается
/// тупиком), от этого графа постдоминаторов не получают. Для них — второй
/// граф, только обречённый подграф (преемники обречённого блока обречены
/// сами), где тупики ведут в свой виртуальный выход: вызов, который не
/// возвращается, — выход для постдоминирования (Ghidra, SAILR). Иначе у
/// развилки `if (a) x(); else y(); abort();` нет точки слияния, и вторая
/// рука доходит до построенного хвоста `goto` (RV-G, ревью 24).
///
/// Ранние выходы (RV-H H2, [`Early`]): развилка, у которой одна рука —
/// малый хвост до выхода ([`small_tails`]: `return 0;` с эпилогом) или
/// частный хвост ([`private_regions`]: код, в который входят только из
/// неё и который ни с чем не сходится), а другая — нет, для
/// постдоминирования ведёт только в прочие руки. Иначе у цепочки `if (bad)
/// return 0; …` точка слияния — выход функции, и продолжение строилось в
/// каждой руке заново (lua `pmain`: 765 КБ C в копиях); с ранним выходом
/// слияние — продолжение, а рука печатается `if (bad) { …; return 0; }`,
/// как у Hex-Rays и Ghidra. Рёбра выхода из цикла ранними не бывают. Блок,
/// который во втором графе к выходу не ведёт (цикл, чей единственный выход —
/// малый хвост), берёт постдоминатор первого графа.
fn postdoms(
    high: &HighFunc,
    overlay: &Overlay,
    early_exits: &Early<'_>,
) -> (FxHashMap<BlockId, BlockId>, FxHashSet<BlockId>) {
    let (mut out, doomed) = postdoms_plain(high, overlay);
    if early_exits.small.is_empty() && early_exits.private.is_empty() {
        return (out, doomed);
    }
    let early = |b: BlockId| early_exits.succs(b, overlay.succs(b));
    let mut g: DiGraph<Option<BlockId>, ()> = DiGraph::new();
    let mut nx = FxHashMap::default();
    for b in &high.blocks {
        nx.insert(b.id, g.add_node(Some(b.id)));
    }
    let vexit = g.add_node(None);
    for b in &high.blocks {
        let ss = early(b.id);
        if ss.is_empty() {
            if overlay.succs(b.id).is_empty() && !is_dead_end(high, overlay, b.id) {
                g.add_edge(nx[&b.id], vexit, ());
            }
        } else {
            for s in ss {
                if let Some(&t) = nx.get(&s) {
                    g.add_edge(nx[&b.id], t, ());
                }
            }
        }
    }
    let pdoms = simple_fast(Reversed(&g), vexit);
    let mut alive: FxHashSet<petgraph::graph::NodeIndex> = FxHashSet::default();
    let mut stack = vec![vexit];
    while let Some(n) = stack.pop() {
        if alive.insert(n) {
            stack.extend(g.neighbors_directed(n, petgraph::Direction::Incoming));
        }
    }
    for b in &high.blocks {
        let n = nx[&b.id];
        if doomed.contains(&b.id) || !alive.contains(&n) {
            continue;
        }
        match pdoms.immediate_dominator(n).and_then(|d| g.node_weight(d).copied().flatten()) {
            Some(id) => {
                out.insert(b.id, id);
            }
            None => {
                out.remove(&b.id);
            }
        }
    }
    (out, doomed)
}

/// Ранние выходы постдоминирования ([`postdoms`]): малые ([`small_tails`])
/// и частные ([`private_regions`]) хвосты, кроме рёбер выхода из цикла.
struct Early<'a> {
    small: &'a FxHashMap<BlockId, u32>,
    private: &'a FxHashMap<BlockId, u32>,
    loop_exits: &'a FxHashSet<(BlockId, BlockId)>,
}

impl Early<'_> {
    fn is_early(&self, from: BlockId, s: BlockId) -> bool {
        (self.small.contains_key(&s) || self.private.contains_key(&s))
            && !self.loop_exits.contains(&(from, s))
    }

    /// Преемники `from` в графе постдоминирования: без ранних выходов, если
    /// есть другие руки. Все руки двухходовой развилки — ранние выходы:
    /// частная рука с самым большим хвостом — продолжение (`if (c) { …;
    /// return; } rest`), остальные — выходы; иначе (все малые, развилка на
    /// много рук) остаются все.
    fn succs(&self, from: BlockId, ss: &[BlockId]) -> Vec<BlockId> {
        if ss.len() < 2 {
            return ss.to_vec();
        }
        let kept: Vec<BlockId> = ss.iter().copied().filter(|&s| !self.is_early(from, s)).collect();
        if !kept.is_empty() {
            return kept;
        }
        // Многоходовая развилка (блок таблицы) продолжения среди рук не
        // выбирает: одна из рук стала бы кодом за `switch`.
        if ss.len() > 2 {
            return ss.to_vec();
        }
        match ss.iter().copied().filter_map(|s| self.private.get(&s).map(|&n| (n, s))).max() {
            Some((_, s)) => vec![s],
            None => ss.to_vec(),
        }
    }
}

/// Постдоминаторы без ранних выходов — см. [`postdoms`].
fn postdoms_plain(
    high: &HighFunc,
    overlay: &Overlay,
) -> (FxHashMap<BlockId, BlockId>, FxHashSet<BlockId>) {
    let mut g: DiGraph<Option<BlockId>, ()> = DiGraph::new();
    let mut nx = FxHashMap::default();
    for b in &high.blocks {
        nx.insert(b.id, g.add_node(Some(b.id)));
    }
    let vexit = g.add_node(None);
    let mut exits = false;
    for b in &high.blocks {
        let ss = overlay.succs(b.id);
        if ss.is_empty() {
            if !is_dead_end(high, overlay, b.id) {
                g.add_edge(nx[&b.id], vexit, ());
                exits = true;
            }
        } else {
            for &s in ss {
                if let Some(&t) = nx.get(&s) {
                    g.add_edge(nx[&b.id], t, ());
                }
            }
        }
    }
    let mut out = FxHashMap::default();
    // Ни одного выхода (в `vexit` не ведёт ни одно ребро): живых
    // постдоминаторов нет. `g.neighbors(vexit)` здесь проверять бессмысленно
    // — у `vexit` только входящие рёбра (DEC-22).
    if !exits {
        // Функция не возвращается: обречён каждый блок.
        let doomed: FxHashSet<BlockId> = high.blocks.iter().map(|b| b.id).collect();
        doomed_postdoms(high, overlay, &doomed, &mut out);
        return (out, doomed);
    }
    let pdoms = simple_fast(Reversed(&g), vexit);
    // Обратная достижимость от выхода: чего она не коснулась — обречено.
    let mut alive: FxHashSet<petgraph::graph::NodeIndex> = FxHashSet::default();
    let mut stack = vec![vexit];
    while let Some(n) = stack.pop() {
        if alive.insert(n) {
            stack.extend(g.neighbors_directed(n, petgraph::Direction::Incoming));
        }
    }
    let doomed: FxHashSet<BlockId> =
        high.blocks.iter().map(|b| b.id).filter(|id| !alive.contains(&nx[id])).collect();
    for b in &high.blocks {
        let Some(&n) = nx.get(&b.id) else { continue };
        if let Some(d) = pdoms.immediate_dominator(n)
            && d != vexit
            && let Some(Some(id)) = g.node_weight(d).copied()
        {
            out.insert(b.id, id);
        }
    }
    doomed_postdoms(high, overlay, &doomed, &mut out);
    (out, doomed)
}

/// Постдоминаторы обречённого подграфа ([`postdoms`]): тупики ведут в свой
/// виртуальный выход. Обречённый блок, чей каждый путь ведёт в тупик,
/// получает точку слияния внутри подграфа; бесконечный цикл без тупика —
/// нет (к выходу он не ведёт).
fn doomed_postdoms(
    high: &HighFunc,
    overlay: &Overlay,
    doomed: &FxHashSet<BlockId>,
    out: &mut FxHashMap<BlockId, BlockId>,
) {
    if doomed.is_empty() {
        return;
    }
    let mut g: DiGraph<Option<BlockId>, ()> = DiGraph::new();
    let mut nx = FxHashMap::default();
    for b in high.blocks.iter().filter(|b| doomed.contains(&b.id)) {
        nx.insert(b.id, g.add_node(Some(b.id)));
    }
    let dexit = g.add_node(None);
    let mut exits = false;
    for b in high.blocks.iter().filter(|b| doomed.contains(&b.id)) {
        let ss = overlay.succs(b.id);
        if ss.is_empty() {
            // Обречённый блок без преемников — тупик: блок выхода живой.
            g.add_edge(nx[&b.id], dexit, ());
            exits = true;
        }
        for &s in ss {
            if let Some(&t) = nx.get(&s) {
                g.add_edge(nx[&b.id], t, ());
            }
        }
    }
    if !exits {
        return;
    }
    let pdoms = simple_fast(Reversed(&g), dexit);
    for b in high.blocks.iter().filter(|b| doomed.contains(&b.id)) {
        if let Some(d) = pdoms.immediate_dominator(nx[&b.id])
            && d != dexit
            && let Some(Some(id)) = g.node_weight(d).copied()
        {
            out.insert(b.id, id);
        }
    }
}

/// Частные хвосты (RV-H H2): блок `v` с единственным предшественником, из
/// поддерева доминаторов которого нет рёбер наружу (и назад в `v`). Всё,
/// что достижимо из `v`, доминируется им: в этот хвост входят только по
/// ребру `pred → v`, и он не сходится ни с чем вне себя — кончается
/// выходом функции (или не кончается вовсе). Ребро в такой хвост — ранний
/// выход для постдоминирования ([`postdoms`]), как `return` у Hex-Rays и
/// SAILR: `if (a) { x; if (c) { …; return 1; } } else y; tail;` сходится на
/// `tail`. Ответ — блок → число блоков его хвоста (у развилки, обе руки
/// которой частные, хвостом слияния считается бо́льшая).
///
/// Доминаторы — [`simple_fast`] от входа; «ребро наружу» — бегун Cytron по
/// дереву доминаторов от источника ребра до `idom` цели. Бегун ограничен
/// [`PRIVATE_WALK`] шагами на функцию; дальше частных хвостов нет
/// (детерминированно — копии и `goto`, как без этого правила).
fn private_regions(high: &HighFunc, overlay: &Overlay) -> FxHashMap<BlockId, u32> {
    let mut out = FxHashMap::default();
    let Some(entry) = high.entry.or_else(|| high.blocks.first().map(|b| b.id)) else {
        return out;
    };
    let entry = follow(high, entry);
    let mut g: DiGraph<BlockId, ()> = DiGraph::new();
    let mut nx = FxHashMap::default();
    for b in &high.blocks {
        nx.insert(b.id, g.add_node(b.id));
    }
    let Some(&root) = nx.get(&entry) else {
        return out;
    };
    for b in &high.blocks {
        for s in overlay.succs(b.id) {
            if let Some(&t) = nx.get(s) {
                g.add_edge(nx[&b.id], t, ());
            }
        }
    }
    let doms = simple_fast(&g, root);
    let idom = |b: BlockId| doms.immediate_dominator(nx[&b]).map(|d| g[d]);
    let reachable = |b: BlockId| b == entry || idom(b).is_some();
    // Блоки, из поддерева которых есть ребро наружу или назад в них.
    let mut escapes: FxHashSet<BlockId> = FxHashSet::default();
    let mut steps: u64 = 0;
    for b in &high.blocks {
        if !reachable(b.id) {
            continue;
        }
        for &x in overlay.succs(b.id) {
            if !reachable(x) {
                continue;
            }
            let stop = idom(x);
            let mut r = Some(b.id);
            while let Some(v) = r
                && Some(v) != stop
            {
                steps += 1;
                if steps > PRIVATE_WALK {
                    return FxHashMap::default();
                }
                escapes.insert(v);
                r = idom(v);
            }
        }
    }
    // Хвост с уходом «падением» ([`falls_off`]) — не ранний выход: блок и
    // все его доминаторы (путь вверх — до уже помеченного этим проходом).
    let mut tainted: FxHashSet<BlockId> = FxHashSet::default();
    for b in &high.blocks {
        if !reachable(b.id) || !falls_off(high, overlay, b.id) {
            continue;
        }
        let mut r = Some(b.id);
        while let Some(v) = r {
            steps += 1;
            if steps > PRIVATE_WALK {
                return FxHashMap::default();
            }
            if !tainted.insert(v) {
                break;
            }
            escapes.insert(v);
            r = idom(v);
        }
    }
    // Размер поддерева доминаторов: дети раньше родителей по глубине.
    let mut depth: FxHashMap<BlockId, u32> = FxHashMap::default();
    let order: Vec<BlockId> = high.blocks.iter().map(|b| b.id).filter(|&b| reachable(b)).collect();
    for &b in &order {
        let mut d = 0u32;
        let mut r = idom(b);
        while let Some(v) = r {
            if let Some(&k) = depth.get(&v) {
                d += k + 1;
                break;
            }
            d += 1;
            r = idom(v);
        }
        depth.insert(b, d);
    }
    let mut by_depth = order.clone();
    by_depth.sort_by_key(|b| std::cmp::Reverse(depth[b]));
    let mut size: FxHashMap<BlockId, u32> = order.iter().map(|&b| (b, 1)).collect();
    for &b in &by_depth {
        if let Some(p) = idom(b) {
            let k = size[&b];
            *size.get_mut(&p).expect("reachable idom") += k;
        }
    }
    for &b in &order {
        let preds = overlay.preds(b);
        if b != entry && !escapes.contains(&b) && preds.len() == 1 && preds[0] != b {
            out.insert(b, size[&b]);
        }
    }
    out
}

/// Шагов бегуна [`private_regions`] на функцию.
const PRIVATE_WALK: u64 = 1 << 22;

const MAX_SWITCH_SLOTS: usize = 1024;

/// Страховка копий: операторов High в копиях малых хвостов на функцию —
/// не больше её собственных операторов или [`DUP_FLOOR`], что больше.
/// Политику задаёт [`small_tails`]; предел нужен на случай, когда малых
/// хвостов очень много (каждая проверка кончается своим `return`).
fn dup_budget(high: &HighFunc) -> u64 {
    let stmts: u64 = high.blocks.iter().map(|b| b.stmts.len() as u64).sum();
    stmts.max(DUP_FLOOR)
}

/// См. [`dup_budget`].
const DUP_FLOOR: u64 = 2048;

/// Операторов High (кроме переходов) в малом хвосте — см. [`small_tails`].
const SMALL_TAIL_STMTS: u32 = 16;

/// Вызовов в малом хвосте — см. [`small_tails`].
const SMALL_TAIL_CALLS: u32 = 2;

/// Шагов обхода при оценке одной копии ([`Builder::copy_cost`]).
const COPY_WALK: u32 = 64;

/// Цена копии блока: `(операторов, вызовов)`, которые напечатает C.
/// Операторы, которые печать опускает (указатель стека и кадра: пролог,
/// эпилог, `push`/`pop`), копию не удлиняют; восстановление сохраняемых
/// регистров в блоке `return` (эпилог: регистр из загрузки или слота
/// кадра) — тоже: это не код функции, а её соглашение о вызовах, и копия
/// эпилога — то, что Hex-Rays копирует всегда. Блока нет — бесконечно.
///
/// ABI — 64-битное: номера слотов SP/FP в регистровом файле те же у x86, а
/// сохраняемые регистры — объединение обоих списков (у x86 их подмножество).
fn block_cost(high: &HighFunc, b: BlockId) -> (u32, u32) {
    let abi = crate::abi::Abi::for_bits(64);
    let Some(bl) = high.block(b) else { return (u32::MAX, u32::MAX) };
    let epilogue = matches!(terminator(bl), Some(Stmt::Return { .. }));
    let restore = |dst: VarId, src: ExprId| {
        epilogue
            && matches!(
                high.vars.get(dst.index()).map(|v| v.origin),
                Some(VarOrigin::LiveOut { slot }) if abi.nonvolatile.iter().any(|n| n.offset == slot)
            )
            && match high.expr(src) {
                ExprKind::Load { .. } => true,
                ExprKind::Var(v) => {
                    matches!(
                        high.vars.get(v.index()).map(|x| x.origin),
                        Some(VarOrigin::Frame { .. })
                    )
                }
                _ => false,
            }
    };
    let mut stmts = 0u32;
    let mut calls = 0u32;
    for s in &bl.stmts {
        let printed = match s {
            Stmt::Assign { dst, src, .. } => {
                !crate::c_print::is_sp_fp_id(high, *dst, &abi)
                    && !crate::c_print::expr_is_sp_fp(high, *src, &abi)
                    && !restore(*dst, *src)
            }
            Stmt::Store { val, .. } => !crate::c_print::expr_is_sp_fp(high, *val, &abi),
            Stmt::Call { .. } => {
                calls = calls.saturating_add(1);
                true
            }
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => false,
        };
        stmts = stmts.saturating_add(u32::from(printed));
    }
    (stmts, calls)
}

/// Малые хвосты: блоки, с которых любой путь без цикла доходит до выхода
/// функции (`return`, уход за её пределы) или до вызова, который не
/// возвращается, и чья копия дерева — не больше [`SMALL_TAIL_STMTS`]
/// операторов и [`SMALL_TAIL_CALLS`] вызовов. Цена — как у дерева, а не
/// графа: общий преемник двух рук считается дважды (без точки слияния
/// дерево строит его в каждой руке), так что оценка сверху. Ответ — блок →
/// операторов в копии. Обход — стеком с памятью по блоку; блок, с которого
/// достижим цикл (или любой возврат в блок на стеке), не малый.
fn small_tails(high: &HighFunc, overlay: &Overlay) -> FxHashMap<BlockId, u32> {
    #[derive(Clone, Copy)]
    enum Mark {
        Open,
        Done(Option<(u32, u32)>),
    }
    let own = |b: BlockId| block_cost(high, b);
    let add = |acc: Option<(u32, u32)>, c: Option<(u32, u32)>| -> Option<(u32, u32)> {
        let (a, b) = (acc?, c?);
        let s = a.0.saturating_add(b.0);
        let k = a.1.saturating_add(b.1);
        (s <= SMALL_TAIL_STMTS && k <= SMALL_TAIL_CALLS).then_some((s, k))
    };
    let mut mark: FxHashMap<BlockId, Mark> = FxHashMap::default();
    for b in &high.blocks {
        if mark.contains_key(&b.id) {
            continue;
        }
        let mut stack: Vec<(BlockId, usize)> = vec![(b.id, 0)];
        mark.insert(b.id, Mark::Open);
        while let Some(top) = stack.last_mut() {
            let (u, next) = *top;
            let ss = overlay.succs(u);
            if let Some(&v) = ss.get(next) {
                top.1 += 1;
                if let std::collections::hash_map::Entry::Vacant(e) = mark.entry(v) {
                    e.insert(Mark::Open);
                    stack.push((v, 0));
                }
                continue;
            }
            stack.pop();
            let mut cost =
                if falls_off(high, overlay, u) { None } else { add(Some((0, 0)), Some(own(u))) };
            for v in ss {
                let c = match mark.get(v) {
                    Some(Mark::Done(c)) => *c,
                    // На стеке — цикл.
                    _ => None,
                };
                cost = add(cost, c);
            }
            mark.insert(u, Mark::Done(cost));
        }
    }
    mark.into_iter()
        .filter_map(|(b, m)| match m {
            Mark::Done(Some((stmts, _))) => Some((b, stmts)),
            _ => None,
        })
        .collect()
}

/// Предел рекурсии построителя по вложенности (цепочка блоков тоже
/// вкладывается: `Seq[leaf, хвост]`). Глубже — Opaque и диагностика.
const MAX_STRUCTURE_DEPTH: u32 = 512;

fn peel_expr(high: &HighFunc, e: ExprId) -> ExprId {
    peel_expr_in(high, e, &mut EQ_BUDGET.clone())
}

/// Сколько пар узлов вправе сравнить один [`expr_eq_in`] (с вложенными
/// `peel_expr`). Рекурсия по двум деревьям сразу: без предела глубокое
/// дерево — переполнение стека, DAG с общими поддеревьями — экспонента.
/// Исчерпание — «не равны»: осторожный ответ, `switch` не соберётся.
#[derive(Clone)]
struct EqBudget {
    pairs: u32,
    depth: u32,
}

const EQ_BUDGET: EqBudget = EqBudget { pairs: 4096, depth: 0 };
const EQ_MAX_DEPTH: u32 = 128;

fn peel_expr_in(high: &HighFunc, mut e: ExprId, budget: &mut EqBudget) -> ExprId {
    for _ in 0..8 {
        match high.expr(e) {
            ExprKind::Op {
                code: OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } if !args.is_empty() => {
                e = args[0];
            }
            ExprKind::Op { code: OpCode::IntAnd, args, .. }
                if args.len() == 2 && expr_eq_in(high, args[0], args[1], budget) =>
            {
                e = args[0];
            }
            ExprKind::Op { code: OpCode::Copy, args, .. } if !args.is_empty() => e = args[0],
            _ => break,
        }
    }
    e
}

fn expr_eq_in(high: &HighFunc, a: ExprId, b: ExprId, budget: &mut EqBudget) -> bool {
    if budget.pairs == 0 || budget.depth >= EQ_MAX_DEPTH {
        return false;
    }
    budget.pairs -= 1;
    budget.depth += 1;
    let eq = expr_eq_step(high, a, b, budget);
    budget.depth -= 1;
    eq
}

fn expr_eq_step(high: &HighFunc, a: ExprId, b: ExprId, budget: &mut EqBudget) -> bool {
    let a = peel_expr_in(high, a, budget);
    let b = peel_expr_in(high, b, budget);
    if a == b {
        return true;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Const { value: va, size: sa }, ExprKind::Const { value: vb, size: sb }) => {
            va == vb && sa == sb
        }
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (ExprKind::Load { addr: aa, size: sa, .. }, ExprKind::Load { addr: ab, size: sb, .. }) => {
            sa == sb && expr_eq_in(high, *aa, *ab, budget)
        }
        (
            ExprKind::Op { code: ca, args: aa, size: sa },
            ExprKind::Op { code: cb, args: ab, size: sb },
        ) => {
            ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(x, y)| expr_eq_in(high, *x, *y, budget))
        }
        _ => false,
    }
}

fn coalesce_arms(pairs: Vec<(i64, BlockId)>) -> Vec<(SwitchArm, BlockId)> {
    coalesce_arms_prefixed(&[], pairs.into_iter().map(|(v, b)| (v, b, 0)).collect()).0
}

fn coalesce_arms_prefixed(
    chain: &[BlockId],
    mut pairs: Vec<(i64, BlockId, usize)>,
) -> (Vec<(SwitchArm, BlockId)>, Vec<Vec<BlockId>>) {
    pairs.sort_by_key(|p| p.0);
    let mut groups: Vec<(BlockId, Vec<i64>, usize)> = Vec::new();
    for (v, b, idx) in pairs {
        if let Some(last) = groups.last_mut()
            && last.0 == b
            && last.2 == idx
            && last.1.last().is_some_and(|p| p.checked_add(1) == Some(v))
        {
            last.1.push(v);
            continue;
        }
        groups.push((b, vec![v], idx));
    }
    let mut used = vec![false; groups.len()];
    let mut cases = Vec::new();
    let mut prefixes = Vec::new();
    for i in 0..groups.len() {
        if used[i] {
            continue;
        }
        let b = groups[i].0;
        let mut vals = groups[i].1.clone();
        let max_idx = groups[i].2;
        used[i] = true;
        for j in i + 1..groups.len() {
            if !used[j] && groups[j].0 == b && groups[j].2 == max_idx {
                vals.extend_from_slice(&groups[j].1);
                used[j] = true;
            }
        }
        vals.sort_unstable();
        vals.dedup();
        cases.push((arm_from_vals(&vals), b));
        let prefix = if chain.len() > 1 && max_idx >= 1 {
            chain[1..=max_idx.min(chain.len() - 1)].to_vec()
        } else {
            Vec::new()
        };
        prefixes.push(prefix);
    }
    (cases, prefixes)
}

fn coalesce_missing(mut pairs: Vec<(i64, u64)>) -> Vec<(SwitchArm, u64)> {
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

fn arm_from_vals(vals: &[i64]) -> SwitchArm {
    match vals {
        [v] => SwitchArm::Dense(*v),
        xs if xs.len() > 1 && xs.windows(2).all(|w| w[0].checked_add(1) == Some(w[1])) => {
            SwitchArm::Range { lo: xs[0], hi: *xs.last().unwrap() }
        }
        xs => SwitchArm::Cluster(xs.to_vec()),
    }
}

/// Регион не передаёт управление за свои пределы: ни `Break`/`Continue`
/// (они значили бы свой цикл там, где регион построен), ни `goto`, ни
/// `Return`, ни непрозрачного куска. Такой регион — последовательность
/// листьев и ветвлений — можно повторить в другом месте дерева.
fn self_contained(st: &Structured, root: RegionId) -> bool {
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        match st.region(id) {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::Leaf(_) => {}
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            _ => return false,
        }
    }
    true
}

/// Последний не-`Seq` регион цепочки `Seq[…, Seq[…, x]]` — петлёй, не
/// рекурсией (цепочка блоков любой длины). Пустой `Seq` — `None`.
fn seq_tail(st: &Structured, mut id: RegionId) -> Option<&Region> {
    loop {
        match st.region(id) {
            Region::Seq(xs) => id = *xs.last()?,
            r => return Some(r),
        }
    }
}

fn region_stops(st: &Structured, id: RegionId) -> bool {
    matches!(
        seq_tail(st, id),
        Some(
            Region::Return { .. }
                | Region::JumpInd { .. }
                | Region::Break
                | Region::Continue
                | Region::Goto(_)
        )
    )
}

fn read_u32(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    let a: [u8; 4] = b[..].try_into().ok()?;
    Some(u32::from_le_bytes(a))
}

fn read_u8(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u8> {
    code.bytes_at(addr, 1)?.first().copied()
}

fn read_u64(code: &dyn vect_analysis::CodeSource, addr: u64) -> Option<u64> {
    let b = code.bytes_at(addr, 8)?;
    let a: [u8; 8] = b[..].try_into().ok()?;
    Some(u64::from_le_bytes(a))
}

/// SSA для чтения таблиц `switch`: определение значения и блок по началу —
/// индексом, а не поиском по всем операциям на каждый шаг (DEC-2).
struct SsaView<'a> {
    f: &'a SsaFunc,
    defs: Vec<Option<(u32, u32)>>,
    /// φ по значению: (блок, индекс φ).
    phis: FxHashMap<ValueId, (u32, u32)>,
    by_start: ImageHashMap<u64, usize>,
}

impl<'a> SsaView<'a> {
    fn new(f: &'a SsaFunc) -> Self {
        let mut defs = vec![None; f.values.len()];
        let mut by_start = ImageHashMap::default();
        let mut phis = FxHashMap::default();
        for (bi, b) in f.blocks.iter().enumerate() {
            by_start.entry(b.start).or_insert(bi);
            for (pi, p) in b.phis.iter().enumerate() {
                phis.entry(p.output).or_insert((bi as u32, pi as u32));
            }
            for (oi, op) in b.ops.iter().enumerate() {
                if let Some(slot) = op.output.and_then(|o| defs.get_mut(o.index())) {
                    // Первое определение, как у прежнего поиска `find`.
                    if slot.is_none() {
                        *slot = Some((bi as u32, oi as u32));
                    }
                }
            }
        }
        SsaView { f, defs, phis, by_start }
    }

    fn phi(&self, v: ValueId) -> Option<&'a vect_ir::Phi> {
        let &(bi, pi) = self.phis.get(&v)?;
        self.f.blocks.get(bi as usize)?.phis.get(pi as usize)
    }

    fn def(&self, v: ValueId) -> Option<&'a SsaOp> {
        let (bi, oi) = (*self.defs.get(v.index())?)?;
        self.f.blocks.get(bi as usize)?.ops.get(oi as usize)
    }

    fn block_at(&self, start: u64) -> Option<&'a vect_ir::SsaBlock> {
        self.by_start.get(&start).and_then(|&i| self.f.blocks.get(i))
    }
}

fn skip_copy(ssa: &SsaView, mut v: ValueId) -> ValueId {
    for _ in 0..8 {
        let Some(op) = ssa.def(v) else { break };
        if op.code != OpCode::Copy {
            break;
        }
        match op.inputs.first() {
            Some(Operand::Value(u)) => v = *u,
            _ => break,
        }
    }
    v
}

fn operand_const(ssa: &SsaView, op: &Operand) -> Option<u64> {
    // Цепочка `Copy` — петлёй: рекурсия шла бы на глубину цепочки / 8.
    let mut op = *op;
    for _ in 0..MAX_PEEL_CHAIN {
        match op {
            Operand::Const { value, .. } => return Some(value),
            Operand::Value(v) => {
                let v = skip_copy(ssa, v);
                let d = ssa.def(v)?;
                if d.code != OpCode::Copy {
                    return None;
                }
                op = *d.inputs.first()?;
            }
        }
    }
    None
}

/// Сколько узлов вправе обойти один [`flatten_value`] и на какую глубину.
/// Обход рекурсивен по двум входам `IntAdd`/`IntSub`: DAG из общих
/// подвыражений без предела — экспонента, длинная цепочка — стек (DEC-2).
/// Исчерпание оставляет значение термом — адрес таблицы тогда не сходится,
/// и `switch` не собирается: осторожный ответ.
struct FlatBudget {
    nodes: u32,
    depth: u32,
}

const FLAT_NODES: u32 = 256;
const FLAT_DEPTH: u32 = 64;

/// Разложить `v` в `Σ coeff·term + k` по модулю 2^64. Значение с той же
/// канонической формой ([`Canon`]), что сравниваемое охраной (`sel`), не
/// раскладывается: это терм `sel.id` — так индекс слота связывается со
/// сравнением.
fn flatten(ssa: &SsaView, v: ValueId, sel: &SelKey, terms: &mut Vec<(ValueId, i64)>, k: &mut i64) {
    let mut budget = FlatBudget { nodes: FLAT_NODES, depth: 0 };
    flatten_value(ssa, v, sel, 1, terms, k, &mut budget);
}

fn flatten_term(
    ssa: &SsaView,
    op: &Operand,
    sel: &SelKey,
    coeff: i64,
    terms: &mut Vec<(ValueId, i64)>,
    k: &mut i64,
    budget: &mut FlatBudget,
) {
    match *op {
        Operand::Const { value, size } => {
            *k = k.wrapping_add(coeff.wrapping_mul(sign_ext(value, size)));
        }
        Operand::Value(v) => flatten_value(ssa, v, sel, coeff, terms, k, budget),
    }
}

fn flatten_value(
    ssa: &SsaView,
    v: ValueId,
    sel: &SelKey,
    coeff: i64,
    terms: &mut Vec<(ValueId, i64)>,
    k: &mut i64,
    budget: &mut FlatBudget,
) {
    let v = skip_copy(ssa, v);
    let v = if sel_matches(ssa, sel, v) {
        sel.id
    } else {
        let open = budget.nodes > 0 && budget.depth < FLAT_DEPTH;
        if open && let Some(op) = ssa.def(v) {
            budget.nodes -= 1;
            budget.depth += 1;
            let done = flatten_op(ssa, op, sel, coeff, terms, k, budget);
            budget.depth -= 1;
            if done {
                return;
            }
        }
        v
    };
    if let Some(t) = terms.iter_mut().find(|(id, _)| *id == v) {
        t.1 = t.1.wrapping_add(coeff);
    } else {
        terms.push((v, coeff));
    }
}

/// Разложить операцию `op`; `false` — не линейная, значение остаётся термом.
/// Расширение и сужение к младшим байтам — как тождество: индекс слота
/// в границах охраны мал, и они его не меняют; сужение со смещением —
/// другое значение, терм.
fn flatten_op(
    ssa: &SsaView,
    op: &SsaOp,
    sel: &SelKey,
    coeff: i64,
    terms: &mut Vec<(ValueId, i64)>,
    k: &mut i64,
    budget: &mut FlatBudget,
) -> bool {
    match op.code {
        OpCode::IntAdd if op.inputs.len() == 2 => {
            flatten_term(ssa, &op.inputs[0], sel, coeff, terms, k, budget);
            flatten_term(ssa, &op.inputs[1], sel, coeff, terms, k, budget);
            true
        }
        OpCode::IntSub if op.inputs.len() == 2 => {
            flatten_term(ssa, &op.inputs[0], sel, coeff, terms, k, budget);
            flatten_term(ssa, &op.inputs[1], sel, coeff.wrapping_neg(), terms, k, budget);
            true
        }
        OpCode::IntMult if op.inputs.len() == 2 => {
            for (c, x) in [(1, 0), (0, 1)] {
                if let Some(m) = operand_const(ssa, &op.inputs[c]) {
                    let coeff = coeff.wrapping_mul(m as i64);
                    flatten_term(ssa, &op.inputs[x], sel, coeff, terms, k, budget);
                    return true;
                }
            }
            false
        }
        OpCode::SubPiece if op.inputs.len() == 2 => {
            if operand_const(ssa, &op.inputs[1]) != Some(0) {
                return false;
            }
            // Младшие байты `Piece(hi, lo)` или расширения шириной своего
            // аргумента — сам аргумент (точно, старшая часть не входит).
            let w = op.output.map_or(0, |o| value_size(ssa, o));
            let inner = match op.inputs[0] {
                Operand::Value(x) => ssa.def(skip_copy(ssa, x)).and_then(|d| match d.code {
                    OpCode::Piece if d.inputs.len() == 2 => d.inputs.get(1),
                    OpCode::IntZExt | OpCode::IntSExt if d.inputs.len() == 1 => d.inputs.first(),
                    _ => None,
                }),
                Operand::Const { .. } => None,
            };
            match inner {
                Some(i @ Operand::Value(y)) if value_size(ssa, skip_copy(ssa, *y)) == w => {
                    flatten_term(ssa, i, sel, coeff, terms, k, budget);
                }
                _ => flatten_term(ssa, &op.inputs[0], sel, coeff, terms, k, budget),
            }
            true
        }
        OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy if op.inputs.len() == 1 => {
            flatten_term(ssa, &op.inputs[0], sel, coeff, terms, k, budget);
            true
        }
        _ => false,
    }
}

fn value_size(ssa: &SsaView, v: ValueId) -> u16 {
    ssa.f.values.get(v.index()).map_or(0, |d| d.size)
}

/// Значение, прочитанное `Load` (сквозь расширения, `Copy` и сужение к
/// младшим байтам): адрес и ширина чтения. Сужение со смещением — не то же
/// чтение.
fn as_load(ssa: &SsaView, v: ValueId) -> Option<(ValueId, u16)> {
    let mut v = skip_copy(ssa, v);
    for _ in 0..4 {
        let Some(op) = ssa.def(v) else { break };
        let through = match op.code {
            OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy => op.inputs.len() == 1,
            OpCode::SubPiece => {
                op.inputs.len() == 2 && operand_const(ssa, &op.inputs[1]) == Some(0)
            }
            _ => false,
        };
        if through && let Some(Operand::Value(u)) = op.inputs.first() {
            v = skip_copy(ssa, *u);
            continue;
        }
        if op.code == OpCode::Load
            && let Some(Operand::Value(addr)) = op.inputs.first()
        {
            let size = value_size(ssa, op.output.unwrap_or(v));
            return Some((skip_copy(ssa, *addr), size));
        }
        break;
    }
    None
}

/// Младшая половина регистра x86: `Piece(0, lo)` → `lo` (запись младшей
/// части в обнулённый регистр), до четырёх раз. Старшая половина не ноль —
/// значение не равно младшей.
fn low_half(ssa: &SsaView, mut v: ValueId) -> ValueId {
    for _ in 0..4 {
        match ssa.def(v) {
            Some(op)
                if op.code == OpCode::Piece
                    && op.inputs.first().and_then(|hi| operand_const(ssa, hi)) == Some(0) =>
            {
                match op.inputs.get(1) {
                    Some(Operand::Value(lo)) => v = skip_copy(ssa, *lo),
                    _ => break,
                }
            }
            _ => break,
        }
    }
    v
}

/// Каноническая форма значения с точностью до точных тождеств той же
/// ширины `w`: `Copy`; `SubPiece(x, 0):w` — младшие `w` байт `x`, а они
/// сквозь `Piece(hi, lo)` с `lo` не уже `w` и расширение аргумента не уже
/// `w` — младшие байты аргумента; ровно `w` байт — само значение. Что не
/// свелось — пара (источник, ширина): два `SubPiece(rcx, 0):4` в разных
/// блоках — одно значение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Canon {
    Val(ValueId),
    Low(ValueId, u16),
}

fn canon(ssa: &SsaView, v: ValueId) -> Canon {
    let w = value_size(ssa, v);
    let mut cur = skip_copy(ssa, v);
    'value: for _ in 0..8 {
        let Some(op) = ssa.def(cur) else { break };
        if op.code != OpCode::SubPiece
            || op.inputs.len() != 2
            || operand_const(ssa, &op.inputs[1]) != Some(0)
        {
            break;
        }
        let Some(Operand::Value(x)) = op.inputs.first() else { break };
        // Младшие `w` байт `x`: сквозь `Piece(hi, lo)` с `lo` не уже `w`
        // и расширение не уже `w` — к младшим байтам их аргумента.
        let mut x = skip_copy(ssa, *x);
        for _ in 0..8 {
            if value_size(ssa, x) == w {
                cur = x;
                continue 'value;
            }
            let inner = ssa.def(x).and_then(|d| match d.code {
                OpCode::IntZExt | OpCode::IntSExt if d.inputs.len() == 1 => d.inputs.first(),
                OpCode::Piece if d.inputs.len() == 2 => d.inputs.get(1),
                _ => None,
            });
            match inner {
                Some(Operand::Value(y)) if value_size(ssa, skip_copy(ssa, *y)) >= w => {
                    x = skip_copy(ssa, *y);
                }
                _ => return Canon::Low(x, w),
            }
        }
        return Canon::Low(x, w);
    }
    Canon::Val(cur)
}

/// Сравниваемое значение охраны в SSA: его канонические формы (сама и —
/// если это чтение памяти — повторные чтения того же адреса, между которыми
/// память не менялась, [`with_load_aliases`]) и терм, которым оно входит в
/// разложение адреса слота.
#[derive(Clone, Debug)]
struct SelKey {
    canons: Vec<Canon>,
    id: ValueId,
}

/// Значение `v` — сравниваемое охраной: та же каноническая форма, или
/// охрана сравнивает младшие `w` байт `x`, а `v` — весь `x`, у которого
/// старшие байты доказанно нули ([`high_zero`]).
fn sel_matches(ssa: &SsaView, sel: &SelKey, v: ValueId) -> bool {
    let c = canon(ssa, v);
    sel.canons.iter().any(|&s| {
        s == c
            || matches!((s, c), (Canon::Low(x, w), Canon::Val(y))
                if x == y && high_zero(ssa, x, w, &mut FxHashSet::default()))
    })
}

/// Старшие байты `v` выше младших `w` — нули на любом пути: расширение нулём
/// из не шире `w`, константа, `x & m` с узкой маской-константой, φ из таких
/// (цикл φ сам по себе нулей не портит — ответ по наибольшей неподвижной
/// точке; любая неудача — сразу `false` всего ответа).
fn high_zero(ssa: &SsaView, v: ValueId, w: u16, seen: &mut FxHashSet<ValueId>) -> bool {
    let v = skip_copy(ssa, v);
    if value_size(ssa, v) <= w {
        return true;
    }
    if !seen.insert(v) {
        return true;
    }
    if seen.len() > 64 {
        return false;
    }
    let operand = |o: &Operand, seen: &mut FxHashSet<ValueId>| match *o {
        Operand::Const { value, .. } => value & !mask(w) == 0,
        Operand::Value(x) => high_zero(ssa, x, w, seen),
    };
    if let Some(p) = ssa.phi(v) {
        return p.args.iter().all(|&(_, a)| high_zero(ssa, a, w, seen));
    }
    let Some(op) = ssa.def(v) else { return false };
    match op.code {
        OpCode::IntZExt | OpCode::Copy if op.inputs.len() == 1 => operand(&op.inputs[0], seen),
        // Только маска-константа: неудачная ветка оставила бы в `seen`
        // значения, которые дальше сочлись бы за «нули».
        OpCode::IntAnd if op.inputs.len() == 2 => op.inputs.iter().any(|i| {
            matches!(*i, Operand::Const { value, .. } if value & !mask(w) == 0)
                || operand_const(ssa, i).is_some_and(|m| m & !mask(w) == 0)
        }),
        _ => false,
    }
}

/// Одно и то же значение по построению: тот же `ValueId` (сквозь `Copy`)
/// или одна и та же чистая операция той же ширины над равными входами
/// (x86 /Od пересчитывает `ebp - 4` перед каждым чтением слота). Чтение
/// памяти равно только самому себе.
fn ssa_value_eq(ssa: &SsaView, a: ValueId, b: ValueId, depth: u32) -> bool {
    let (a, b) = (skip_copy(ssa, a), skip_copy(ssa, b));
    if a == b {
        return true;
    }
    if depth >= 8 || value_size(ssa, a) != value_size(ssa, b) {
        return false;
    }
    let (Some(x), Some(y)) = (ssa.def(a), ssa.def(b)) else { return false };
    let pure = matches!(
        x.code,
        OpCode::IntAdd
            | OpCode::IntSub
            | OpCode::IntMult
            | OpCode::IntAnd
            | OpCode::IntOr
            | OpCode::IntXor
            | OpCode::IntLeft
            | OpCode::IntZExt
            | OpCode::IntSExt
            | OpCode::SubPiece
            | OpCode::Piece
    );
    pure && x.code == y.code
        && x.inputs.len() == y.inputs.len()
        && x.inputs.iter().zip(&y.inputs).all(|(p, q)| match (p, q) {
            (Operand::Const { value: u, size: s }, Operand::Const { value: v, size: z }) => {
                s == z && u & mask(*s) == v & mask(*z)
            }
            (Operand::Value(u), Operand::Value(v)) => ssa_value_eq(ssa, *u, *v, depth + 1),
            _ => false,
        })
}

/// Операция может менять память.
fn clobbers_memory(op: &SsaOp) -> bool {
    matches!(op.code, OpCode::Store | OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_))
}

/// Сравниваемое — чтение `Load(addr)` в блоке охраны: повторное чтение того
/// же адреса той же ширины в блоке таблицы (его единственный
/// предшественник — охрана), если между ними нет записи, вызова и
/// интринсика, — то же значение (/Od: `cmp dword [rsp+x], k; ja; movsxd rax,
/// dword [rsp+x]`).
fn with_load_aliases(
    ssa: &SsaView,
    mut sel: SelKey,
    head: &vect_ir::SsaBlock,
    table: &vect_ir::SsaBlock,
) -> SelKey {
    let Some(&first) = sel.canons.first() else { return sel };
    let base = match first {
        Canon::Val(v) | Canon::Low(v, _) => v,
    };
    let Some(ld) = ssa.def(base).filter(|o| o.code == OpCode::Load) else { return sel };
    let Some(Operand::Value(addr)) = ld.inputs.first() else { return sel };
    let addr = *addr;
    let size = value_size(ssa, base);
    let Some(at) = head.ops.iter().position(|o| o.output == Some(base)) else { return sel };
    if head.ops[at + 1..].iter().any(clobbers_memory) || table.preds[..] != [head.id] {
        return sel;
    }
    for op in &table.ops {
        if clobbers_memory(op) {
            break;
        }
        if op.code == OpCode::Load
            && let (Some(out), Some(Operand::Value(a))) = (op.output, op.inputs.first())
            && ssa_value_eq(ssa, *a, addr, 0)
            && value_size(ssa, out) == size
        {
            sel.canons.push(match first {
                Canon::Val(_) => Canon::Val(out),
                Canon::Low(_, w) => Canon::Low(out, w),
            });
        }
    }
    sel
}

/// Сравниваемое значение охраны диапазона в SSA: условие последнего
/// `CBranch` блока `head` сквозь булевы `Copy`/`BoolNot`/`BoolOr`/`BoolAnd`
/// сводится к беззнаковым сравнениям одного и того же значения ширины
/// `width` с константой `hi` или `hi + 1` (флаги `cmp` до свёртки или
/// свёрнутое условие). Ответ — это значение с его точными тождествами.
fn ssa_selector(ssa: &SsaView, head: &vect_ir::SsaBlock, hi: u64, width: u16) -> Option<SelKey> {
    let br = head.ops.iter().rev().find(|o| o.code == OpCode::CBranch)?;
    let Some(Operand::Value(cond)) = br.inputs.get(1) else {
        return None;
    };
    // Байтовый селектор со знаковым расширением на пути к адресу слота:
    // ключ от 128 и выше стал бы отрицательным индексом.
    if width == 1 && hi >= 0x80 {
        return None;
    }
    let mut stack = vec![*cond];
    let mut seen: FxHashSet<ValueId> = FxHashSet::default();
    let mut found: Option<ValueId> = None;
    while let Some(v) = stack.pop() {
        let v = skip_copy(ssa, v);
        if !seen.insert(v) || seen.len() > 64 {
            if seen.len() > 64 {
                return None;
            }
            continue;
        }
        let Some(op) = ssa.def(v) else { continue };
        match op.code {
            OpCode::Copy | OpCode::BoolNot | OpCode::BoolOr | OpCode::BoolAnd => {
                stack.extend(op.inputs.iter().filter_map(|i| match i {
                    Operand::Value(x) => Some(*x),
                    Operand::Const { .. } => None,
                }));
            }
            OpCode::IntLess | OpCode::IntLessEqual if op.inputs.len() == 2 => {
                let (a, b) = (&op.inputs[0], &op.inputs[1]);
                let (x, c) = match (operand_const(ssa, a), operand_const(ssa, b)) {
                    (None, Some(c)) => (a, c),
                    (Some(c), None) => (b, c),
                    _ => continue,
                };
                let Operand::Value(x) = *x else { continue };
                let x = skip_copy(ssa, x);
                let c = c & mask(width);
                if value_size(ssa, x) != width || (c != hi && Some(c) != hi.checked_add(1)) {
                    return None;
                }
                if found.is_some_and(|f| f != x) {
                    return None;
                }
                found = Some(x);
            }
            _ => {}
        }
    }
    found.map(|x| SelKey { canons: vec![canon(ssa, x)], id: x })
}

/// Ненулевые термы.
fn nonzero(terms: &[(ValueId, i64)]) -> Vec<(ValueId, i64)> {
    terms.iter().copied().filter(|&(_, c)| c != 0).collect()
}

/// Адрес `base + scale·r` в ширине адреса `aw` байт.
fn slot_addr(base: i64, scale: i64, r: u64, aw: u16) -> Option<u64> {
    let r = i64::try_from(r).ok()?;
    Some((base.wrapping_add(scale.wrapping_mul(r)) as u64) & mask(aw))
}

/// Слоты `r = 0..nslots` таблицы за блоком `block`: `(r, цель)`. `sel` —
/// сравниваемое значение охраны ([`ssa_selector`]); индекс адреса слота
/// обязан быть им самим, иначе таблица не связана с охраной.
fn read_jump_table(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    block: &vect_ir::SsaBlock,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let op = block.ops.iter().rev().find(|o| o.code == OpCode::BranchInd)?;
    let target = match op.inputs.first()? {
        Operand::Value(v) => skip_copy(ssa, *v),
        _ => return None,
    };
    let nslots = nslots.min(MAX_SWITCH_SLOTS);
    if nslots < 2 {
        return None;
    }
    // x64 RVA: jmp base + load32(base + idx*4 + disp)
    if let Some(slots) = table_rva(ssa, code, target, sel, nslots) {
        return Some(slots);
    }
    // x86 abs: jmp [table + idx*4]
    table_abs(ssa, code, target, sel, nslots)
}

fn table_rva(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    target: ValueId,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let op = ssa.def(target)?;
    if op.code != OpCode::IntAdd || op.inputs.len() != 2 {
        return None;
    }
    let (a, b) = (&op.inputs[0], &op.inputs[1]);
    let (base, loaded) = if let Some(c) = operand_const(ssa, a) {
        (c, b)
    } else {
        let c = operand_const(ssa, b)?;
        (c, a)
    };
    let Operand::Value(lv) = *loaded else { return None };
    let (addr, size) = as_load(ssa, lv)?;
    match size {
        4 => read_rva_slots(ssa, code, addr, base, sel, nslots),
        1 => byte_offset_table(ssa, code, addr, base, sel, nslots),
        _ => None,
    }
}

/// Таблица RVA: слот `r` — `load32(table + 4·r)`, цель — `image_base + rva`;
/// или двухуровневая: индекс записи — байт из таблицы индексов.
fn read_rva_slots(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    addr: ValueId,
    image_base: u64,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let aw = value_size(ssa, addr);
    let mut terms = Vec::new();
    let mut k = 0i64;
    flatten(ssa, addr, sel, &mut terms, &mut k);
    let nz = nonzero(&terms);
    // Двухуровневая: индекс записи — байт из таблицы индексов.
    if let [(idx_v, 4)] = nz[..]
        && idx_v != sel.id
        && let Some((baddr, 1)) = as_load(ssa, idx_v)
    {
        return two_level_from_loads(ssa, code, baddr, image_base, k, sel, nslots);
    }
    if nz[..] != [(sel.id, 4)] {
        return None;
    }
    let table =
        if (0..1i64 << 32).contains(&k) { image_base.wrapping_add(k as u64) as i64 } else { k };
    let mut out = Vec::new();
    for r in 0..nslots as u64 {
        let Some(rva) = slot_addr(table, 4, r, aw).and_then(|s| read_u32(code, s)) else { break };
        let Some(dest) = image_base.checked_add(u64::from(rva)) else { break };
        out.push((r, dest));
    }
    (out.len() >= 2).then_some(out)
}

/// Таблица смещений в байт: цель — `image_base + byte[table + r]`.
fn byte_offset_table(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    addr: ValueId,
    image_base: u64,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let aw = value_size(ssa, addr);
    let mut terms = Vec::new();
    let mut k = 0i64;
    flatten(ssa, addr, sel, &mut terms, &mut k);
    if nonzero(&terms)[..] != [(sel.id, 1)] {
        return None;
    }
    let mut out = Vec::new();
    for r in 0..nslots as u64 {
        let Some(b) = slot_addr(k, 1, r, aw).and_then(|s| read_u8(code, s)) else { break };
        let Some(dest) = image_base.checked_add(u64::from(b)) else { break };
        out.push((r, dest));
    }
    (out.len() >= 2).then_some(out)
}

fn two_level_from_loads(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    byte_addr: ValueId,
    image_base: u64,
    rva_disp: i64,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let aw = value_size(ssa, byte_addr);
    let mut terms = Vec::new();
    let mut k = 0i64;
    flatten(ssa, byte_addr, sel, &mut terms, &mut k);
    if nonzero(&terms)[..] != [(sel.id, 1)] {
        return None;
    }
    let byte_table = if k > 0 { k } else { image_base.wrapping_add(k as u64) as i64 };
    // rva table: image_base + rva_disp, or rva_disp already absolute
    let rva_table = if (0..1i64 << 32).contains(&rva_disp) {
        image_base.wrapping_add(rva_disp as u64)
    } else {
        rva_disp as u64
    };
    let mut out = Vec::new();
    for r in 0..nslots as u64 {
        let Some(idx) = slot_addr(byte_table, 1, r, aw).and_then(|a| read_u8(code, a)) else {
            break;
        };
        let Some(slot) = rva_table.checked_add(u64::from(idx) * 4) else { break };
        let Some(rva) = read_u32(code, slot) else { break };
        let Some(dest) = image_base.checked_add(u64::from(rva)) else { break };
        out.push((r, dest));
    }
    (out.len() >= 2).then_some(out)
}

fn table_abs(
    ssa: &SsaView,
    code: &dyn vect_analysis::CodeSource,
    target: ValueId,
    sel: &SelKey,
    nslots: usize,
) -> Option<Vec<(u64, u64)>> {
    let (addr, size) = as_load(ssa, target)?;
    if size != 4 && size != 8 {
        return None;
    }
    let aw = value_size(ssa, addr);
    let mut terms = Vec::new();
    let mut k = 0i64;
    flatten(ssa, addr, sel, &mut terms, &mut k);
    let width = i64::from(size);
    let nz = nonzero(&terms);
    // Двухуровневая таблица x86 (`movzx eax, byte [eax + idx]; jmp [eax*4 +
    // dest]`): индекс записи — байт из таблицы индексов, а не само значение
    // `switch`. Раньше записи читались подряд, и руки `case` получали чужие
    // цели, а за концом таблицы — мусор.
    let byte_table = match nz[..] {
        [(v, c)] if v == sel.id && c == width => None,
        [(v, c)] if c == width => {
            let (baddr, bsz) = as_load(ssa, low_half(ssa, v))?;
            if bsz != 1 {
                return None;
            }
            let mut bt = Vec::new();
            let mut bk = 0i64;
            flatten(ssa, baddr, sel, &mut bt, &mut bk);
            if nonzero(&bt)[..] != [(sel.id, 1)] {
                return None;
            }
            // `switch (*p)` по байту из памяти — не таблица индексов: у той
            // база — адрес образа, и она читается.
            let bt_addr = bk as u64 & mask(value_size(ssa, baddr));
            if bt_addr < 0x10000 || code.bytes_at(bt_addr, 1).is_none() {
                return None;
            }
            Some((bk, value_size(ssa, baddr)))
        }
        _ => return None,
    };
    let mut out = Vec::new();
    for r in 0..nslots as u64 {
        let entry = match byte_table {
            Some((bt, bw)) => {
                let Some(b) = slot_addr(bt, 1, r, bw).and_then(|a| read_u8(code, a)) else {
                    break;
                };
                u64::from(b)
            }
            None => r,
        };
        let Some(slot) = slot_addr(k, width, entry, aw) else { break };
        let Some(dest) =
            (if size == 4 { read_u32(code, slot).map(u64::from) } else { read_u64(code, slot) })
        else {
            break;
        };
        out.push((r, dest));
    }
    (out.len() >= 2).then_some(out)
}
