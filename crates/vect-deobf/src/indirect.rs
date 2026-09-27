//! Косвенный вызов по таблице указателей (спек G §9) и видимость рук
//! jump-table, которые CFG уже положил в `succs` (спек G §6).
//!
//! `CallInd` с базой в образе и селектором-индексом (`x & 3`) → каскад
//! `If` с прямыми `Call` на слоты и **исходным косвенным вызовом в руке по
//! умолчанию**. Unflatten / VM — не здесь.
//!
//! Доказательства (DEOBF-5): граница индекса — маска `x & (2^k - 1)`; без
//! неё таблица не раскрывается (раньше бралось «4 слота» наугад). Каждая
//! цель — ненулевой исполняемый адрес образа. Последняя рука — не «иначе
//! слот n-1», а исходный `CallInd`: при несовпадении индекса поведение
//! прежнее.
//!
//! RV-H (находка 4): маска доказывает границу всего индекса, только если
//! индекс — значение целиком: [`Peel::Low`] снимал `Piece`, и `and al, 3`
//! при мусоре в старших байтах `rax` «доказывал» четыре слота. Теперь цель —
//! чтение без меняющих значение обёрток ([`high_util::peel_value`]), адрес
//! каждой записи считается точно ([`high_util::eval_exact`]) с индексом,
//! равным её номеру, а таблица обязана лежать в неизменяемой памяти
//! ([`CodeSource::is_read_only`]): запись в `.data` программа могла
//! переписать, и тогда вызов остаётся косвенным, а цели названы
//! кандидатами (`IndirectUnresolved`).
//!
//! Синтетические блоки (DEOBF-8) получают начала за концом последнего
//! блока функции — ни одно не совпадает с настоящим началом, и `eval`/печать
//! по `start` не путают их с кодом. База таблицы из слота кадра берётся,
//! только если константу записали в тот же слот в том же блоке до чтения и
//! между ними ничто слот не задело. Индекс сравнивается на месте вызова —
//! только если каждое его чтение памяти сделано в этом блоке и не задето
//! записью или вызовом до вызова (DEOBF-6).

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{AliasClass, CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, OpCode};

use crate::high_util::{self, Defs, Peel, Work};

/// Максимум слотов функции-таблицы: `trap_indirect` — 4; больше — не G.
const MAX_FPTR_SLOTS: usize = 16;

/// Разрешить `CallInd` по таблице в образе. [`Meter::tick`] — один проход;
/// [`Meter::spend_ops`] — узлы доказательств и новые блоки.
pub(crate) fn apply(
    high: &mut HighFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let Some(code) = code else {
        return Ok(Vec::new());
    };
    let defs = Defs::new(high);
    let mut w = Work::default();
    let nblocks = high.blocks.len();
    let mut jobs: Vec<(usize, TableCall)> = Vec::new();
    for i in 0..nblocks {
        if let Some(job) = find_table_call(high, i, &defs, code, &mut w) {
            jobs.push((i, job));
        }
        w.settle(meter)?;
    }
    if jobs.is_empty() {
        let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
        meter.spend_ops(n)?;
        return Ok(Vec::new());
    }
    let mut diags = Vec::new();
    let mut rewritten = false;
    for (i, job) in jobs {
        let addr = job.addr;
        let n = job.targets.len();
        if job.writable {
            let list: Vec<String> = job.targets.iter().map(|t| format!("{t:#x}")).collect();
            diags.push(Diagnostic {
                kind: DiagnosticKind::IndirectUnresolved,
                addr,
                message: format!(
                    "indirect call table at {:#x} is in writable memory, not rewritten; candidate targets: {}",
                    job.table,
                    list.join(", ")
                ),
            });
            continue;
        }
        rewritten = true;
        rewrite(high, i, job);
        diags.push(Diagnostic {
            kind: DiagnosticKind::IndirectRecovered,
            addr,
            message: format!("indirect call table recovered ({n} targets)"),
        });
    }
    if rewritten {
        high_util::rebuild_preds(high);
    }
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)?;
    Ok(diags)
}

struct TableCall {
    index: ExprId,
    targets: Vec<u64>,
    stmt: usize,
    addr: u64,
    /// Адрес первой записи таблицы.
    table: u64,
    /// Таблица — в записываемой памяти: программа могла её переписать, и
    /// прочитанные цели — только кандидаты.
    writable: bool,
}

fn find_table_call(
    high: &HighFunc,
    bi: usize,
    defs: &Defs,
    code: &dyn CodeSource,
    w: &mut Work,
) -> Option<TableCall> {
    let block = &high.blocks[bi];
    let (stmt, target, addr) = block.stmts.iter().enumerate().find_map(|(i, s)| match s {
        Stmt::Call { target: CallTarget::Indirect(e), addr, .. } => Some((i, *e, *addr)),
        _ => None,
    })?;
    // Цель вызова — значение чтения как есть: снимаются только обёртки,
    // значения не меняющие ([`high_util::peel_value`]). `sext`, сужение
    // и `Piece` меняют адрес — такую цель таблица не доказывает.
    let load = high_util::peel_value(high, target, defs);
    let ExprKind::Load { addr: ea, size, .. } = high.expr(load) else {
        return None;
    };
    if *size != 4 && *size != 8 {
        return None;
    }
    let width = u64::from(*size);
    let size = *size;
    // Где в этом блоке вычислено каждое чтение памяти: база из слота кадра
    // и индекс проверяются по месту их `Load`, а не по месту вызова.
    let loads = load_sites(high, block);
    let frame_const = |e: ExprId| frame_base_const(high, block, &loads, e);
    // Линейная форма — только чтобы найти индекс; адрес каждой записи ниже
    // считается точно ([`high_util::eval_exact`]) с индексом, равным её
    // номеру: перенос узкой арифметики и старшие половины `Piece` линейная
    // форма теряет (RV-H, находка 4).
    let (_, terms) = high_util::linear(high, *ea, defs, w, Peel::Whole, &frame_const);
    let index = match terms.as_slice() {
        [(ix, scale)] if *scale == width as i64 => *ix,
        _ => return None,
    };
    // Индекс сравнивается на месте вызова: взятый из определения
    // переменной, он не должен читать память (DEOBF-6) и не должен зависеть
    // от места (переменная с несколькими определениями).
    if !movable_to(high, block, &loads, index, stmt) || defs.has_multi_var(high, index) {
        return None;
    }
    // Граница — только доказанная маской; без неё таблицу не читаем.
    let nslots = masked_slots(high, index, defs)?;
    if !(2..=MAX_FPTR_SLOTS).contains(&nslots) {
        return None;
    }
    let mut targets = Vec::with_capacity(nslots);
    let mut table = Vec::with_capacity(nslots);
    let mut writable = false;
    for i in 0..nslots {
        let leaf = |e: ExprId| if e == index { Some(i as u64) } else { frame_const(e) };
        let slot = high_util::eval_exact(high, *ea, defs, &leaf, w)?;
        let dest = read_ptr(code, slot, size)?;
        if dest == 0 || !code.is_executable(dest) {
            return None;
        }
        writable |= !code.is_read_only(slot, width);
        table.push(slot);
        targets.push(dest);
    }
    let mut uniq = targets.clone();
    uniq.sort_unstable();
    uniq.dedup();
    if uniq.len() < 2 {
        return None;
    }
    Some(TableCall { index, targets, stmt, addr, table: table[0], writable })
}

/// Оператор блока, в котором вычисляется каждый узел `Load` деревьев этого
/// блока (без подстановки переменных: `Load` в источнике `Assign` читается
/// у этого `Assign`).
fn load_sites(high: &HighFunc, block: &HighBlock) -> FxHashMap<ExprId, usize> {
    let mut at = FxHashMap::default();
    for (si, s) in block.stmts.iter().enumerate() {
        let roots: Vec<ExprId> = match s {
            Stmt::Assign { src, .. } => vec![*src],
            Stmt::Store { addr, val, .. } => vec![*addr, *val],
            Stmt::Call { target, args, .. } => {
                let mut v = args.clone();
                if let CallTarget::Indirect(e) = target {
                    v.push(*e);
                }
                v
            }
            Stmt::Branch { cond: Some(c), .. } => vec![*c],
            Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => vec![*v],
            _ => Vec::new(),
        };
        let mut stack = roots;
        let mut seen = FxHashSet::default();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) || seen.len() > high_util::MAX_NODES as usize {
                continue;
            }
            match high.expr(x) {
                ExprKind::Load { addr, .. } => {
                    at.entry(x).or_insert(si);
                    stack.push(*addr);
                }
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                _ => {}
            }
        }
    }
    at
}

/// Может ли запись `s` задеть чтение `load` (класс и ширина): слоты кадра
/// и глобалы — по пересечению диапазонов, неизвестный адрес — всегда, вызов
/// — всегда.
fn clobbers(high: &HighFunc, s: &Stmt, load: ExprId) -> bool {
    let ExprKind::Load { size: lsz, class: lc, .. } = high.expr(load) else {
        return false;
    };
    let overlap =
        |a: i128, asz: u16, b: i128, bsz: u16| a < b + i128::from(bsz) && b < a + i128::from(asz);
    match s {
        Stmt::Call { .. } => true,
        Stmt::Store { size, class, .. } => match (class, lc) {
            (AliasClass::Frame { offset: so }, AliasClass::Frame { offset: lo }) => {
                overlap(i128::from(*so), *size, i128::from(*lo), *lsz)
            }
            (AliasClass::Global { addr: sa }, AliasClass::Global { addr: la }) => {
                overlap(i128::from(*sa), *size, i128::from(*la), *lsz)
            }
            (AliasClass::Frame { .. }, AliasClass::Global { .. })
            | (AliasClass::Global { .. }, AliasClass::Frame { .. }) => false,
            _ => true,
        },
        _ => false,
    }
}

/// Значение `e` (дерево, вычисленное в этом блоке) можно перенести к
/// оператору `to`: каждое его чтение памяти сделано в этом блоке до `to`, и
/// между чтением и `to` нет записи, что его задевает (DEOBF-6). Переменные
/// внутри — SSA-значения, их значение от места не зависит.
fn movable_to(
    high: &HighFunc,
    block: &HighBlock,
    loads: &FxHashMap<ExprId, usize>,
    e: ExprId,
    to: usize,
) -> bool {
    let mut stack = vec![e];
    let mut seen = FxHashSet::default();
    while let Some(x) = stack.pop() {
        if !seen.insert(x) {
            continue;
        }
        if seen.len() > high_util::MAX_NODES as usize {
            return false;
        }
        match high.expr(x) {
            ExprKind::Load { addr, .. } => {
                let Some(&at) = loads.get(&x) else {
                    return false;
                };
                let between = block.stmts.get(at + 1..to).unwrap_or(&[]);
                if at > to || between.iter().any(|s| clobbers(high, s, x)) {
                    return false;
                }
                stack.push(*addr);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    true
}

/// `Load` слота кадра, в который константу записали в этом же блоке до
/// самого чтения, и между записью и чтением ничто его не задело.
fn frame_base_const(
    high: &HighFunc,
    block: &HighBlock,
    loads: &FxHashMap<ExprId, usize>,
    e: ExprId,
) -> Option<u64> {
    let ExprKind::Load { class: AliasClass::Frame { offset }, size, .. } = high.expr(e) else {
        return None;
    };
    if *size != 4 && *size != 8 {
        return None;
    }
    let at = *loads.get(&e)?;
    for s in block.stmts[..at].iter().rev() {
        match s {
            Stmt::Store { class: AliasClass::Frame { offset: o }, val, size: ss, .. }
                if o == offset && *ss == *size =>
            {
                return match high.expr(*val) {
                    ExprKind::Const { value, .. } => Some(*value),
                    _ => None,
                };
            }
            other if clobbers(high, other, e) => return None,
            _ => {}
        }
    }
    None
}

fn masked_slots(high: &HighFunc, index: ExprId, defs: &Defs) -> Option<usize> {
    let p = high_util::peel_value(high, index, defs);
    let ExprKind::Op { code: OpCode::IntAnd, args, .. } = high.expr(p) else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let mask = high_util::const_val(high, args[0], defs)
        .or_else(|| high_util::const_val(high, args[1], defs))?;
    if mask == 0 || mask > 15 || (mask & (mask.wrapping_add(1))) != 0 {
        return None;
    }
    usize::try_from(mask.wrapping_add(1)).ok()
}

fn rewrite(high: &mut HighFunc, bi: usize, job: TableCall) {
    let n = job.targets.len();
    let orig = high.blocks[bi].clone();
    let Stmt::Call { args, ret, addr, target: orig_target } = orig.stmts[job.stmt].clone() else {
        return;
    };
    let prefix: Vec<Stmt> = orig.stmts[..job.stmt].to_vec();
    let mut suffix: Vec<Stmt> = orig.stmts[job.stmt + 1..].to_vec();
    if let (Some(r), Some(Stmt::Assign { dst, src, .. })) = (ret, suffix.first())
        && *dst == r
        && matches!(high.expr(*src), ExprKind::Var(v) if *v == r)
    {
        suffix.remove(0);
    }

    // Сравнение на каждый слот; последнее «иначе» — исходный косвенный вызов.
    let mut next_id = BlockId::after(high.blocks.iter().map(|b| b.id));
    let mut cmp_ids = Vec::new();
    for _ in 1..n {
        cmp_ids.push(next_id);
        next_id = next_id.next();
    }
    let mut arm_ids = Vec::with_capacity(n + 1);
    for _ in 0..=n {
        arm_ids.push(next_id);
        next_id = next_id.next();
    }
    let default_id = arm_ids[n];
    let join_id = next_id;

    let eqs: Vec<ExprId> = (0..n)
        .map(|i| {
            let c = high.intern(ExprKind::Const {
                value: i as u64,
                size: high_util::size_of(high, job.index),
            });
            high.intern(ExprKind::Op {
                code: OpCode::IntEqual,
                args: smallvec![job.index, c],
                size: 1,
            })
        })
        .collect();

    // Начала синтетических блоков — за концом всех блоков функции.
    let mut next_start = high.blocks.iter().map(|b| b.end.max(b.start)).max().unwrap_or(0);
    let mut fresh = || {
        next_start = next_start.saturating_add(1);
        next_start
    };

    let fall0 = cmp_ids.first().copied().unwrap_or(default_id);
    high.blocks[bi].stmts = prefix;
    high.blocks[bi].stmts.push(Stmt::Branch {
        cond: Some(eqs[0]),
        taken: arm_ids[0],
        fall: Some(fall0),
        leave: None,
        addr,
    });
    high.blocks[bi].succs = vec![arm_ids[0], fall0];
    high.blocks[bi].end = addr.saturating_add(1).max(high.blocks[bi].start.saturating_add(1));

    for (ci, &cmp_id) in cmp_ids.iter().enumerate() {
        let i = ci + 1;
        let fall = cmp_ids.get(ci + 1).copied().unwrap_or(default_id);
        let start = fresh();
        high.blocks.push(HighBlock {
            id: cmp_id,
            start,
            end: start,
            succs: vec![arm_ids[i], fall],
            preds: Vec::new(),
            stmts: vec![Stmt::Branch {
                cond: Some(eqs[i]),
                taken: arm_ids[i],
                fall: Some(fall),
                leave: None,
                addr,
            }],
        });
    }

    for (i, &arm_id) in arm_ids.iter().enumerate() {
        let target = match job.targets.get(i) {
            Some(&t) => CallTarget::Direct(t),
            None => orig_target.clone(),
        };
        let mut stmts = vec![Stmt::Call { target, args: args.clone(), ret, addr }];
        if let Some(r) = ret {
            let src = high.intern(ExprKind::Var(r));
            stmts.push(Stmt::Assign { dst: r, src, addr });
        }
        stmts.push(Stmt::Branch { cond: None, taken: join_id, fall: None, leave: None, addr });
        let start = fresh();
        high.blocks.push(HighBlock {
            id: arm_id,
            start,
            end: start,
            succs: vec![join_id],
            preds: Vec::new(),
            stmts,
        });
    }

    let mut join_stmts = suffix;
    let mut join_succs = orig.succs.clone();
    if join_stmts.iter().all(|s| !s.is_terminator())
        && let Some(&s) = orig.succs.first()
    {
        join_stmts.push(Stmt::Branch { cond: None, taken: s, fall: None, leave: None, addr });
        join_succs = vec![s];
    }
    let start = fresh();
    high.blocks.push(HighBlock {
        id: join_id,
        start,
        end: orig.end.max(start.saturating_add(1)),
        succs: join_succs,
        preds: Vec::new(),
        stmts: join_stmts,
    });
}

fn read_ptr(code: &dyn CodeSource, slot: u64, size: u16) -> Option<u64> {
    match *code.bytes_at(slot, usize::from(size))? {
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}
