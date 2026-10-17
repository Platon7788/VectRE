//! VM корпуса (спек G §8): конкретная интерпретация байткода `trap_vm`.
//!
//! Диспетчер `switch (code[pc++])` с шестью хендлерами. Байткод в образе:
//! `PUSH 2, ADD, PUSH 3, MUL, RET` над стеком `[x]`. Нет байткода в
//! страницах — диспетчер остаётся, без `recovered`. Не копировать remu
//! `Engine`. Не коммерческий VMProtect.
//!
//! Опкод → хендлер берётся только из таблицы переходов диспетчера, чей
//! индекс — байт самого байткода (DEOBF-3): раньше без таблицы опкоды
//! раздавались хендлерам по порядку адресов. Нет таблицы — функция не
//! переписывается, подозрение названо диагностикой. Выражение результата
//! больше [`MAX_EXPR_NODES`] узлов (DAG `dup; mul` раздувается вдвое на шаг)
//! — тоже отказ, а не экспонента.
//!
//! **Машина ли это (H1c).** Байт из образа, индексирующий таблицу
//! переходов, — ещё не байткод: двухуровневый `switch` MSVC (таблица
//! индексов в образе, lua `lua_rawlen`, `luaK_goiftrue`, `basicgetobjname`)
//! читает такой же байт, но по самому значению `switch` и без цикла.
//! Машиной функция называется (и «suspected» тоже) только при двух уликах:
//! хендлер возвращается в диспетчер, и байт читается по счётчику —
//! локальному слоту или регистру, которому функция присваивает его же плюс
//! малую константу (`code[pc++]`). Интерпретатор lua (`luaV_execute`) сюда
//! не доходит: его инструкции читаются через указатель из кучи, база
//! байткода — не адрес образа.
//!
//! RV-H: перепись делается на копии и принимается целиком или не
//! применяется (находка 9); параметр 0 не выдумывается (находка 36); пролог
//! и эпилог остаются, выбрасывается только машина, а вызов или запись в
//! глобал внутри неё — отказ (находка 10, [`rewrite`],
//! [`crate::validate::lost_effects`]).

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{
    CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, Meter};
use vect_ir::{BlockId, ImageHashMap, OpCode, SsaFunc};

use crate::high_util::{self, Defs, Peel, Work};
use crate::validate::{self, Check, Cmp, Verdict};

/// Шесть `case` корпуса; больше — не цель G.
const MAX_OPS: usize = 6;
const MAX_STEPS: usize = 64;
/// Узлов в выражении результата, считая общие поддеревья столько раз, сколько
/// их напечатают.
const MAX_EXPR_NODES: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Push,
    Add,
    Mul,
    Sub,
    Dup,
    Ret,
}

/// Пробить диспетчер VM. [`Meter::tick`] — один проход; [`Meter::spend_ops`]
/// — шаги интерпретатора и блоки.
/// `check` — разрядность образа: перепись сверяется исполнением
/// ([`crate::validate`]), как у [`crate::unflatten`].
pub(crate) fn apply(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    check: Option<Check>,
    meter: &mut Meter,
) -> Result<Vec<Diagnostic>, Exhausted> {
    meter.tick()?;
    let Some(code) = code else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    let defs = Defs::new(high);
    let mut w = Work::default();
    let found = detect(high, &defs, ssa, code, &mut w);
    w.settle(meter)?;
    let plan = match found {
        Detect::None => {
            spend_blocks(high, meter)?;
            return Ok(Vec::new());
        }
        Detect::Suspected { addr, why } => {
            spend_blocks(high, meter)?;
            return Ok(vec![Diagnostic {
                kind: DiagnosticKind::VmDispatcher,
                addr,
                message: format!("vm dispatcher suspected, not rewritten: {why}"),
            }]);
        }
        Detect::Plan(plan) => plan,
    };
    // Перепись — на копии (RV-H, находки 9 и 36): `interpret` заводит узлы,
    // отказ или исчерпание бюджета на любом шаге оставляют `high` исходным;
    // `high` меняется только принятой переписью.
    let mut after = high.clone();
    meter.spend_ops(crate::unflatten::clone_cost(high))?;
    let Some((expr, ret_op)) = interpret(&mut after, code, &plan, meter)? else {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    };
    // Jump table that is not a VM (lua `getunopr`): interpret may yield
    // widened a0. Rewriting that to `return a0` lies to C and 2′.
    if is_identity_param0(&after, expr) || tree_size(&after, expr) > MAX_EXPR_NODES {
        spend_blocks(high, meter)?;
        return Ok(Vec::new());
    }
    let addr = plan.addr;
    let suspected = |why: String| {
        vec![Diagnostic {
            kind: DiagnosticKind::VmDispatcher,
            addr,
            message: format!("vm dispatcher {}, not rewritten: {why}", crate::SUSPECTED),
        }]
    };
    let exits = match rewrite(&mut after, expr, &plan, ret_op, ssa.end) {
        Ok(exits) => exits,
        Err(why) => {
            spend_blocks(high, meter)?;
            return Ok(suspected(why.to_owned()));
        }
    };
    spend_blocks(high, meter)?;
    if let Some(why) = validate::lost_effects(high, &after) {
        return Ok(suspected(why));
    }
    let mut how = None;
    if let Some(chk) = check {
        let verdict = verify(high, &after, ssa, chk, code, &plan, &exits, meter)?;
        if let Verdict::Disagrees(at) = &verdict {
            return Ok(suspected(format!("the rewrite disagrees with the original {at}")));
        }
        how = Some(verdict.how());
    }
    *high = after;
    Ok(vec![Diagnostic {
        kind: DiagnosticKind::VmDispatcher,
        addr,
        message: match how {
            Some(how) => format!("vm dispatcher recovered ({how})"),
            None => format!("vm dispatcher recovered ({})", crate::UNCHECKED),
        },
    }])
}

/// Сверка переписи VM (DEOBF-3): выборка по всей функции, затем перебор
/// всех шагов байткода. Состояние диспетчера VM — место в байткоде; байткод
/// из доказательства, ветвлений в нём нет, так что шаги, которые пройдёт
/// диспетчер, известны все. Для шага `k` (кроме последнего `Ret` — его
/// покрывает сама перепись в выборке) байткод пробы — настоящий до конца
/// шага `k` и `Ret` за ним: исходный High исполняет его своими хендлерами,
/// переписанный — выражение, которое [`interpret`] строит по тем же
/// байтам. Совпасть обязана вершина стека после каждого шага, а не только
/// итог: ошибка хендлера, которую поздний шаг случайно гасит, тоже видна.
#[allow(clippy::too_many_arguments)]
fn verify(
    before: &HighFunc,
    after: &HighFunc,
    ssa: &SsaFunc,
    chk: Check,
    code: &dyn CodeSource,
    plan: &Plan,
    exits: &[u64],
    meter: &mut Meter,
) -> Result<Verdict, Exhausted> {
    let image = validate::image_of(code, &plan.proof);
    if !validate::sampled(before, after, ssa, chk, &image, exits, meter)? {
        return Ok(Verdict::Disagrees("on sample inputs".to_owned()));
    }
    let Some(steps) = trace(code, plan) else {
        return Ok(Verdict::Sampled("the bytecode cannot be traced".to_owned()));
    };
    let n = steps.len();
    if n > validate::MAX_STATES {
        return Ok(Verdict::Sampled(format!(
            "{n} bytecode steps, over the budget of {}",
            validate::MAX_STATES
        )));
    }
    let ret_op = plan.ops.iter().filter(|(_, k)| **k == Kind::Ret).map(|(op, _)| *op).min();
    let Some(ret_op) = ret_op.and_then(|op| u8::try_from(op).ok()) else {
        return Ok(Verdict::Sampled("no ret opcode to end a probe".to_owned()));
    };
    for (k, &(end, kind)) in steps.iter().enumerate() {
        if kind == Kind::Ret {
            continue;
        }
        let Some(prefix) = code.bytes_at(plan.base, end as usize) else {
            return Ok(Verdict::Sampled(format!("bytecode step {k} cannot be read")));
        };
        let mut bytes = prefix.to_vec();
        bytes.push(ret_op);
        let patched = Patched { inner: code, base: plan.base, bytes };
        let image_k = validate::image_of(&patched, &plan.proof);
        meter.spend_ops(crate::unflatten::clone_cost(before))?;
        let mut probe = before.clone();
        let Some((expr, op)) = interpret(&mut probe, &patched, plan, meter)? else {
            return Ok(Verdict::Sampled(format!("bytecode step {k} cannot be interpreted")));
        };
        let Ok(exits_k) = rewrite(&mut probe, expr, plan, op, ssa.end) else {
            return Ok(Verdict::Sampled(format!("bytecode step {k} cannot be rewritten")));
        };
        match validate::probe(before, &probe, ssa, chk, &image_k, &exits_k, &[], meter)? {
            Cmp::Same => {}
            Cmp::Differ => {
                return Ok(Verdict::Disagrees(format!("after bytecode step {k}")));
            }
            Cmp::BothFail => {
                return Ok(Verdict::Sampled(format!(
                    "the probe after bytecode step {k} does not run on either side"
                )));
            }
        }
    }
    Ok(Verdict::Checked { n, of: "bytecode steps" })
}

/// Шаги байткода от начала до первого `Ret`: где кончается каждый (pc
/// после него) и что он. `None` — байт не читается, опкод не разобран или
/// `Ret` нет за [`MAX_STEPS`] шагов (тогда и [`interpret`] отказал бы).
fn trace(code: &dyn CodeSource, plan: &Plan) -> Option<Vec<(u64, Kind)>> {
    let mut pc = 0u64;
    let mut out = Vec::new();
    for _ in 0..MAX_STEPS {
        let op = read_u8(code, plan.base.saturating_add(pc))?;
        pc += 1;
        let kind = *plan.ops.get(&u64::from(op))?;
        if kind == Kind::Push {
            read_u8(code, plan.base.saturating_add(pc))?;
            pc += 1;
        }
        out.push((pc, kind));
        if kind == Kind::Ret {
            return Some(out);
        }
    }
    None
}

/// Образ, в котором байткод с `base` заменён байтами пробы; дальше и
/// вне — прежний образ.
struct Patched<'a> {
    inner: &'a dyn CodeSource,
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Patched<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let end = self.base.saturating_add(self.bytes.len() as u64);
        let last = addr.saturating_add(len as u64);
        if addr >= self.base && last <= end {
            let off = (addr - self.base) as usize;
            return Some(std::borrow::Cow::Borrowed(&self.bytes[off..off + len]));
        }
        if last <= self.base || addr >= end {
            return self.inner.bytes_at(addr, len);
        }
        None
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.inner.is_executable(addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        self.inner.is_read_only(addr, len)
    }

    fn module_of(&self, addr: u64) -> Option<u64> {
        self.inner.module_of(addr)
    }
}

struct Plan {
    addr: u64,
    base: u64,
    // fx-ok: опкод — индекс таблицы диспетчера, 0..число случаев.
    ops: FxHashMap<u64, Kind>,
    /// Опкод → хендлер (блок) по таблице.
    // fx-ok: опкод — индекс таблицы, как у `ops`.
    handlers: FxHashMap<u64, BlockId>,
    /// Блок диспетчера (`JumpInd` по таблице опкодов).
    disp: BlockId,
    /// Байты образа, на которых стоит доказательство: байткод (не дальше
    /// [`MAX_STEPS`] шагов по два байта) и таблица опкодов.
    proof: Vec<crate::validate::Range>,
}

enum Detect {
    None,
    /// Байткод и диспетчер есть, соответствие не доказано — почему.
    Suspected {
        addr: u64,
        why: &'static str,
    },
    Plan(Plan),
}

/// Размер дерева с кратностью общих поддеревьев (как его напечатают),
/// с насыщением.
fn tree_size(high: &HighFunc, root: ExprId) -> u64 {
    let mut memo: FxHashMap<ExprId, u64> = FxHashMap::default();
    let mut stack = vec![(root, false)];
    while let Some((e, done)) = stack.pop() {
        if memo.contains_key(&e) {
            continue;
        }
        let kids: Vec<ExprId> = match high.expr(e) {
            ExprKind::Op { args, .. } => args.iter().copied().collect(),
            ExprKind::Load { addr, .. } => vec![*addr],
            _ => Vec::new(),
        };
        if done || kids.is_empty() {
            let n = kids.iter().fold(1u64, |acc, k| acc.saturating_add(memo[k]));
            memo.insert(e, n);
        } else {
            stack.push((e, true));
            stack.extend(kids.into_iter().map(|k| (k, false)));
        }
    }
    memo[&root]
}

fn spend_blocks(high: &HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    let n = u64::try_from(high.blocks.len()).unwrap_or(u64::MAX);
    meter.spend_ops(n)
}

fn detect(
    high: &HighFunc,
    defs: &Defs,
    ssa: &SsaFunc,
    code: &dyn CodeSource,
    w: &mut Work,
) -> Detect {
    let Some(disp_i) = crate::unflatten::dispatcher_index(high, ssa) else {
        return Detect::None;
    };
    let addr = high.blocks[disp_i].start;
    let mut cases = high.blocks[disp_i].succs.clone();
    cases.sort_by_key(|&id| high_util::block(high, defs, id).map_or(u64::MAX, |b| b.start));
    cases.dedup();
    if cases.len() < 3 || cases.len() > MAX_OPS {
        return Detect::None;
    }
    let Some(base) = find_bytecode_base(high, defs, w) else {
        return Detect::None;
    };
    if code.bytes_at(base, 1).is_none() {
        return Detect::None;
    }
    // Улики машины (H1c): хендлер возвращается в диспетчер, а индекс
    // таблицы — байт байткода по счётчику. Двухуровневая таблица MSVC
    // (lua `lua_rawlen`, `basicgetobjname`) тоже читает байт из образа
    // (таблицу индексов), но по самому значению `switch`, и цикла нет.
    let disp = high.blocks[disp_i].id;
    if !loops_back(high, defs, &cases, disp) || !counted_dispatch(high, defs, disp_i, base, w) {
        return Detect::None;
    }
    let (by_op, table) = match opcode_map(high, defs, &cases, disp_i, base, code, w) {
        Ok(found) => found,
        Err(why) => return Detect::Suspected { addr, why },
    };
    if by_op.len() < 3 {
        return Detect::None;
    }
    let mut ops = FxHashMap::default();
    // fx-ok: опкоды — индексы таблицы (`opcode_map`).
    let handlers: FxHashMap<u64, BlockId> = by_op.iter().map(|(&op, &id)| (op, id)).collect();
    let mut by_op: Vec<(u64, BlockId)> = by_op.into_iter().collect();
    by_op.sort_unstable_by_key(|(op, _)| *op);
    for (op, id) in by_op {
        let Some(kind) = classify(high, defs, id, w) else {
            continue;
        };
        ops.insert(op, kind);
    }
    if !ops.values().any(|k| *k == Kind::Push) || !ops.values().any(|k| *k == Kind::Ret) {
        return Detect::None;
    }
    let mut proof = vec![(base, 2 * MAX_STEPS as u64)];
    proof.extend(table);
    let plan = Plan { addr, base, ops, handlers, disp, proof };
    // Байткод — тоже доказательство: в записываемой памяти программа могла
    // его переписать до исполнения (RV-H, находка 4).
    match trace(code, &plan) {
        Some(steps) => {
            let end = steps.last().map_or(0, |&(pc, _)| pc);
            if !code.is_read_only(base, end) {
                return Detect::Suspected { addr, why: "the bytecode is in writable memory" };
            }
        }
        None => return Detect::Suspected { addr, why: "the bytecode cannot be traced" },
    }
    Detect::Plan(plan)
}

/// Наибольший шаг счётчика байткода за одну запись (`pc += k`): опкод и
/// операнды одной инструкции.
const MAX_PC_STEP: i64 = 16;

/// Хоть один хендлер возвращается в диспетчер: диспетчер стоит в цикле.
fn loops_back(high: &HighFunc, defs: &Defs, cases: &[BlockId], disp: BlockId) -> bool {
    let mut seen: FxHashSet<BlockId> = FxHashSet::default();
    let mut stack: Vec<BlockId> = cases.to_vec();
    while let Some(b) = stack.pop() {
        if b == disp {
            return true;
        }
        if !seen.insert(b) {
            continue;
        }
        if let Some(blk) = high_util::block(high, defs, b) {
            stack.extend_from_slice(&blk.succs);
        }
    }
    false
}

/// Индекс таблицы диспетчера — байт `Load1(base + pc)`, где `pc` —
/// счётчик ([`is_counter`]), в том числе через временные слоты `/Od`.
fn counted_dispatch(high: &HighFunc, defs: &Defs, disp_i: usize, base: u64, w: &mut Work) -> bool {
    let Some(Stmt::JumpInd { target: v, .. }) = high.blocks[disp_i].stmts.last() else {
        return false;
    };
    let Some((load_addr, _)) = jump_load(high, defs, *v) else {
        return false;
    };
    let (_, terms) = high_util::linear(high, load_addr, defs, w, Peel::Whole, &|_| None);
    let [(index, 4)] = terms.as_slice() else {
        return false;
    };
    high_util::through_slot_copies(high, defs, *index, &mut |e| {
        let e = high_util::peel(high, e, defs, Peel::Low);
        let ExprKind::Load { addr, size: 1, .. } = high.expr(e) else {
            return false;
        };
        let (c, terms) = high_util::linear(high, *addr, defs, w, Peel::Low, &|_| None);
        c == base && matches!(terms.as_slice(), [(t, 1)] if is_counter(high, defs, *t, w))
    })
}

/// `t` — счётчик байткода: локальный слот кадра или регистр, которому
/// функция присваивает его же плюс `0 < k ≤` [`MAX_PC_STEP`] (`pc++`; у φ —
/// аргумент с ребра). Параметр и память за указателем — не счётчик.
fn is_counter(high: &HighFunc, defs: &Defs, t: ExprId, w: &mut Work) -> bool {
    fn steps(
        high: &HighFunc,
        defs: &Defs,
        src: ExprId,
        w: &mut Work,
        same: &dyn Fn(ExprId) -> bool,
    ) -> bool {
        let (k, terms) = high_util::linear(high, src, defs, w, Peel::Low, &|_| None);
        (1..=MAX_PC_STEP).contains(&(k as i64)) && matches!(terms.as_slice(), [(u, 1)] if same(*u))
    }
    if let Some(off) = high_util::frame_slot_of(high, defs, t) {
        let same = |u: ExprId| high_util::frame_slot_of(high, defs, u) == Some(off);
        return high_util::slot_writes(high, off)
            .into_iter()
            .any(|v| steps(high, defs, v, w, &same));
    }
    let ExprKind::Var(v) = *high.expr(high_util::peel(high, t, defs, Peel::Low)) else {
        return false;
    };
    if matches!(high.vars.get(v.index()).map(|x| x.origin), Some(VarOrigin::Param { .. }) | None) {
        return false;
    }
    let same = |u: ExprId| matches!(high.expr(high_util::peel(high, u, defs, Peel::Low)), ExprKind::Var(x) if *x == v);
    let phi_step = high
        .phi_args
        .iter()
        .filter(|(p, _, _)| *p == v)
        .any(|&(_, _, a)| defs.def(a).is_some_and(|d| steps(high, defs, d.src, w, &same)));
    phi_step
        || high.blocks.iter().flat_map(|b| &b.stmts).any(|s| match s {
            Stmt::Assign { dst, src, .. } if *dst == v => steps(high, defs, *src, w, &same),
            _ => false,
        })
}

/// Прогнать байткод: выражение вершины стека на `Ret` и опкод этого `Ret`.
/// Начальный стек — `[a0]`; у функции без параметра 0 его нет, и
/// выдумывать `a0` нельзя (RV-H, находка 36) — отказ.
fn interpret(
    high: &mut HighFunc,
    code: &dyn CodeSource,
    plan: &Plan,
    meter: &mut Meter,
) -> Result<Option<(ExprId, u64)>, Exhausted> {
    // Переменной параметра 0 может не быть (x86: параметр читается из кадра
    // `[ebp + 8]`), но сигнатура знает, где он лежит, — тогда заводится
    // переменная этого параметра. Нет параметра 0 и в сигнатуре — отказ.
    let param = match param0(high) {
        Some(p) => p,
        None if high.params.iter().any(|(i, _)| *i == 0) => high.intern_var(
            "a0".to_owned(),
            TypeHint::Unknown { size: 4 },
            VarOrigin::Param { index: 0 },
        ),
        None => return Ok(None),
    };
    let mut x = high.intern(ExprKind::Var(param));
    if expr_size(high, x) > 4 {
        let z = high.intern(ExprKind::Const { value: 0, size: 1 });
        x = high.intern(ExprKind::Op { code: OpCode::SubPiece, args: smallvec![x, z], size: 4 });
    } else if expr_size(high, x) < 4 {
        x = high.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![x], size: 4 });
    }
    let mut stack = vec![x];
    let mut pc = 0u64;
    for _ in 0..MAX_STEPS {
        meter.spend_ops(1)?;
        let Some(op) = read_u8(code, plan.base.saturating_add(pc)) else {
            return Ok(None);
        };
        pc = pc.saturating_add(1);
        let Some(kind) = plan.ops.get(&(op as u64)).copied() else {
            return Ok(None);
        };
        match kind {
            Kind::Push => {
                let Some(imm) = read_u8(code, plan.base.saturating_add(pc)) else {
                    return Ok(None);
                };
                pc = pc.saturating_add(1);
                let c = high.intern(ExprKind::Const { value: u64::from(imm), size: 4 });
                stack.push(c);
            }
            Kind::Add | Kind::Mul | Kind::Sub => {
                let Some(b) = stack.pop() else {
                    return Ok(None);
                };
                let Some(a) = stack.pop() else {
                    return Ok(None);
                };
                let code = match kind {
                    Kind::Add => OpCode::IntAdd,
                    Kind::Mul => OpCode::IntMult,
                    _ => OpCode::IntSub,
                };
                stack.push(high.intern(ExprKind::Op { code, args: smallvec![a, b], size: 4 }));
            }
            Kind::Dup => {
                let Some(&top) = stack.last() else {
                    return Ok(None);
                };
                stack.push(top);
            }
            Kind::Ret => return Ok(stack.last().map(|&e| (e, u64::from(op)))),
        }
    }
    Ok(None)
}

/// Переписать VM в прямой поток, не теряя ничего вне машины (RV-H,
/// находка 10). Вход остаётся — пролог с его записями и вызовами; его
/// переход в машину ведёт в новый блок, в котором по порядку: операторы
/// пути от входа в машину до диспетчера (заголовок цикла, выборка опкода —
/// они определяют переменные, которые читают хендлер `Ret` и эпилог),
/// операторы хендлера `Ret` этого байткода, запись результата `expr` в
/// регистр возврата и переход хендлера `Ret` — в эпилог (или его `return`).
/// Эпилог остаётся как был: вызов проверки кадра и прочее исполняются.
/// Машина (диспетчер и хендлеры) становится недостижимой.
///
/// Возвращает точки сверки: начало эпилога (там регистр возврата — ещё
/// результат VM) и `end` — конец функции.
fn rewrite(
    high: &mut HighFunc,
    expr: ExprId,
    plan: &Plan,
    ret_op: u64,
    end: u64,
) -> Result<Vec<u64>, &'static str> {
    let entry = high.entry.ok_or("no entry block")?;
    let ret_block = *plan.handlers.get(&ret_op).ok_or("no handler for the ret opcode")?;
    let pi = high.blocks.iter().position(|b| b.id == entry).ok_or("no entry block")?;
    let [into] = high.blocks[pi].succs.as_slice() else {
        return Err("the entry block does not enter the machine unconditionally");
    };
    if !matches!(
        high.blocks[pi].stmts.iter().rev().find(|s| s.is_terminator()),
        None | Some(Stmt::Branch { cond: None, leave: None, .. })
    ) {
        return Err("the entry block does not enter the machine unconditionally");
    }
    let handlers: FxHashSet<BlockId> = plan.handlers.values().copied().collect();
    let path = path_to(high, *into, plan.disp, &handlers)
        .ok_or("no path from the entry into the dispatcher")?;
    let ret = high.block(ret_block).ok_or("no ret handler block")?.clone();
    let mut stmts: Vec<Stmt> = Vec::new();
    for id in path.iter().chain(std::iter::once(&ret_block)) {
        let b = high.block(*id).ok_or("missing block")?;
        stmts.extend(b.stmts.iter().filter(|s| !s.is_terminator()).cloned());
    }
    // Регистр возврата: переменная, которую пишет хендлер `Ret`, иначе любая
    // переменная регистра 0, иначе новая.
    let ret_var = ret
        .stmts
        .iter()
        .rev()
        .find_map(|s| match s {
            Stmt::Assign { dst, .. }
                if matches!(
                    high.vars.get(dst.index()).map(|v| v.origin),
                    Some(VarOrigin::LiveOut { slot: 0 })
                ) =>
            {
                Some(*dst)
            }
            _ => None,
        })
        .or_else(|| live_out0(high))
        .unwrap_or_else(|| {
            let size = expr_size(high, expr);
            high.intern_var(
                "ret".to_owned(),
                TypeHint::Unknown { size },
                VarOrigin::LiveOut { slot: 0 },
            )
        });
    let src = widen_to(high, expr, var_size(high, ret_var));
    stmts.push(Stmt::Assign { dst: ret_var, src, addr: ret.start });
    let (tail, succs, exits) = match ret.stmts.iter().rev().find(|s| s.is_terminator()) {
        Some(t @ Stmt::Branch { cond: None, taken, leave: None, .. }) => {
            let epilogue = high.block(*taken).ok_or("no epilogue block")?.start;
            let exits = if epilogue == end { vec![end] } else { vec![epilogue, end] };
            (t.clone(), vec![*taken], exits)
        }
        Some(t @ Stmt::Return { .. }) => (t.clone(), Vec::new(), vec![end]),
        None => match ret.succs.as_slice() {
            [next] => {
                let epilogue = high.block(*next).ok_or("no epilogue block")?.start;
                let exits = if epilogue == end { vec![end] } else { vec![epilogue, end] };
                let t = Stmt::Branch {
                    cond: None,
                    taken: *next,
                    fall: None,
                    leave: None,
                    addr: ret.end,
                };
                (t, vec![*next], exits)
            }
            _ => return Err("the ret handler does not end in a plain exit"),
        },
        Some(_) => return Err("the ret handler does not end in a plain exit"),
    };
    stmts.push(tail);
    let id = BlockId::after(high.blocks.iter().map(|b| b.id));
    let start = high.blocks.iter().map(|b| b.end.max(b.start)).max().unwrap_or(0).saturating_add(1);
    high.blocks.push(HighBlock { id, start, end: start, succs, preds: Vec::new(), stmts });
    let at = high.blocks[pi].stmts.last().map_or(high.blocks[pi].start, stmt_addr);
    let goto = Stmt::Branch { cond: None, taken: id, fall: None, leave: None, addr: at };
    match high.blocks[pi].stmts.iter().rposition(Stmt::is_terminator) {
        Some(i) => high.blocks[pi].stmts[i] = goto,
        None => high.blocks[pi].stmts.push(goto),
    }
    high.blocks[pi].succs = vec![id];
    let live = high_util::reachable(high);
    for b in &mut high.blocks {
        if !live.contains(&b.id) {
            b.stmts.clear();
            b.succs.clear();
        }
    }
    high_util::rebuild_preds(high);
    high.keep_reachable_vars();
    Ok(exits)
}

/// Кратчайший путь (по блокам) от `from` до `to`, не заходя в хендлеры.
fn path_to(
    high: &HighFunc,
    from: BlockId,
    to: BlockId,
    handlers: &FxHashSet<BlockId>,
) -> Option<Vec<BlockId>> {
    let mut parent: FxHashMap<BlockId, BlockId> = FxHashMap::default();
    let mut queue = std::collections::VecDeque::from([from]);
    let mut seen: FxHashSet<BlockId> = FxHashSet::from_iter([from]);
    while let Some(cur) = queue.pop_front() {
        if cur == to {
            let mut path = vec![cur];
            let mut at = cur;
            while let Some(&p) = parent.get(&at) {
                path.push(p);
                at = p;
            }
            path.reverse();
            return Some(path);
        }
        for &n in &high.block(cur)?.succs {
            if !handlers.contains(&n) && seen.insert(n) {
                parent.insert(n, cur);
                queue.push_back(n);
            }
        }
    }
    None
}

fn stmt_addr(s: &Stmt) -> u64 {
    match s {
        Stmt::Assign { addr, .. }
        | Stmt::Call { addr, .. }
        | Stmt::Branch { addr, .. }
        | Stmt::Return { addr, .. }
        | Stmt::JumpInd { addr, .. } => *addr,
        Stmt::Store { addr_insn, .. } => *addr_insn,
    }
}

fn classify(high: &HighFunc, defs: &Defs, id: BlockId, w: &mut Work) -> Option<Kind> {
    let b = high_util::block(high, defs, id)?;
    let mut byte_load = false;
    let mut add = false;
    let mut mul = false;
    let mut sub = false;
    let mut stack_copy = false;
    for s in &b.stmts {
        match s {
            Stmt::Store { addr, val, size, .. } if *size == 4 || *size == 8 => {
                if has_byte_load(high, *val, defs, w) {
                    byte_load = true;
                }
                if has_scaled(high, *addr, defs, w) && is_stack_value(high, *val, defs, w) {
                    stack_copy = true;
                }
                match stack_binop(high, *val, defs, w) {
                    Some(OpCode::IntAdd) => add = true,
                    Some(OpCode::IntMult) => mul = true,
                    Some(OpCode::IntSub) => sub = true,
                    _ => {}
                }
            }
            Stmt::Assign { src, .. } => {
                if has_byte_load(high, *src, defs, w) {
                    byte_load = true;
                }
                match stack_binop(high, *src, defs, w) {
                    Some(OpCode::IntAdd) => add = true,
                    Some(OpCode::IntMult) => mul = true,
                    Some(OpCode::IntSub) => sub = true,
                    _ => {}
                }
            }
            Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. }
                if has_byte_load(high, *v, defs, w) =>
            {
                byte_load = true;
            }
            _ => {}
        }
    }
    if byte_load {
        return Some(Kind::Push);
    }
    if mul {
        return Some(Kind::Mul);
    }
    if add {
        return Some(Kind::Add);
    }
    if sub {
        return Some(Kind::Sub);
    }
    if goes_to_ret(high, defs, id) {
        return Some(Kind::Ret);
    }
    if stack_copy {
        return Some(Kind::Dup);
    }
    None
}

fn goes_to_ret(high: &HighFunc, defs: &Defs, id: BlockId) -> bool {
    let Some(b) = high_util::block(high, defs, id) else {
        return false;
    };
    match b.stmts.last() {
        Some(Stmt::Return { .. } | Stmt::JumpInd { .. }) => true,
        Some(Stmt::Branch { cond: None, taken, leave: None, .. }) => matches!(
            high_util::block(high, defs, *taken).and_then(|n| n.stmts.last()),
            Some(Stmt::Return { .. } | Stmt::JumpInd { .. })
        ),
        _ => false,
    }
}

fn find_bytecode_base(high: &HighFunc, defs: &Defs, w: &mut Work) -> Option<u64> {
    let mut roots = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { src, .. } => roots.push(*src),
                Stmt::Store { addr, val, .. } => {
                    roots.push(*addr);
                    roots.push(*val);
                }
                Stmt::Call { args, target, .. } => {
                    roots.extend(args.iter().copied());
                    if let CallTarget::Indirect(e) = target {
                        roots.push(*e);
                    }
                }
                Stmt::Branch { cond: Some(c), .. } => roots.push(*c),
                Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
                    roots.push(*v)
                }
                _ => {}
            }
        }
    }
    let mut found = None;
    let mut stack = roots;
    let mut seen = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e.index()) {
            continue;
        }
        w.add(1);
        if let Some(c) = byte_base(high, e, defs, w) {
            match found {
                None => found = Some(c),
                Some(old) if old != c => return None,
                _ => {}
            }
        }
        match high.expr(e) {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    found
}

fn byte_base(high: &HighFunc, e: ExprId, defs: &Defs, w: &mut Work) -> Option<u64> {
    let e = high_util::peel(high, e, defs, Peel::Low);
    let ExprKind::Load { addr, size: 1, .. } = high.expr(e) else {
        return None;
    };
    let (c, terms) = high_util::linear(high, *addr, defs, w, Peel::Low, &|_| None);
    (c >= 0x10000 && terms.iter().any(|(_, s)| *s == 1 || *s == -1)).then_some(c)
}

fn has_byte_load(high: &HighFunc, e: ExprId, defs: &Defs, w: &mut Work) -> bool {
    let mut stack = vec![e];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.index()) || seen.len() > high_util::MAX_NODES as usize {
            continue;
        }
        w.add(1);
        if byte_base(high, cur, defs, w).is_some() {
            return true;
        }
        match high.expr(high_util::peel(high, cur, defs, Peel::Low)) {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    false
}

fn stack_binop(high: &HighFunc, e: ExprId, defs: &Defs, w: &mut Work) -> Option<OpCode> {
    let mut stack = vec![e];
    let mut seen = FxHashSet::default();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.index()) || seen.len() > high_util::MAX_NODES as usize {
            continue;
        }
        w.add(1);
        let cur = high_util::peel(high, cur, defs, Peel::Low);
        match high.expr(cur) {
            ExprKind::Op {
                code: code @ (OpCode::IntAdd | OpCode::IntMult | OpCode::IntSub),
                args,
                ..
            } if args.len() == 2
                && is_stack_value(high, args[0], defs, w)
                && is_stack_value(high, args[1], defs, w) =>
            {
                return Some(*code);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            _ => {}
        }
    }
    None
}

fn is_stack_value(high: &HighFunc, e: ExprId, defs: &Defs, w: &mut Work) -> bool {
    let mut e = e;
    for _ in 0..high_util::MAX_DEPTH {
        e = match high.expr(high_util::peel(high, e, defs, Peel::Low)) {
            ExprKind::Load { size, addr, .. } if *size == 4 || *size == 8 => {
                return has_scaled(high, *addr, defs, w);
            }
            ExprKind::Op {
                code: OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
                args,
                ..
            } if !args.is_empty() => args[0],
            ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => args[1],
            _ => return false,
        };
    }
    false
}

fn has_scaled(high: &HighFunc, addr: ExprId, defs: &Defs, w: &mut Work) -> bool {
    let (_, terms) = high_util::linear(high, addr, defs, w, Peel::Low, &|_| None);
    terms.iter().any(|(_, s)| s.abs() == 4)
}

/// Опкод → хендлер по таблице диспетчера: индекс таблицы — байт, прочитанный
/// из байткода `base` (выборка `code[pc]`), а не что угодно. Адрес записи
/// опкода `i` считается точно ([`high_util::eval_exact`]) с индексом `i`, и
/// запись обязана лежать в неизменяемой памяти. Второе — диапазоны
/// прочитанных записей (байты доказательства).
#[allow(clippy::too_many_arguments)]
fn opcode_map(
    high: &HighFunc,
    defs: &Defs,
    cases: &[BlockId],
    disp_i: usize,
    base: u64,
    code: &dyn CodeSource,
    w: &mut Work,
    // fx-ok: ключ — индекс таблицы опкодов, 0..число случаев.
) -> Result<(FxHashMap<u64, BlockId>, Vec<crate::validate::Range>), &'static str> {
    const NOT_PROVEN: &str = "opcode table not proven";
    let disp = &high.blocks[disp_i];
    let Some(Stmt::JumpInd { target: v, .. }) = disp.stmts.last() else {
        return Err(NOT_PROVEN);
    };
    let (load_addr, rva_base) = jump_load(high, defs, *v).ok_or(NOT_PROVEN)?;
    let (_, terms) = high_util::linear(high, load_addr, defs, w, Peel::Whole, &|_| None);
    let [(index, 4)] = terms.as_slice() else {
        return Err(NOT_PROVEN);
    };
    let index = *index;
    // Индекс — выбранный байт `code[pc]`, в том числе через временные слоты
    // `/Od` (`mov [tmp],eax; ... movsxd rax,[tmp]`).
    let fetch = high_util::through_slot_copies(high, defs, index, &mut |e| {
        byte_base(high, e, defs, w) == Some(base)
    });
    if !fetch {
        return Err(NOT_PROVEN);
    }
    let by_start: ImageHashMap<u64, BlockId> =
        high.blocks.iter().map(|b| (b.start, b.id)).collect();
    let case_set: FxHashSet<BlockId> = cases.iter().copied().collect();
    let mut map = FxHashMap::default();
    let mut proof = Vec::with_capacity(cases.len());
    for i in 0..cases.len() as u64 {
        let leaf = |e: ExprId| (e == index).then_some(i);
        let slot = high_util::eval_exact(high, load_addr, defs, &leaf, w).ok_or(NOT_PROVEN)?;
        let raw = read_u32(code, slot).ok_or(NOT_PROVEN)?;
        if !code.is_read_only(slot, 4) {
            return Err("opcode table is in writable memory");
        }
        let dest = match rva_base {
            Some(base) => base.wrapping_add(u64::from(raw)),
            None => u64::from(raw),
        };
        let id = *by_start.get(&dest).ok_or(NOT_PROVEN)?;
        if !case_set.contains(&id) {
            return Err(NOT_PROVEN);
        }
        map.insert(i, id);
        proof.push((slot, 4));
    }
    Ok((map, proof))
}

/// Цель перехода диспетчера — чтение таблицы (`zext` его) или `база + чтение`
/// (RVA-таблица x64). [`Peel::Whole`]: `Piece` со старшей половиной — не
/// чтение таблицы.
fn jump_load(high: &HighFunc, defs: &Defs, val: ExprId) -> Option<(ExprId, Option<u64>)> {
    let v = high_util::peel_value(high, val, defs);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(v) {
        return Some((*addr, None));
    }
    let ExprKind::Op { code: OpCode::IntAdd, args, .. } = high.expr(v) else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let a = high_util::peel_value(high, args[0], defs);
    let b = high_util::peel_value(high, args[1], defs);
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(a) {
        return Some((*addr, high_util::const_val(high, b, defs)));
    }
    if let ExprKind::Load { addr, size: 4, .. } = high.expr(b) {
        return Some((*addr, high_util::const_val(high, a, defs)));
    }
    None
}

fn param0(high: &HighFunc) -> Option<VarId> {
    high.vars.iter().find(|v| matches!(v.origin, VarOrigin::Param { index: 0 })).map(|v| v.id)
}

fn is_identity_param0(high: &HighFunc, expr: ExprId) -> bool {
    let defs = Defs::new(high);
    matches!(
        high.expr(high_util::peel(high, expr, &defs, Peel::Low)),
        ExprKind::Var(v) if matches!(high.vars[v.index()].origin, VarOrigin::Param { index: 0 })
    )
}

fn live_out0(high: &HighFunc) -> Option<VarId> {
    high.vars.iter().find(|v| matches!(v.origin, VarOrigin::LiveOut { slot: 0 })).map(|v| v.id)
}

fn var_size(high: &HighFunc, id: VarId) -> u16 {
    match high.vars.get(id.index()).map(|v| v.hint) {
        Some(
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size },
        ) => size,
        None => 4,
    }
}

fn expr_size(high: &HighFunc, id: ExprId) -> u16 {
    match high.expr(id) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => var_size(high, *v),
    }
}

fn widen_to(high: &mut HighFunc, e: ExprId, size: u16) -> ExprId {
    let have = expr_size(high, e);
    if have == size {
        return e;
    }
    if have < size {
        high.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![e], size })
    } else {
        let z = high.intern(ExprKind::Const { value: 0, size: 1 });
        high.intern(ExprKind::Op { code: OpCode::SubPiece, args: smallvec![e, z], size })
    }
}

fn read_u8(code: &dyn CodeSource, addr: u64) -> Option<u8> {
    code.bytes_at(addr, 1)?.first().copied()
}

fn read_u32(code: &dyn CodeSource, addr: u64) -> Option<u32> {
    let b = code.bytes_at(addr, 4)?;
    if b.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
