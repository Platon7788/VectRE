//! Класс `switch` в цикле (RV-H, H1c): диспетчер конечного автомата —
//! уплощение ([`DiagnosticKind::Flattening`]) или байткод-машина
//! ([`DiagnosticKind::VmDispatcher`]) — или обычный `switch`.
//!
//! Решение стоит на структурных уликах автомата, а не на форме селектора.
//! Прежде хватало «селектору где-то присваивают константу» или «в дереве
//! селектора есть байт из массива образа», и обычный `switch` компилятора
//! (lua `singlestep`, `str_format`, `codenot`, `luaV_concat`) метился
//! диспетчером, а функция — `done = false`.
//!
//! **Уплощение** — все три:
//! 1. `switch` стоит в цикле, и его селектор — *локальная* переменная
//!    состояния: регистр (φ цикла или переменная с несколькими
//!    присваиваниями) или слот кадра, в том числе через временные слоты
//!    `/Od` (`mov eax,[state]; mov [tmp],eax; cmp [tmp],5`). Параметр и
//!    память за указателем — не состояние уплощения: `g->gcstate` lua
//!    `singlestep` и `e->k` `codenot` — данные программы, которые живут
//!    дольше вызова, а уплощение заводит переменную одного вызова.
//! 2. Рука `case` пишет в состояние константу, и эта константа — метка
//!    `case` этого `switch`.
//! 3. Такая рука возвращается к диспетчеру: её путь внутри цикла приходит в
//!    заголовок цикла или в голову `switch`.
//!
//! Рук с 2 и 3 — не меньше двух и не меньше половины рук `switch`.
//!
//! **Байткод-машина** — все три:
//! 1. `switch` стоит в цикле, и не меньше двух рук возвращаются к
//!    диспетчеру.
//! 2. Селектор (через расширения, копии и временные слоты) — байт,
//!    прочитанный из постоянного места образа: `code[pc]` — база — адрес
//!    образа, индекс — локальный счётчик; или `*pc` — локальный указатель,
//!    который до цикла получает адрес образа.
//! 3. Цикл двигает счётчик: запись `pc = pc + k` (`0 < k ≤` [`MAX_STEP`])
//!    внутри цикла.
//!
//! Что этим отсекается: интерпретатор lua (`luaV_execute`, `singlestep`) —
//! инструкция читается через указатель из кучи (`cl->p->code`), байткод не
//! в образе; двухуровневая таблица MSVC (байт из таблицы индексов образа,
//! но индекс — само значение `switch`, а не счётчик, и цикла нет);
//! `switch (*strfrmt++)` — указатель двигается, но начат строкой-аргументом,
//! а не адресом образа.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{BlockId, ImageHashMap, ImageHashSet, OpCode};

use crate::diagnostic::DiagnosticKind;
use crate::high::{AliasClass, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId, VarOrigin};
use crate::structure::SwitchArm;
use crate::switch_sel::{mask, sign_ext};

/// Наибольший шаг счётчика байткода за одну запись (`pc += k`): опкод и
/// операнды одной инструкции.
pub(crate) const MAX_STEP: i64 = 16;

/// Сколько блоков обходит путь одной руки; дальше — «не вернулась».
const MAX_ARM_BLOCKS: usize = 512;

/// Шагов подстановки переменных и копий слотов.
const MAX_CHAIN: u32 = 16;

/// Узлов линейной формы одного выражения.
const MAX_LINEAR_NODES: u32 = 256;

/// Определения High одним проходом: присваивания переменных и записи слотов
/// кадра — с блоком, где они стоят; аргументы φ по φ.
pub(crate) struct Defs {
    assigns: FxHashMap<VarId, Vec<(BlockId, ExprId)>>,
    /// `Store` в слот кадра и `Assign` переменной слота.
    slot_writes: ImageHashMap<i64, Vec<(BlockId, ExprId)>>,
    /// φ → (блок-предшественник, переменная аргумента).
    phi_args: FxHashMap<VarId, Vec<(BlockId, VarId)>>,
}

impl Defs {
    pub(crate) fn new(high: &HighFunc) -> Self {
        let mut d = Defs {
            assigns: FxHashMap::default(),
            slot_writes: ImageHashMap::default(),
            phi_args: FxHashMap::default(),
        };
        for b in &high.blocks {
            for s in &b.stmts {
                match s {
                    Stmt::Assign { dst, src, .. } => {
                        d.assigns.entry(*dst).or_default().push((b.id, *src));
                        if let Some(VarOrigin::Frame { offset }) = origin(high, *dst) {
                            d.slot_writes.entry(offset).or_default().push((b.id, *src));
                        }
                    }
                    Stmt::Store { val, class: AliasClass::Frame { offset }, .. } => {
                        d.slot_writes.entry(*offset).or_default().push((b.id, *val));
                    }
                    _ => {}
                }
            }
        }
        for &(phi, pred, arg) in &high.phi_args {
            d.phi_args.entry(phi).or_default().push((pred, arg));
        }
        d
    }

    /// Сколько раз переменной присваивают.
    pub(crate) fn assign_count(&self, v: VarId) -> usize {
        self.assigns.get(&v).map_or(0, Vec::len)
    }

    fn assigns(&self, v: VarId) -> &[(BlockId, ExprId)] {
        self.assigns.get(&v).map_or(&[], Vec::as_slice)
    }

    fn slot_writes(&self, off: i64) -> &[(BlockId, ExprId)] {
        self.slot_writes.get(&off).map_or(&[], Vec::as_slice)
    }

    fn phi_args(&self, v: VarId) -> &[(BlockId, VarId)] {
        self.phi_args.get(&v).map_or(&[], Vec::as_slice)
    }
}

/// `switch` в цикле, который классифицируется.
pub(crate) struct Site<'s> {
    /// Селектор, по которому стоят метки `case`.
    pub(crate) val: ExprId,
    /// Сравниваемое выражение первого звена, как оно стоит в условии.
    pub(crate) raw: ExprId,
    pub(crate) arms: &'s [(SwitchArm, BlockId)],
    /// Голова `switch` (первое звено цепочки).
    pub(crate) head: BlockId,
    /// Заголовок цикла, в котором стоит `switch`.
    pub(crate) header: BlockId,
    /// Блоки этого цикла.
    pub(crate) nodes: &'s FxHashSet<BlockId>,
}

/// Классифицировать `switch` в цикле; `None` — обычный `switch`.
/// `succs` — преемники блока, `code` — образ (адрес байткода обязан в нём
/// лежать; без образа — адрес не ниже `0x10000`).
pub(crate) fn classify(
    high: &HighFunc,
    defs: &Defs,
    succs: &dyn Fn(BlockId) -> Vec<BlockId>,
    code: Option<&dyn vect_analysis::CodeSource>,
    site: &Site,
) -> Option<DiagnosticKind> {
    let walks: Vec<Walk> = site.arms.iter().map(|&(_, b)| walk(succs, site, b)).collect();
    let cx = Cx { high, defs };
    if cx.is_flattening(site, &walks) {
        Some(DiagnosticKind::Flattening)
    } else if cx.is_vm(site, &walks, code) {
        Some(DiagnosticKind::VmDispatcher)
    } else {
        None
    }
}

/// Путь руки внутри цикла до диспетчера.
struct Walk {
    /// Блоки руки (без головы `switch` и заголовка цикла).
    blocks: FxHashSet<BlockId>,
    /// Путь руки приходит в заголовок цикла или в голову `switch`.
    back: bool,
}

fn walk(succs: &dyn Fn(BlockId) -> Vec<BlockId>, site: &Site, start: BlockId) -> Walk {
    let stop = |b: BlockId| b == site.head || b == site.header;
    let mut w = Walk { blocks: FxHashSet::default(), back: false };
    let mut stack = vec![start];
    while let Some(b) = stack.pop() {
        if stop(b) {
            w.back = true;
            continue;
        }
        if !site.nodes.contains(&b) || w.blocks.len() >= MAX_ARM_BLOCKS || !w.blocks.insert(b) {
            continue;
        }
        stack.extend(succs(b));
    }
    w
}

/// Локальное место значения: слот кадра или регистровая переменная.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Local {
    Slot(i64),
    Reg(VarId),
}

struct Cx<'h> {
    high: &'h HighFunc,
    defs: &'h Defs,
}

impl Cx<'_> {
    fn is_flattening(&self, site: &Site, walks: &[Walk]) -> bool {
        let Some(state) = self.local_of(site.val).or_else(|| self.local_of(site.raw)) else {
            return false;
        };
        let width = expr_width(self.high, site.val);
        let keys = arm_keys(site.arms);
        let setting = walks
            .iter()
            .filter(|w| w.back)
            .filter(|w| {
                self.const_writes(state, &w.blocks)
                    .into_iter()
                    .any(|(c, cw)| keys.iter().any(|&k| same_key(k, c, width.min(cw))))
            })
            .count();
        setting >= 2 && 2 * setting >= site.arms.len()
    }

    fn is_vm(
        &self,
        site: &Site,
        walks: &[Walk],
        code: Option<&dyn vect_analysis::CodeSource>,
    ) -> bool {
        if walks.iter().filter(|w| w.back).count() < 2 {
            return false;
        }
        let Some(addr) = self.byte_fetch(site.val).or_else(|| self.byte_fetch(site.raw)) else {
            return false;
        };
        let image = |a: u64| code.map_or(a >= 0x10000, |c| c.bytes_at(a, 1).is_some());
        let (k, terms) = self.linear(addr);
        let [(t, 1)] = terms.as_slice() else {
            return false;
        };
        let Some(pc) = self.local_of(*t) else {
            return false;
        };
        // `code[pc]`: база — адрес образа, индекс — счётчик. `*pc`:
        // указатель до цикла получает адрес образа.
        let fixed = image(k as u64)
            || (k.unsigned_abs() <= MAX_STEP as u64
                && self
                    .entry_consts(pc, site.nodes)
                    .iter()
                    .any(|&c| image(c.wrapping_add(k as u64))));
        fixed && self.advanced(pc, site.nodes)
    }

    /// Снять расширения, копии и сужение к младшим байтам.
    fn peel(&self, mut e: ExprId) -> ExprId {
        for _ in 0..MAX_CHAIN {
            e = match self.high.expr(e) {
                ExprKind::Op {
                    code: OpCode::IntZExt | OpCode::IntSExt | OpCode::Copy,
                    args,
                    ..
                } if args.len() == 1 => args[0],
                ExprKind::Op { code: OpCode::SubPiece, args, .. }
                    if args.len() == 2
                        && matches!(self.high.expr(args[1]), ExprKind::Const { value: 0, .. }) =>
                {
                    args[0]
                }
                ExprKind::Op { code: OpCode::Piece, args, .. } if args.len() == 2 => args[1],
                _ => return e,
            };
        }
        e
    }

    /// Единственное присваивание не-φ переменной, не параметра.
    fn single_def(&self, v: VarId) -> Option<ExprId> {
        if self.is_phi(v) || matches!(origin(self.high, v), Some(VarOrigin::Param { .. }) | None) {
            return None;
        }
        match self.defs.assigns(v) {
            [(_, src)] => Some(*src),
            _ => None,
        }
    }

    fn is_phi(&self, v: VarId) -> bool {
        self.high.phi.get(v.index()).copied().unwrap_or(false)
    }

    /// Локальное место, чьё значение — `e`: слот кадра (через временные
    /// слоты `/Od`) или регистровая переменная (φ или с несколькими
    /// присваиваниями). Параметр, вход функции, память — `None`.
    fn local_of(&self, e: ExprId) -> Option<Local> {
        let mut e = e;
        for _ in 0..MAX_CHAIN {
            e = self.peel(e);
            match *self.high.expr(e) {
                ExprKind::Load { class: AliasClass::Frame { offset }, .. } => {
                    return Some(Local::Slot(self.slot_origin(offset)));
                }
                ExprKind::Var(v) => match origin(self.high, v) {
                    Some(VarOrigin::Frame { offset }) => {
                        return Some(Local::Slot(self.slot_origin(offset)));
                    }
                    Some(VarOrigin::Param { .. }) | None => return None,
                    Some(VarOrigin::LiveOut { .. } | VarOrigin::Scratch) => {
                        if self.is_phi(v) {
                            return Some(Local::Reg(v));
                        }
                        match self.defs.assigns(v) {
                            [] => return None,
                            [(_, src)] => e = *src,
                            _ => return Some(Local::Reg(v)),
                        }
                    }
                },
                _ => return None,
            }
        }
        None
    }

    /// Слот, копией которого служит `off`: временный слот `/Od`, каждая
    /// запись в который — чтение одного и того же другого слота.
    fn slot_origin(&self, off: i64) -> i64 {
        let mut off = off;
        let mut seen: ImageHashSet<i64> = ImageHashSet::from_iter([off]);
        for _ in 0..4 {
            let mut from: Option<i64> = None;
            let all = self.defs.slot_writes(off).iter().all(|&(_, w)| match self.slot_read(w) {
                Some(o) if from.is_none_or(|f| f == o) => {
                    from = Some(o);
                    true
                }
                _ => false,
            });
            match from {
                Some(o) if all && seen.insert(o) => off = o,
                _ => break,
            }
        }
        off
    }

    /// `e` — чтение слота кадра (или его переменной) за обёртками и
    /// единственными присваиваниями.
    fn slot_read(&self, e: ExprId) -> Option<i64> {
        let mut e = e;
        for _ in 0..MAX_CHAIN {
            e = self.peel(e);
            match *self.high.expr(e) {
                ExprKind::Load { class: AliasClass::Frame { offset }, .. } => return Some(offset),
                ExprKind::Var(v) => {
                    if let Some(VarOrigin::Frame { offset }) = origin(self.high, v) {
                        return Some(offset);
                    }
                    e = self.single_def(v)?;
                }
                _ => return None,
            }
        }
        None
    }

    /// Константа `e` и её ширина — за обёртками и единственными
    /// присваиваниями.
    fn const_of(&self, e: ExprId) -> Option<(u64, u16)> {
        let mut e = e;
        for _ in 0..MAX_CHAIN {
            e = self.peel(e);
            match *self.high.expr(e) {
                ExprKind::Const { value, size } => return Some((value, size)),
                ExprKind::Var(v) => e = self.single_def(v)?,
                _ => return None,
            }
        }
        None
    }

    /// Константы, которые блоки `blocks` пишут в `at`, с их шириной.
    fn const_writes(&self, at: Local, blocks: &FxHashSet<BlockId>) -> Vec<(u64, u16)> {
        match at {
            Local::Slot(off) => self
                .defs
                .slot_writes(off)
                .iter()
                .filter(|(b, _)| blocks.contains(b))
                .filter_map(|&(_, w)| self.const_of(w))
                .collect(),
            Local::Reg(v) => {
                let mut out = Vec::new();
                for &(b, src) in self.defs.assigns(v) {
                    if blocks.contains(&b)
                        && let Some(c) = self.const_of(src)
                    {
                        out.push(c);
                    }
                }
                self.phi_consts(v, blocks, &mut out, &mut FxHashSet::default());
                out
            }
        }
    }

    /// Константы, которые φ `v` получает с рёбер из `blocks` (через φ
    /// общего хвоста рук — рекурсивно).
    fn phi_consts(
        &self,
        v: VarId,
        blocks: &FxHashSet<BlockId>,
        out: &mut Vec<(u64, u16)>,
        seen: &mut FxHashSet<VarId>,
    ) {
        if !seen.insert(v) || seen.len() > MAX_CHAIN as usize {
            return;
        }
        for &(pred, arg) in self.defs.phi_args(v) {
            if !blocks.contains(&pred) {
                continue;
            }
            if self.is_phi(arg) {
                self.phi_consts(arg, blocks, out, seen);
            } else if let Some(c) = self.single_def(arg).and_then(|src| self.const_of(src)) {
                out.push(c);
            }
        }
    }

    /// Адрес байта, который читает селектор `e` (через обёртки, единственные
    /// присваивания и временные слоты): `Load` шириной 1 не из кадра.
    fn byte_fetch(&self, e: ExprId) -> Option<ExprId> {
        let mut e = e;
        for _ in 0..MAX_CHAIN {
            e = self.peel(e);
            match *self.high.expr(e) {
                ExprKind::Load { addr, size: 1, class }
                    if !matches!(class, AliasClass::Frame { .. }) =>
                {
                    return Some(addr);
                }
                ExprKind::Load { class: AliasClass::Frame { offset }, .. } => {
                    e = self.sole_slot_write(offset)?;
                }
                ExprKind::Var(v) => match origin(self.high, v) {
                    Some(VarOrigin::Frame { offset }) => e = self.sole_slot_write(offset)?,
                    _ => e = self.single_def(v)?,
                },
                _ => return None,
            }
        }
        None
    }

    fn sole_slot_write(&self, off: i64) -> Option<ExprId> {
        match self.defs.slot_writes(off) {
            [(_, w)] => Some(*w),
            _ => None,
        }
    }

    /// Константы, которые `at` получает вне цикла `nodes` (начальное
    /// значение).
    fn entry_consts(&self, at: Local, nodes: &FxHashSet<BlockId>) -> Vec<u64> {
        let outside = |b: &BlockId| !nodes.contains(b);
        match at {
            Local::Slot(off) => self
                .defs
                .slot_writes(off)
                .iter()
                .filter(|(b, _)| outside(b))
                .filter_map(|&(_, w)| self.const_of(w).map(|(c, _)| c))
                .collect(),
            Local::Reg(v) => self
                .defs
                .assigns(v)
                .iter()
                .filter(|(b, _)| outside(b))
                .filter_map(|&(_, w)| self.const_of(w).map(|(c, _)| c))
                .chain(self.defs.phi_args(v).iter().filter(|(b, _)| outside(b)).filter_map(
                    |&(_, a)| self.single_def(a).and_then(|s| self.const_of(s)).map(|(c, _)| c),
                ))
                .collect(),
        }
    }

    /// Цикл `nodes` двигает счётчик `pc`: пишет в него `pc + k`, `0 < k ≤`
    /// [`MAX_STEP`].
    fn advanced(&self, pc: Local, nodes: &FxHashSet<BlockId>) -> bool {
        let steps = |w: ExprId| {
            let (k, terms) = self.linear(w);
            (1..=MAX_STEP).contains(&k)
                && matches!(terms.as_slice(), [(t, 1)] if self.local_of(*t) == Some(pc))
        };
        match pc {
            Local::Slot(off) => {
                self.defs.slot_writes(off).iter().any(|&(b, w)| nodes.contains(&b) && steps(w))
            }
            Local::Reg(v) => {
                self.defs.assigns(v).iter().any(|&(b, w)| nodes.contains(&b) && steps(w))
                    || self.phi_steps(v, v, nodes, &mut FxHashSet::default())
            }
        }
    }

    /// Аргумент φ `phi` с ребра внутри цикла — `pc + k` (через φ общего
    /// хвоста — рекурсивно).
    fn phi_steps(
        &self,
        pc: VarId,
        phi: VarId,
        nodes: &FxHashSet<BlockId>,
        seen: &mut FxHashSet<VarId>,
    ) -> bool {
        if !seen.insert(phi) || seen.len() > MAX_CHAIN as usize {
            return false;
        }
        self.defs.phi_args(phi).iter().any(|&(pred, arg)| {
            if !nodes.contains(&pred) || arg == pc {
                return false;
            }
            if self.is_phi(arg) {
                return self.phi_steps(pc, arg, nodes, seen);
            }
            let Some(src) = self.single_def(arg) else {
                return false;
            };
            let (k, terms) = self.linear(src);
            (1..=MAX_STEP).contains(&k)
                && matches!(terms.as_slice(), [(t, 1)] if self.local_of(*t) == Some(Local::Reg(pc)))
        })
    }

    /// Линейная форма `k + Σ терм·масштаб`: `IntAdd`, `IntSub`, обёртки и
    /// единственные присваивания раскрываются; прочее — терм.
    fn linear(&self, e: ExprId) -> (i64, Vec<(ExprId, i64)>) {
        let mut k = 0i64;
        let mut terms: Vec<(ExprId, i64)> = Vec::new();
        let mut left = MAX_LINEAR_NODES;
        let mut stack = vec![(e, 1i64)];
        while let Some((e, scale)) = stack.pop() {
            let e = self.peel(e);
            if left == 0 {
                terms.push((e, scale));
                continue;
            }
            left -= 1;
            match *self.high.expr(e) {
                ExprKind::Const { value, size } => {
                    let v = sign_ext(value, size);
                    k = k.wrapping_add(v.wrapping_mul(scale));
                }
                ExprKind::Op { code: OpCode::IntAdd, ref args, .. } if args.len() == 2 => {
                    stack.push((args[0], scale));
                    stack.push((args[1], scale));
                }
                ExprKind::Op { code: OpCode::IntSub, ref args, .. } if args.len() == 2 => {
                    stack.push((args[0], scale));
                    stack.push((args[1], scale.wrapping_neg()));
                }
                // Индекс `base + pc*1` (адресация `[r8 + rdx]`), `x << k`.
                ExprKind::Op { code: OpCode::IntMult, ref args, .. } if args.len() == 2 => {
                    match (self.const_of(args[0]), self.const_of(args[1])) {
                        (Some((c, w)), _) => {
                            stack.push((args[1], scale.wrapping_mul(sign_ext(c, w))))
                        }
                        (_, Some((c, w))) => {
                            stack.push((args[0], scale.wrapping_mul(sign_ext(c, w))))
                        }
                        _ => terms.push((e, scale)),
                    }
                }
                ExprKind::Op { code: OpCode::IntLeft, ref args, .. } if args.len() == 2 => {
                    match self.const_of(args[1]) {
                        Some((sh, _)) if sh < 8 => {
                            stack.push((args[0], scale.wrapping_mul(1 << sh)))
                        }
                        _ => terms.push((e, scale)),
                    }
                }
                ExprKind::Var(v) if self.single_def(v).is_some() && !self.is_slot_var(v) => {
                    stack.push((self.single_def(v).unwrap_or(e), scale));
                }
                _ => terms.push((e, scale)),
            }
        }
        // Один и тот же терм дважды (`pc + 1 + pc - pc`) — сложить.
        let mut merged: Vec<(ExprId, i64)> = Vec::new();
        for (t, s) in terms {
            match merged.iter_mut().find(|(m, _)| *m == t) {
                Some(m) => m.1 = m.1.wrapping_add(s),
                None => merged.push((t, s)),
            }
        }
        merged.retain(|&(_, s)| s != 0);
        (k, merged)
    }

    fn is_slot_var(&self, v: VarId) -> bool {
        matches!(origin(self.high, v), Some(VarOrigin::Frame { .. }))
    }
}

fn origin(high: &HighFunc, v: VarId) -> Option<VarOrigin> {
    high.vars.get(v.index()).map(|x| x.origin)
}

/// Ширина выражения в байтах (не больше 8).
fn expr_width(high: &HighFunc, e: ExprId) -> u16 {
    let w = match high.expr(e) {
        ExprKind::Const { size, .. } | ExprKind::Op { size, .. } | ExprKind::Load { size, .. } => {
            *size
        }
        ExprKind::Var(v) => match high.vars.get(v.index()).map(|x| x.hint) {
            Some(
                TypeHint::Unsigned { size }
                | TypeHint::Signed { size }
                | TypeHint::Pointer { size }
                | TypeHint::Unknown { size },
            ) => size,
            None => 8,
        },
    };
    w.clamp(1, 8)
}

/// Метки `case` (диапазон — не длиннее 4096 значений).
fn arm_keys(arms: &[(SwitchArm, BlockId)]) -> Vec<i64> {
    let mut keys = Vec::new();
    for (arm, _) in arms {
        match arm {
            SwitchArm::Dense(v) => keys.push(*v),
            SwitchArm::Range { lo, hi } if hi.wrapping_sub(*lo) < 4096 => keys.extend(*lo..=*hi),
            SwitchArm::Range { .. } => {}
            SwitchArm::Cluster(vs) => keys.extend(vs.iter().copied()),
        }
    }
    keys
}

/// Метка `key` и записанная константа `c` — одно значение на ширине `w`.
fn same_key(key: i64, c: u64, w: u16) -> bool {
    (key as u64) & mask(w) == c & mask(w)
}
