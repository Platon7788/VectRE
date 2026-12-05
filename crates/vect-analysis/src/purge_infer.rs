//! Снятие стека вызываемым, которого мы не видим (x86): вывод из баланса
//! самой вызывающей функции.
//!
//! [`crate::stack_purge`] читает `ret N` из тела вызываемого. У вызова через
//! импорт (`call [IAT]`), через регистр (`call ecx`) и в код вне образа
//! (заглушка протектора: `call rel32; nop` на месте `call [IAT]`) тела нет —
//! построитель SSA ставил снятие 0, как у `cdecl`. Для `stdcall`-вызываемых —
//! это почти весь Win32 API — SP после такого вызова уезжал на размер
//! аргументов, на слиянии ветвей и на заголовке цикла его версии расходились,
//! и кадр терял смещение до конца функции: `push` превращались в записи по
//! неизвестному указателю, аргументы вызовов пропадали (сверка с IDA на
//! `Engine.dll`).
//!
//! Ответ — тот же, что у IDA: снятие выводится из того, что стек вызывающей
//! функции обязан сходиться.
//!
//! 1. **Уравнения.** SP — линейное выражение от неизвестных снятий
//!    `p_i` (по одному на вызов без известного снятия): `c + Σ k_i·p_i`
//!    относительно входа. На слиянии ветвей (и на заголовке цикла) входящие
//!    выражения равны; на `ret` SP указывает на адрес возврата, как на входе.
//!    `mov esp, ebp` возвращает константу — неизвестные за ним не тянутся.
//! 2. **Догадка по месту вызова** — для свободных неизвестных: сколько байт
//!    положено на стек с последней точки покоя (начало блока, вызов,
//!    `sub`/`and`/`mov esp`); `add esp, N` за вызовом (или за серией вызовов
//!    — отложенная очистка MSVC) покрывает их аргументы — чистит
//!    вызывающий, снятие 0. Сохранение регистров в прологе (`push esi`
//!    регистра, который функция ещё не писала) — не аргумент.
//! 3. **Проверка.** Решение (точное, в рациональных числах; свободные — по
//!    догадке) принимается, только если выполняет все уравнения, целое,
//!    неотрицательное и кратно 4. Иначе ответа нет — снятия остаются, как
//!    были (0), и кадр честно говорит «смещение потеряно».
//!
//! Снятие **доказано**, если его задают уравнения без свободных неизвестных
//! или очистка `add esp` за вызовом; иначе это догадка
//! ([`PurgeKind`]); догадка, не сошедшаяся с уравнениями или
//! неправдоподобная, ответа не даёт. Решатель считает в проверенной
//! арифметике: переполнение — отказ.

use vect_ir::{BlockId, ImageHashMap, OpCode, Space, Varnode};
use vect_vir_interp::clobber;

use crate::LiftedFunc;

/// Больше неизвестных — не выводим: цена исключения растёт как куб
/// (функция-веер `hostile_gate` — тысячи вызовов).
const MAX_UNKNOWNS: usize = 256;
/// Наибольшее правдоподобное снятие (64 аргумента по 4 байта).
const MAX_PURGE: i64 = 256;

/// Откуда выведенное снятие.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeKind {
    /// Задано уравнениями баланса без свободных неизвестных или очисткой
    /// `add esp` за вызовом.
    Proven,
    /// Догадка по месту вызова, согласная со всеми уравнениями, но ими не
    /// заданная.
    Guessed,
}

/// Выведенные снятия вызовов без известного снятия. Вызова нет в таблице —
/// ответа для него нет.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InferredPurges {
    /// Адрес инструкции вызова → снятие (в том числе 0) и его источник.
    pub purges: ImageHashMap<u64, (u32, PurgeKind)>,
}

impl InferredPurges {
    /// Только доказанные снятия.
    pub fn proven_purges(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.purges.iter().filter(|(_, (_, k))| *k == PurgeKind::Proven).map(|(&a, &(p, _))| (a, p))
    }
}

/// Линейное выражение `c + Σ k·p` по неизвестным (разреженно, по возрастанию
/// номера).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expr {
    c: i64,
    terms: Vec<(usize, i64)>,
}

impl Expr {
    fn constant(c: i64) -> Self {
        Self { c, terms: Vec::new() }
    }

    fn add_const(mut self, d: i64) -> Self {
        // Заворот вместо паники: такое выражение не сойдётся ни с одним
        // уравнением, и вывод откажет.
        self.c = self.c.wrapping_add(d);
        self
    }

    fn add_var(mut self, v: usize, k: i64) -> Self {
        match self.terms.binary_search_by_key(&v, |t| t.0) {
            Ok(i) => {
                self.terms[i].1 = self.terms[i].1.wrapping_add(k);
                if self.terms[i].1 == 0 {
                    self.terms.remove(i);
                }
            }
            Err(i) => self.terms.insert(i, (v, k)),
        }
        self
    }

    fn minus(&self, other: &Self) -> Self {
        other.terms.iter().fold(
            Self { c: self.c.wrapping_sub(other.c), terms: self.terms.clone() },
            |e, &(v, k)| e.add_var(v, k.wrapping_neg()),
        )
    }
}

/// Состояние на входе в блок: выражения слотов, производных от SP.
type State = ImageHashMap<Varnode, Expr>;

/// Вывести снятия вызовов `unknown` (адреса инструкций вызова) функции
/// `func` 32-битного образа; `known` — снятия остальных вызовов (по адресу;
/// нет записи — 0); `reshaping` — вызовы функций, строящих кадр
/// вызывающего (`__EH_prolog3`): SP за ними неизвестен, и ни одно
/// уравнение через них не проходит. `None` — выводить нечего или решение не
/// сошлось.
#[must_use]
pub fn infer_call_purges(
    func: &LiftedFunc,
    known: &ImageHashMap<u64, u32>,
    unknown: &[u64],
    reshaping: &[u64],
) -> Option<InferredPurges> {
    if func.bits == 64 || unknown.is_empty() || unknown.len() > MAX_UNKNOWNS || !func.is_complete()
    {
        return None;
    }
    let index: ImageHashMap<u64, usize> =
        unknown.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    let guess = Guesses::of(func, &index, reshaping);
    let mut equations = equations(func, known, &index, reshaping, None, None)?;
    // Очистка `add esp` за вызовом — факт, а не догадка: `p = 0`.
    equations.extend(
        (0..unknown.len()).filter(|&i| guess.cleaned[i]).map(|i| Expr::constant(0).add_var(i, 1)),
    );
    let (values, known_as) = solve(unknown.len(), &equations, &guess.purge)?;
    let mut out = InferredPurges::default();
    for (i, &at) in unknown.iter().enumerate() {
        // Очистка за вызовом — уравнение `p = 0`, и решатель уже назвал его
        // доказанным.
        let kind = match known_as[i] {
            Known::Proven => PurgeKind::Proven,
            Known::Guessed => PurgeKind::Guessed,
            Known::Unknown => continue,
        };
        out.purges.insert(at, (u32::try_from(values[i]).ok()?, kind));
    }
    Some(out)
}

/// Цели прямых переходов функции `func`, отобранные `leaving` (уходящие из
/// неё), у которых хоть один переход стоит с SP входа — **доказанно**: по
/// уравнениям баланса ([`infer_call_purges`]) без догадок, со снятием
/// каждого вызова неизвестным (тела вызываемых не читаются — звено цепочки
/// снятий, `crate::own_exits`, само нужно снятиям вызывающих, и чтение
/// тел замкнуло бы цикл). x64: вызовы стек не снимают. Функция, поднятая
/// не целиком, или с вызовами сверх предела решателя — только переходы, к
/// которым SP дошёл без неизвестных.
pub(crate) fn balanced_tails(func: &LiftedFunc, leaving: &dyn Fn(u64) -> bool) -> Vec<u64> {
    let x86 = func.bits != 64;
    let calls = ordinary_calls(func);
    let solvable = x86 && func.is_complete() && calls.len() <= MAX_UNKNOWNS;
    let index: ImageHashMap<u64, usize> = if x86 {
        calls.iter().enumerate().map(|(i, &a)| (a, i)).collect()
    } else {
        ImageHashMap::default()
    };
    let mut at_tails = Vec::new();
    let Some(mut eqs) =
        equations(func, &ImageHashMap::default(), &index, &[], Some(&mut at_tails), None)
    else {
        return Vec::new();
    };
    let solved = if solvable && !index.is_empty() {
        let guess = Guesses::of(func, &index, &[]);
        eqs.extend(
            (0..calls.len()).filter(|&i| guess.cleaned[i]).map(|i| Expr::constant(0).add_var(i, 1)),
        );
        solve(calls.len(), &eqs, &guess.purge)
    } else {
        None
    };
    at_tails
        .into_iter()
        .filter(|(t, e)| {
            leaving(*t)
                && e.terms.iter().try_fold(e.c, |acc, &(v, k)| match &solved {
                    Some((vals, known)) if known[v] == Known::Proven => {
                        acc.checked_add(k.checked_mul(vals[v])?)
                    }
                    _ => None,
                }) == Some(0)
        })
        .map(|(t, _)| t)
        .collect()
}

fn ordinary_calls(func: &LiftedFunc) -> Vec<u64> {
    let mut calls: Vec<u64> = func
        .ir
        .ops()
        .filter(|(id, op)| {
            matches!(op.code, OpCode::Call | OpCode::CallInd)
                && !crate::frame_calls::is_frame_call(&func.ir, *id)
        })
        .map(|(id, _)| func.ir.addr_of(id))
        .collect();
    calls.dedup();
    calls
}

/// A helper-bearing caller can attest a conventional `ret N` only if all
/// its own returns are reached with the original ESP. A concrete restored
/// EBP-based frame can prove this even when its local allocation was dynamic.
pub(crate) fn modeled_returns_balance(func: &LiftedFunc) -> bool {
    let count = func.ir.ops().filter(|(_, op)| op.code == OpCode::Return).count();
    if count == 0 {
        return true; // Tail sites have their own balance proof.
    }
    let calls = ordinary_calls(func);
    if !func.is_complete() || calls.len() > MAX_UNKNOWNS {
        return false;
    }
    let index = calls.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    let mut returns = Vec::new();
    let Some(eqs) =
        equations(func, &ImageHashMap::default(), &index, &[], None, Some(&mut returns))
    else {
        return false;
    };
    let zero = Expr::constant(0);
    returns.len() == count
        && returns.iter().all(|e| e.as_ref() == Some(&zero))
        && eqs.iter().all(|e| !e.terms.is_empty() || e.c == 0)
}

// ── Уравнения ────────────────────────────────────────────────────────────

/// `tails` — сюда же SP у каждого прямого перехода на константу: (цель,
/// выражение SP перед переходом).
fn equations(
    func: &LiftedFunc,
    known: &ImageHashMap<u64, u32>,
    index: &ImageHashMap<u64, usize>,
    reshaping: &[u64],
    mut tails: Option<&mut Vec<(u64, Expr)>>,
    mut returns: Option<&mut Vec<Option<Expr>>>,
) -> Option<Vec<Expr>> {
    let sp = clobber::stack_pointer(func.bits);
    let ptr = i64::from(clobber::pointer_size(func.bits));
    let blocks = func.ir.blocks();
    let by_id: ImageHashMap<BlockId, usize> =
        blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let entry = blocks.iter().position(|b| b.start == func.entry)?;
    let mut states: Vec<Option<State>> = vec![None; blocks.len()];
    let mut start = State::default();
    start.insert(sp, Expr::constant(0));
    states[entry] = Some(start);
    let mut eqs = Vec::new();
    let ops: Vec<_> = func.ir.ops().collect();
    let live = reaches_return(func, &by_id, &ops);
    for bi in reverse_postorder(blocks, &by_id, entry) {
        let Some(mut st) = states[bi].clone() else { continue };
        let block = &blocks[bi];
        let mut insn_sp: Option<Expr> = None;
        let mut insn_at = None;
        for &(id, op) in &ops[block.ops.clone()] {
            let at = func.ir.addr_of(id);
            if insn_at != Some(at) {
                insn_at = Some(at);
                insn_sp = st.get(&sp).cloned();
            }
            match op.code {
                OpCode::Call | OpCode::CallInd => {
                    let next = st.get(&sp).cloned().filter(|_| !reshaping.contains(&at)).map(|e| {
                        match index.get(&at) {
                            Some(&v) => e.add_const(ptr).add_var(v, 1),
                            None => {
                                e.add_const(ptr + i64::from(known.get(&at).copied().unwrap_or(0)))
                            }
                        }
                    });
                    // Вызов портит изменчивые регистры; SP — по снятию.
                    st.retain(|r, _| {
                        !clobber::volatile_slots(func.bits).iter().any(|v| overlaps(v, r))
                    });
                    match next {
                        Some(e) => st.insert(sp, e),
                        None => st.remove(&sp),
                    };
                }
                OpCode::Return => {
                    if let Some(sink) = returns.as_deref_mut() {
                        sink.push(insn_sp.clone());
                    }
                    if let Some(e) = &insn_sp {
                        eqs.push(e.clone());
                    }
                }
                OpCode::Branch | OpCode::CBranch => {
                    if let (Some(sink), Some(e), Some(t)) = (
                        tails.as_deref_mut(),
                        &insn_sp,
                        op.inputs.first().filter(|t| t.space == Space::Const),
                    ) {
                        sink.push((t.offset, e.clone()));
                    }
                }
                _ => transfer(&mut st, op),
            }
        }
        for s in &block.succs {
            let Some(&si) = by_id.get(s) else { continue };
            match &states[si] {
                None => states[si] = Some(st.clone()),
                // Слияние, откуда `ret` недостижим (общий блок `push код;
                // call [RpcRaiseException]` для пяти путей с разным SP в
                // combase), SP не связывает: за ним вызов, который не
                // возвращается, и компилятор стек там не выравнивает.
                Some(have) if live[si] => {
                    if let (Some(a), Some(b)) = (have.get(&sp), st.get(&sp)) {
                        let d = a.minus(b);
                        if d != Expr::constant(0) {
                            eqs.push(d);
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }
    Some(eqs)
}

/// Блоки, из которых достижим `Return` (по номеру в `func.ir.blocks()`).
fn reaches_return(
    func: &LiftedFunc,
    by_id: &ImageHashMap<BlockId, usize>,
    ops: &[(vect_ir::OpId, &vect_ir::Op)],
) -> Vec<bool> {
    let blocks = func.ir.blocks();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    for (bi, b) in blocks.iter().enumerate() {
        for s in &b.succs {
            if let Some(&si) = by_id.get(s) {
                preds[si].push(bi);
            }
        }
    }
    let mut live = vec![false; blocks.len()];
    let mut work: Vec<usize> = (0..blocks.len())
        .filter(|&bi| ops[blocks[bi].ops.clone()].iter().any(|(_, o)| o.code == OpCode::Return))
        .collect();
    for &bi in &work {
        live[bi] = true;
    }
    while let Some(bi) = work.pop() {
        for &p in &preds[bi] {
            if !std::mem::replace(&mut live[p], true) {
                work.push(p);
            }
        }
    }
    live
}

fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    a.space == b.space
        && a.offset < b.offset + u64::from(b.size)
        && b.offset < a.offset + u64::from(a.size)
}

/// Значение операнда: константа — `None` (не выражение SP), слот — его
/// выражение.
fn value(st: &State, v: &Varnode) -> Option<Expr> {
    if v.space == Space::Const { None } else { st.get(v).cloned() }
}

fn konst(v: &Varnode) -> Option<i64> {
    (v.space == Space::Const).then(|| sign_extend(v.offset, v.size))
}

fn sign_extend(x: u64, size: u16) -> i64 {
    let bits = u32::from(size) * 8;
    if bits >= 64 { x as i64 } else { ((x << (64 - bits)) as i64) >> (64 - bits) }
}

/// Шаг абстрактного исполнения: выход операции — выражение SP или ничего.
fn transfer(st: &mut State, op: &vect_ir::Op) {
    let Some(out) = op.output else { return };
    let i = &op.inputs;
    let v = match op.code {
        OpCode::Copy => i.first().and_then(|x| value(st, x)),
        OpCode::IntAdd => match (i.first(), i.get(1)) {
            (Some(a), Some(b)) => match (value(st, a), konst(b), konst(a), value(st, b)) {
                (Some(e), Some(c), _, _) | (_, _, Some(c), Some(e)) => Some(e.add_const(c)),
                _ => None,
            },
            _ => None,
        },
        OpCode::IntSub => match (i.first().and_then(|a| value(st, a)), i.get(1).and_then(konst)) {
            (Some(e), Some(c)) => Some(e.add_const(-c)),
            _ => None,
        },
        _ => None,
    };
    // Запись в слот снимает выражения всех перекрытых им слотов.
    st.retain(|r, _| !overlaps(r, &out) || *r == out);
    match v {
        Some(e) => st.insert(out, e),
        None => st.remove(&out),
    };
}

fn reverse_postorder(
    blocks: &[vect_ir::BlockIr],
    by_id: &ImageHashMap<BlockId, usize>,
    entry: usize,
) -> Vec<usize> {
    let mut seen = vec![false; blocks.len()];
    let mut post = Vec::with_capacity(blocks.len());
    let mut stack = vec![(entry, 0usize)];
    seen[entry] = true;
    while let Some(&mut (b, ref mut next)) = stack.last_mut() {
        let succs = &blocks[b].succs;
        if *next < succs.len() {
            let s = succs[*next];
            *next += 1;
            if let Some(&si) = by_id.get(&s)
                && !seen[si]
            {
                seen[si] = true;
                stack.push((si, 0));
            }
        } else {
            post.push(b);
            stack.pop();
        }
    }
    post.reverse();
    post
}

// ── Догадки по месту вызова ──────────────────────────────────────────────

struct Guesses {
    purge: Vec<i64>,
    /// Очистка `add esp` вернула SP к сильной точке покоя и покрыла всё,
    /// что положено с неё, — снятие вызова доказанно 0.
    cleaned: Vec<bool>,
}

impl Guesses {
    fn of(func: &LiftedFunc, index: &ImageHashMap<u64, usize>, reshaping: &[u64]) -> Self {
        let n = index.len();
        let mut g = Self { purge: vec![0; n], cleaned: vec![false; n] };
        let sp = clobber::stack_pointer(func.bits);
        // Общие регистры, которые вызов портит (`eax`, `ecx`, `edx`): флаги и
        // xmm не кладутся `push`.
        let volatile: Vec<Varnode> =
            clobber::volatile_slots(func.bits).into_iter().filter(|v| v.offset < 128).collect();
        let ops: Vec<_> = func.ir.ops().collect();
        let blocks = func.ir.blocks();
        // Вызов кончает блок: `add esp` за ним — в следующем. Состояние
        // переходит сквозным ребром в блок с единственным входом.
        let mut preds: ImageHashMap<BlockId, usize> = ImageHashMap::default();
        for b in blocks {
            for s in &b.succs {
                *preds.entry(*s).or_default() += 1;
            }
        }
        let mut written: Vec<Varnode> = Vec::new();
        let mut saving = false;
        // Окно `pending` началось в сильной точке покоя — на входе функции
        // или за явной записью SP (см. `Insn::Cleanup`).
        let mut strong = false;
        let mut outstanding: i64 = 0;
        // Вызовы с последней точки покоя: (номер неизвестного, аргументы).
        let mut pending: Vec<(Option<usize>, i64)> = Vec::new();
        let mut prev: Option<&vect_ir::BlockIr> = None;
        for block in blocks {
            let through = prev
                .is_some_and(|p| p.end == block.start && p.succs.as_slice() == [block.id])
                && preds.get(&block.id) == Some(&1);
            if !through {
                written.clear();
                saving = block.start == func.entry;
                strong = saving;
                outstanding = 0;
                pending.clear();
            }
            prev = Some(block);
            let slice = &ops[block.ops.clone()];
            let mut k = 0;
            while k < slice.len() {
                let at = func.ir.addr_of(slice[k].0);
                let end = slice[k..]
                    .iter()
                    .position(|(id, _)| func.ir.addr_of(*id) != at)
                    .map_or(slice.len(), |p| k + p);
                let insn: Vec<&vect_ir::Op> = slice[k..end].iter().map(|(_, o)| *o).collect();
                k = end;
                match classify(&insn, sp) {
                    // Установить границу окна даже для смоделированного
                    // кадра: его служебные push не аргументы следующего call.
                    Insn::Call if reshaping.contains(&at) || frame_return(&insn) => {
                        outstanding = 0;
                        pending.clear();
                        strong = false;
                        saving = false;
                    }
                    Insn::Call => {
                        let v = index.get(&at).copied();
                        if let Some(v) = v {
                            g.purge[v] = outstanding;
                        }
                        pending.push((v, outstanding));
                        outstanding = 0;
                        saving = false;
                    }
                    Insn::Push { bytes, reg } => {
                        let unwritten =
                            saving && reg.is_some_and(|r| !written.iter().any(|w| overlaps(w, &r)));
                        let scratch = reg.is_some_and(|r| volatile.iter().any(|v| overlaps(v, &r)));
                        if unwritten && !scratch {
                            // Сохранение `ebx`/`esi`/`edi`/`ebp` в прологе —
                            // не аргумент.
                        } else {
                            outstanding += bytes;
                            if unwritten {
                                // `push ecx` в прологе — слот локала вместо
                                // `sub esp, 4` или входящий `this` как
                                // аргумент (`ret 4`, shell32): не различить,
                                // окно перестаёт быть сильным.
                                strong = false;
                            }
                        }
                    }
                    Insn::Pop(bytes) => outstanding = (outstanding - bytes).max(0),
                    Insn::Cleanup(bytes) => {
                        // Факт `p = 0` — только когда очистка возвращает SP к
                        // сильной точке покоя (вход функции, явная запись
                        // `sub`/`and`/`mov esp`) и покрывает **всё**, что
                        // положено с неё: тогда `Σp + N = Σpush` даёт
                        // `Σp = 0`, и каждое `p = 0`. Частичное покрытие —
                        // совпадение (аргументы `thiscall` вперемешку с
                        // аргументами вызова-приёмника, `add esp, 18h` за
                        // четырьмя вызовами в Engine.dll), остаток — снятие
                        // кадра (`add esp, 0D505Ch` за `_chkstk`), начало
                        // блока — не точка покоя (`push` до ветвления): всё
                        // это остаётся догадкой.
                        let pushed = outstanding + pending.iter().map(|&(_, a)| a).sum::<i64>();
                        if strong && bytes == pushed && !pending.is_empty() {
                            for &(v, _) in &pending {
                                if let Some(v) = v {
                                    g.purge[v] = 0;
                                    g.cleaned[v] = true;
                                }
                            }
                        } else {
                            // Догадка — отложенная очистка от последнего
                            // вызова назад.
                            let mut left = bytes - outstanding;
                            for &(v, args) in pending.iter().rev() {
                                if args == 0 || left < args {
                                    break;
                                }
                                left -= args;
                                if let Some(v) = v {
                                    g.purge[v] = 0;
                                }
                            }
                            strong = false;
                        }
                        outstanding = (outstanding - bytes).max(0);
                        pending.clear();
                    }
                    // Кадр в прологе — точка покоя; в теле `sub esp, 8`
                    // перед `call` — место под `double`-аргумент, тот же
                    // `push` (Engine.dll: `push ×3; sub esp, 8; call` с
                    // `ret 14h`).
                    Insn::Alloc(bytes) if !saving => outstanding += bytes,
                    Insn::Alloc(_) | Insn::Settle => {
                        outstanding = 0;
                        pending.clear();
                        strong = true;
                    }
                    Insn::Other => {}
                }
                for op in &insn {
                    if let Some(o) = op.output
                        && o.space == Space::Register
                        && o != sp
                    {
                        written.push(o);
                    }
                }
            }
        }
        g
    }
}

enum Insn {
    Call,
    /// `push`: байты и регистр, чьё значение кладётся (если регистр).
    Push {
        bytes: i64,
        reg: Option<Varnode>,
    },
    Pop(i64),
    /// `add esp, N` без чтения стека.
    Cleanup(i64),
    /// `sub esp, N` без записи: кадр в прологе, место под аргумент
    /// (`double`, структура по значению) в теле.
    Alloc(i64),
    /// Иная запись SP: `sub esp, N`, `and esp`, `mov esp, ebp`.
    Settle,
    Other,
}

fn frame_return(insn: &[&vect_ir::Op]) -> bool {
    let tail = insn.iter().skip_while(|op| !matches!(op.code, OpCode::Call | OpCode::CallInd));
    crate::has_frame_return(tail.skip(1).copied())
}

fn classify(insn: &[&vect_ir::Op], sp: Varnode) -> Insn {
    if insn.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallInd)) {
        return Insn::Call;
    }
    let Some(mut w) = insn.iter().find(|o| o.output == Some(sp)).copied() else {
        return Insn::Other;
    };
    // `add esp, N`: `t = IntAdd esp, N; esp = Copy t` — к определению `t`.
    while w.code == OpCode::Copy
        && let Some(t) = w.inputs.first().filter(|t| t.space == Space::Temp)
        && let Some(d) = insn.iter().find(|o| o.output == Some(*t)).copied()
    {
        w = d;
    }
    let step = w.inputs.get(1).and_then(konst);
    let stores = insn.iter().any(|o| o.code == OpCode::Store);
    let loads = insn.iter().any(|o| o.code == OpCode::Load);
    match (w.code, step) {
        (OpCode::IntSub, Some(c)) if stores && c > 0 => {
            Insn::Push { bytes: c, reg: pushed_register(insn) }
        }
        (OpCode::IntAdd, Some(c)) if loads && c > 0 => Insn::Pop(c),
        (OpCode::IntAdd, Some(c)) if c > 0 => Insn::Cleanup(c),
        (OpCode::IntSub, Some(c)) if c > 0 => Insn::Alloc(c),
        _ => Insn::Settle,
    }
}

/// Регистр, чьё значение `push` кладёт: значение `Store` — сам регистр или
/// временная, скопированная из него той же инструкцией.
fn pushed_register(insn: &[&vect_ir::Op]) -> Option<Varnode> {
    let store = insn.iter().find(|o| o.code == OpCode::Store)?;
    let v = *store.inputs.get(1)?;
    if v.space == Space::Register {
        return Some(v);
    }
    insn.iter()
        .find(|o| o.code == OpCode::Copy && o.output == Some(v))
        .and_then(|o| o.inputs.first().copied())
        .filter(|r| r.space == Space::Register)
}

// ── Решение ──────────────────────────────────────────────────────────────

/// Дробь `n/d`, `d > 0`, несократимая. Каждая операция проверяет
/// переполнение: `None` — системы, на которой оно случилось, нет (вывод
/// отказывает, а не паникует и не заворачивается).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Q(i128, i128);

impl Q {
    fn int(n: i64) -> Self {
        Q(i128::from(n), 1)
    }
    fn new(n: i128, d: i128) -> Option<Self> {
        if d == 0 {
            return None;
        }
        let g = gcd(n.checked_abs()?, d.checked_abs()?).max(1);
        let s = if d < 0 { -1 } else { 1 };
        Some(Q(s * (n / g), s * (d / g)))
    }
    fn zero(self) -> bool {
        self.0 == 0
    }
    fn sub(self, o: Q) -> Option<Q> {
        Q::new(
            self.0.checked_mul(o.1)?.checked_sub(o.0.checked_mul(self.1)?)?,
            self.1.checked_mul(o.1)?,
        )
    }
    fn mul(self, o: Q) -> Option<Q> {
        Q::new(self.0.checked_mul(o.0)?, self.1.checked_mul(o.1)?)
    }
    fn div(self, o: Q) -> Option<Q> {
        Q::new(self.0.checked_mul(o.1)?, self.1.checked_mul(o.0)?)
    }
}

fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Откуда значение неизвестного.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// Задано уравнениями без свободных неизвестных.
    Proven,
    /// Взято догадкой (свободное) или выражено через догадки.
    Guessed,
    /// Догадка дала неправдоподобное значение — ответа нет.
    Unknown,
}

fn plausible(v: i64) -> bool {
    (0..=MAX_PURGE).contains(&v) && v % 4 == 0
}

/// Решить `eqs` (каждое — выражение `= 0`) по `n` неизвестным; свободные —
/// по `guess`. `None` — система несовместна, переполнилась или задала
/// неправдоподобное значение без всяких догадок. Иначе — значения и их
/// [`Known`]; если хоть одно значение — догадка, решение целиком (с
/// догадками) проверено подстановкой во все уравнения, а не сошлось —
/// догадки снимаются в [`Known::Unknown`], доказанные остаются.
fn solve(n: usize, eqs: &[Expr], guess: &[i64]) -> Option<(Vec<i64>, Vec<Known>)> {
    // Строки: коэффициенты и правая часть (`Σ k·p = -c`).
    let mut rows: Vec<Vec<Q>> = Vec::with_capacity(eqs.len());
    for e in eqs {
        let mut r = vec![Q(0, 1); n + 1];
        for &(v, k) in &e.terms {
            r[v] = Q::int(k);
        }
        r[n] = Q::int(e.c.checked_neg()?);
        rows.push(r);
    }
    let mut pivots: Vec<(usize, usize)> = Vec::new();
    let mut row = 0;
    for col in 0..n {
        let Some(p) = (row..rows.len()).find(|&r| !rows[r][col].zero()) else { continue };
        rows.swap(row, p);
        let lead = rows[row][col];
        for x in &mut rows[row] {
            *x = x.div(lead)?;
        }
        let pivot_row = rows[row].clone();
        for (r, cur) in rows.iter_mut().enumerate() {
            if r != row && !cur[col].zero() {
                let f = cur[col];
                for (x, &p) in cur.iter_mut().zip(&pivot_row) {
                    *x = x.sub(f.mul(p)?)?;
                }
            }
        }
        pivots.push((row, col));
        row += 1;
    }
    // Несовместная строка `0 = b ≠ 0`.
    if rows[row..].iter().any(|r| !r[n].zero()) {
        return None;
    }
    let mut vals = guess.to_vec();
    let mut known = vec![Known::Guessed; n];
    for &(r, col) in &pivots {
        let mut x = rows[r][n];
        let mut free_terms = false;
        for c in 0..n {
            if c != col && !rows[r][c].zero() {
                free_terms = true;
                x = x.sub(rows[r][c].mul(Q::int(guess[c]))?)?;
            }
        }
        let v = (x.1 == 1).then(|| i64::try_from(x.0).ok()).flatten();
        if free_terms {
            match v {
                Some(v) => vals[col] = v,
                None => known[col] = Known::Unknown,
            }
        } else {
            // Без догадок: дробное, огромное или неправдоподобное — система
            // описывает не этот стек.
            let v = v.filter(|&v| plausible(v))?;
            vals[col] = v;
            known[col] = Known::Proven;
        }
    }
    for (k, &v) in known.iter_mut().zip(&vals) {
        if *k == Known::Guessed && !plausible(v) {
            *k = Known::Unknown;
        }
    }
    let holds = known.iter().all(|&k| k != Known::Unknown)
        && eqs.iter().all(|e| {
            e.terms.iter().try_fold(e.c, |acc, &(v, k)| acc.checked_add(k.checked_mul(vals[v])?))
                == Some(0)
        });
    if !holds {
        for k in &mut known {
            if *k == Known::Guessed {
                *k = Known::Unknown;
            }
        }
    }
    Some((vals, known))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(c: i64, terms: &[(usize, i64)]) -> Expr {
        terms.iter().fold(Expr::constant(c), |x, &(v, k)| x.add_var(v, k))
    }

    #[test]
    fn a_loop_equation_fixes_one_purge_and_guesses_fill_the_rest() {
        // p0 + p1 = 12; догадки 4 и 8 — сходятся, но не заданы однозначно.
        let (v, k) = solve(2, &[e(-12, &[(0, 1), (1, 1)])], &[4, 8]).unwrap();
        assert_eq!(v, [4, 8]);
        assert_eq!(k, [Known::Guessed; 2], "one equation, two unknowns: neither is fixed");
        // Одно неизвестное — уравнение задаёт его.
        let (v, k) = solve(1, &[e(-8, &[(0, 1)])], &[0]).unwrap();
        assert_eq!((v, k), (vec![8], vec![Known::Proven]));
        // Догадки не сходятся с уравнением: доказанное остаётся, догадки — нет.
        let (v, k) = solve(3, &[e(-8, &[(0, 1)]), e(-12, &[(1, 1), (2, 1)])], &[0, 4, 16]).unwrap();
        assert_eq!(v[0], 8);
        assert_eq!(k, [Known::Proven, Known::Unknown, Known::Unknown], "p1 = 12 - 16 < 0");
    }

    #[test]
    fn an_inconsistent_or_implausible_system_has_no_answer() {
        assert!(solve(1, &[e(-8, &[(0, 1)]), e(-4, &[(0, 1)])], &[0]).is_none());
        assert!(solve(1, &[e(-6, &[(0, 1)])], &[0]).is_none(), "not a multiple of 4");
        assert!(solve(1, &[e(8, &[(0, 1)])], &[0]).is_none(), "negative purge");
        // Переполнение — отказ, не паника.
        let huge = e(i64::MAX, &[(0, i64::MAX), (1, i64::MAX)]);
        assert!(solve(2, &[huge.clone(), huge, e(i64::MIN, &[(1, 3)])], &[0, 0]).is_none());
    }
}
