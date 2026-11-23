//! Шаги 3 и 6 кадра: доступы к стеку, слоты и аргументы вызовов на стеке.

use smallvec::{SmallVec, smallvec};

use super::*;

mod index_sign;

// ── Шаги 3 и 6: доступы и слоты ──────────────────────────────────────────

/// Один доступ к кадру: `[SP_entry + offset]`, ширина, запись ли, и что
/// записано (`None` — константа или чтение).
struct Access {
    offset: i64,
    size: u32,
    write: bool,
    stored: Option<ValueId>,
    /// Адрес был `Indexed`: база `offset`, протяжённость неизвестна.
    indexed: bool,
    /// An `indexed` access proven to reach only at or above `offset`
    /// ([`index_sign`]): no byte below the base.
    above_only: bool,
    /// Возможный доступ через выбор ([`Choice`]).
    maybe: bool,
    /// Индекс в `Frame::calls` той точки вызова, которой **принадлежит**
    /// эта запись: первый `Call`/`CallInd` того же блока после неё. `None`
    /// — чтение или запись, за которой в блоке вызова нет.
    owner: Option<usize>,
}

/// Точка вызова, которой принадлежит каждая операция блока: первый
/// `Call`/`CallInd` после неё в том же блоке (R13, задача 5b).
///
/// Так и формулируется «запись сделана для этого вызова»: она стоит перед
/// ним в порядке исполнения и после предыдущей точки вызова того же блока
/// (или от начала блока, если предыдущей нет) — первый вызов **после**
/// записи и есть тот единственный, между которым и записью другого вызова
/// нет. Обход назад по блоку, по операции на операцию.
fn call_owners(b: &SsaBlock, index_of: &ImageHashMap<u64, usize>) -> Vec<Option<usize>> {
    let mut owners = vec![None; b.ops.len()];
    let mut next: Option<usize> = None;
    for (i, op) in b.ops.iter().enumerate().rev() {
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            next = index_of.get(&op.addr).copied();
        }
        owners[i] = next;
    }
    owners
}

fn accesses(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    choices: &[Choice],
    calls: &[CallSite],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Access> {
    let index_of: ImageHashMap<u64, usize> =
        calls.iter().enumerate().map(|(i, c)| (c.at, i)).collect();
    let mut sign: Option<index_sign::Sign> = None;
    let mut out = Vec::new();
    for b in &ssa.blocks {
        let owners = call_owners(b, &index_of);
        for (i, op) in b.ops.iter().enumerate() {
            let write = match op.code {
                OpCode::Load => false,
                OpCode::Store => true,
                _ => continue,
            };
            // Адрес возврата кладёт сам вызов — это не слот функции.
            if write
                && b.ops.get(i + 1).is_some_and(|n| {
                    matches!(n.code, OpCode::Call | OpCode::CallInd) && n.addr == op.addr
                })
            {
                continue;
            }
            let addr = value_in(op, 0);
            let choice = addr.and_then(|a| choice_of(choices, a.index()));
            let (offset, indexed) = match addr.map(|a| rel_of(rel, a)) {
                Some(Rel::Known(k)) => (k, false),
                Some(Rel::Indexed(k)) => (k, true),
                // Одно из известных мест кадра или чужая память: возможный
                // доступ в каждый слот-кандидат — ниже, вместо диагностики.
                Some(Rel::Lost) if choice.is_some() => (0, false),
                // Кадр, который ядро не может назвать, — это и есть потеря SP.
                Some(Rel::Lost) => {
                    diagnostics.push(Diagnostic {
                        kind: DiagnosticKind::FrameUnbalanced,
                        addr: op.addr,
                        message: "адрес получен из SP, но смещение потеряно".into(),
                    });
                    continue;
                }
                _ => continue,
            };
            let (size, stored) = if write {
                match op.inputs.get(1) {
                    Some(Operand::Value(v)) => (size_of(ssa, *v), Some(*v)),
                    Some(Operand::Const { size, .. }) => (Some(*size), None),
                    None => (None, None),
                }
            } else {
                (op.output.and_then(|o| size_of(ssa, o)), None)
            };
            let Some(size) = size else { continue };
            let above_only = indexed
                && choice.is_none()
                && addr.is_some_and(|a| {
                    sign.get_or_insert_with(|| index_sign::Sign::new(ssa, abi, rel, defs))
                        .above_only(a)
                });
            if let Some(c) = choice {
                // Возможная запись ничьей точке вызова не принадлежит и
                // ничего определённого в слот не кладёт: ни аргументом, ни
                // сохранением регистра слот из-за неё не станет.
                out.extend(c.offsets.iter().map(|&(offset, indexed)| Access {
                    offset,
                    size: u32::from(size),
                    write,
                    stored: None,
                    indexed,
                    above_only: false,
                    maybe: true,
                    owner: None,
                }));
                continue;
            }
            let owner = if write { owners[i] } else { None };
            out.push(Access {
                offset,
                size: u32::from(size),
                write,
                stored,
                indexed,
                above_only,
                maybe: false,
                owner,
            });
        }
    }
    out
}

/// Слот в сборке: интервал, счётчики, что в него писали (по записи) и каким
/// точкам вызова эти записи принадлежат.
struct Building {
    slot: Slot,
    stored: Vec<Option<ValueId>>,
    owners: Vec<usize>,
    /// Some access names the slot by an exact address (not `indexed`, not
    /// `maybe`).
    known: bool,
    /// What those exact-address writes store ([`Building::save_like`]).
    known_stored: Vec<Option<ValueId>>,
    /// Every exact-address write stores one callee-saved register's entry
    /// value: a save slot, whatever an indexed store merged into it.
    save_like: bool,
}

impl Building {
    /// A save ends no indexed object below the first data slot ([`reach`]).
    fn save(&self) -> bool {
        self.save_like || matches!(self.slot.kind, SlotKind::Saved { .. })
    }

    /// A slot of data — named by an exact address and no save.
    fn data(&self) -> bool {
        self.known && !self.save()
    }

    fn own(&mut self, owner: Option<usize>) {
        if let Some(o) = owner
            && !self.owners.contains(&o)
        {
            self.owners.push(o);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn slots(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    choices: &[Choice],
    defs: &[Option<(usize, usize)>],
    calls: &[CallSite],
    realign: Option<&Realign>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Slots {
    let mut accesses = accesses(ssa, abi, rel, defs, choices, calls, diagnostics);
    accesses.sort_by_key(|a| (a.offset, a.size));
    let indexed: Vec<(i64, bool, bool)> =
        accesses.iter().filter(|a| a.indexed).map(|a| (a.offset, a.write, a.above_only)).collect();
    let mut building: Vec<Building> = Vec::new();
    for a in accesses {
        let end = a.offset.saturating_add(i64::from(a.size));
        let known = !a.indexed && !a.maybe;
        match building.last_mut() {
            // Пересечение по байтам — тот же слот; соседство — нет.
            Some(last) if a.offset < last.slot.offset.saturating_add(i64::from(last.slot.size)) => {
                let last_end = last.slot.offset.saturating_add(i64::from(last.slot.size));
                last.slot.size = (end.max(last_end) - last.slot.offset) as u32;
                last.slot.indexed |= a.indexed;
                last.slot.maybe |= a.maybe;
                last.known |= known;
                if a.write {
                    last.slot.writes += 1;
                    last.stored.push(a.stored);
                    if known {
                        last.known_stored.push(a.stored);
                    }
                    last.own(a.owner);
                } else {
                    last.slot.reads += 1;
                }
            }
            _ => {
                let mut b = Building {
                    slot: Slot {
                        offset: a.offset,
                        size: a.size,
                        kind: SlotKind::Local,
                        reads: u32::from(!a.write),
                        writes: u32::from(a.write),
                        indexed: a.indexed,
                        maybe: a.maybe,
                        reached: false,
                    },
                    stored: if a.write { vec![a.stored] } else { Vec::new() },
                    owners: Vec::new(),
                    known,
                    known_stored: if a.write && known { vec![a.stored] } else { Vec::new() },
                    save_like: false,
                };
                if a.write {
                    b.own(a.owner);
                }
                building.push(b);
            }
        }
    }
    for b in &mut building {
        b.slot.kind = classify(ssa, abi, rel, defs, calls, &b.slot, &b.stored);
        b.save_like = saved_reg(ssa, abi, defs, &b.known_stored).is_some();
    }
    if reach(&mut building, &indexed, realign) {
        for b in &mut building {
            b.slot.kind = classify(ssa, abi, rel, defs, calls, &b.slot, &b.stored);
        }
    }
    let mut out = Slots { slots: Vec::with_capacity(building.len()), owners: Vec::new() };
    for b in building {
        out.slots.push(b.slot);
        out.owners.push(b.owners);
    }
    out
}

/// An `Indexed(k)` access (`[esp+ecx*4+k]`) touches an unknown element of
/// the object at `k`: each slot it may reach counts it as a read or a write
/// and is `reached`, so none of them looks unread (`Outgoing`, a dead store,
/// a tail call's argument) or exactly written. `indexed`: `(k, write, the
/// index is proven non-negative)`. Whether any slot changed.
///
/// Above `k` up to the top of its region — the return address (0) for the
/// locals, the aligned region's end in a realigned frame, none for the
/// incoming arguments — the bound the printer gives the object
/// (`c_print` `indexed_top`). A `Cookie` or the return address ends it; so
/// does a save slot above a slot of data ([`Building::data`]): no array
/// runs past a callee-saved save or the /GS cookie above it. Saves before
/// the first data slot do not: MSVC x86 /O2 pushes callee-saved registers
/// after `sub esp, N`, below the locals, and folds a negative displacement
/// into the base (`buf[i-2]` is `[esp+ecx*4]`), so `k` lies in or under the
/// save area and the array above it.
///
/// Below `k`, unless the index is proven non-negative ([`index_sign`]):
/// down to the region's bottom (the aligned region's end for the entry
/// region of a realigned frame), stopping at a save, a cookie or the return
/// address. A slot only written for a call (`Outgoing` with an owning call,
/// a pushed argument) is skipped: no C object holds the callee's arguments.
fn reach(
    building: &mut [Building],
    indexed: &[(i64, bool, bool)],
    realign: Option<&Realign>,
) -> bool {
    let mut changed = false;
    let aligned_end = realign.map(|r| r.base - r.align);
    for &(k, write, above_only) in indexed {
        let (lo, hi) = match aligned_end {
            Some(a) if k < a => (i64::MIN, a),
            Some(a) if k < 0 => (a, 0),
            Some(a) => (a, i64::MAX),
            None if k < 0 => (i64::MIN, 0),
            None => (i64::MIN, i64::MAX),
        };
        let mut mark = |b: &mut Building| {
            b.slot.reached = true;
            if write {
                b.slot.writes += 1;
            } else {
                b.slot.reads += 1;
            }
            changed = true;
        };
        let first = building.partition_point(|b| b.slot.offset <= k);
        let own = first.checked_sub(1);
        let mut seen = own.is_some_and(|i| building[i].data());
        for b in &mut building[first..] {
            if b.slot.offset >= hi
                || matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress)
            {
                break;
            }
            if b.save() {
                if seen {
                    break;
                }
                continue;
            }
            mark(b);
            seen = true;
        }
        if above_only {
            continue;
        }
        for b in building[..own.unwrap_or(0)].iter_mut().rev() {
            if b.slot.offset < lo
                || b.save()
                || matches!(b.slot.kind, SlotKind::Cookie | SlotKind::ReturnAddress)
            {
                break;
            }
            if b.slot.kind == SlotKind::Outgoing && !b.owners.is_empty() {
                continue;
            }
            mark(b);
        }
    }
    changed
}

/// The callee-saved register every value of `stored` is the entry value
/// of: the slot saves it ([`SlotKind::Saved`]).
fn saved_reg(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    stored: &[Option<ValueId>],
) -> Option<Varnode> {
    let mut saved = stored.iter().map(|s| s.and_then(|v| entry_register(ssa, abi, defs, v)));
    match saved.next() {
        Some(Some(reg)) if saved.all(|r| r == Some(reg)) && abi.is_nonvolatile(reg) => Some(reg),
        _ => None,
    }
}

fn classify(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    calls: &[CallSite],
    slot: &Slot,
    stored: &[Option<ValueId>],
) -> SlotKind {
    let ptr = i64::from(abi.ptr);
    if slot.offset == 0 && i64::from(slot.size) == ptr {
        return SlotKind::ReturnAddress;
    }
    let saved_reg = || saved_reg(ssa, abi, defs, stored);
    if slot.offset >= ptr {
        // Кадр соглашения не знает: Win64 при 64 битах, `Cdecl` при 32 — для
        // `Fastcall` индексы пересчитает `signature`.
        let conv = if abi.bits == 64 { Convention::Win64 } else { Convention::Cdecl };
        if let Some(index) = abi.stack_arg_index(conv, slot.offset) {
            return if conv == Convention::Win64 && slot.offset < 40 {
                // MSVC saves callee-saved registers in the home area
                // (`mov [rsp+18h], rbx`): a home slot every write of which
                // is a nonvolatile register's entry value holds that
                // register, and reading it back is no use of the parameter.
                match saved_reg() {
                    Some(reg) => SlotKind::Saved { reg },
                    None => SlotKind::Home { index },
                }
            } else {
                SlotKind::Arg { index }
            };
        }
    }
    if let Some(reg) = saved_reg() {
        return SlotKind::Saved { reg };
    }
    if stored.iter().flatten().any(|&v| is_cookie(ssa, rel, defs, v)) {
        return SlotKind::Cookie;
    }
    if slot.reads == 0 && calls.iter().any(|c| outgoing_area(c, abi).contains(&slot.offset)) {
        return SlotKind::Outgoing;
    }
    SlotKind::Local
}

/// Регистр, чьё входное значение — `v`: сам `Entry`-слот или (x86) его
/// младшие `ptr` байт через `SubPiece(_, 0)`.
fn entry_register(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
) -> Option<Varnode> {
    let d = ssa.values.get(v.index())?;
    if let (Origin::Entry, Location::Slot(r)) = (d.origin, d.location) {
        return Some(r);
    }
    let op = def_op(ssa, defs, v)?;
    if op.code == OpCode::SubPiece && const_in(op, 1) == Some(0) && d.size == abi.ptr {
        let inner = value_in(op, 0)?;
        let inner_def = ssa.values.get(inner.index())?;
        if let (Origin::Entry, Location::Slot(r)) = (inner_def.origin, inner_def.location) {
            return Some(r);
        }
    }
    None
}

/// `IntXor(a, b)`: один операнд — `Load` по константному адресу, другой —
/// `SP + k`.
fn is_cookie(ssa: &SsaFunc, rel: &[Rel], defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    if op.code != OpCode::IntXor {
        return false;
    }
    let (Some(a), Some(b)) = (value_in(op, 0), value_in(op, 1)) else { return false };
    let global = |v: ValueId| is_global_load(ssa, defs, v);
    let known = |v: ValueId| rel_of(rel, v).known().is_some();
    (global(a) && known(b)) || (global(b) && known(a))
}

/// `Load` по адресу-константе — прямо или через `Copy Const` (протяжка копий
/// складывает только копии значений, константа остаётся за `Copy`).
fn is_global_load(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    if op.code != OpCode::Load {
        return false;
    }
    match op.inputs.first() {
        Some(Operand::Const { .. }) => true,
        Some(Operand::Value(a)) => def_op(ssa, defs, *a).is_some_and(|d| {
            d.code == OpCode::Copy && matches!(d.inputs.first(), Some(Operand::Const { .. }))
        }),
        None => false,
    }
}

/// Область исходящих аргументов точки вызова: `[x + shadow, x + shadow +
/// 8·ptr)`, но не выше нуля; пустая, если SP в точке вызова неизвестен.
///
/// Восемь позиций — потолок на глаз, и у мелкого кадра он достаёт до чужого:
/// всё, что лежит по неотрицательному смещению, принадлежит **вызывающему**
/// — адрес возврата и аргументы, которые он нам передал (на Win64 ещё и их
/// домашние слоты). Исходящий аргумент всегда ниже нуля, потому что лежит в
/// собственном кадре функции. Без этой обрезки `main` из `calls-x64-Od`
/// объявлял домашний слот своего `argv` одиннадцатым аргументом первого же
/// вызова (R13, задача 5b).
fn outgoing_area(c: &CallSite, abi: &Abi) -> std::ops::Range<i64> {
    match c.sp {
        Some(x) => {
            let lo = x.saturating_add(abi.shadow);
            lo..lo.saturating_add(8 * i64::from(abi.ptr)).min(0)
        }
        None => 0..0,
    }
}

/// Куда указывают утёкшие адреса кадра: `rel` каждого значения,
/// производного от SP (`Known`, `Indexed`, `Lost`), которое записано в
/// память, ушло во вход вызова или встроенной операции или лежит в
/// регистре, кроме SP и указателя кадра (вызываемый читает регистры сам).
/// Грубо, в безопасную сторону: `lea rax, [rsp+…]` под адресацию — тоже
/// утечка. Пусто — на кадр не указывает ничто, кроме SP и FP.
///
/// `Lost` с кандидатами ([`Choice`]) утекает своими кандидатами, а не
/// `Lost`; и каждый доступ по такому адресу — тоже утечка его кандидатов:
/// граница утёкших адресов не выше ни одного места, которое функция могла
/// задеть через чужой указатель.
pub(crate) fn frame_escapes(ssa: &SsaFunc, abi: &Abi, rel: &[Rel], choices: &[Choice]) -> Vec<Rel> {
    let framed = |i: usize| -> SmallVec<[Rel; 2]> {
        match rel.get(i) {
            Some(Rel::Lost) => match choice_of(choices, i) {
                Some(c) => c.rels().collect(),
                None => smallvec![Rel::Lost],
            },
            Some(r @ (Rel::Known(_) | Rel::Indexed(_))) => smallvec![*r],
            _ => SmallVec::new(),
        }
    };
    let of = |o: &Operand| match o {
        Operand::Value(v) => framed(v.index()),
        Operand::Const { .. } => SmallVec::new(),
    };
    let mut out = Vec::new();
    for (i, def) in ssa.values.iter().enumerate() {
        if let Location::Slot(vn) = def.location
            && vn.space == vect_ir::Space::Register
            && vn.offset != abi.sp.offset
            && vn.offset != abi.fp.offset
        {
            out.extend(framed(i));
        }
    }
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        match op.code {
            OpCode::Store => out.extend(op.inputs.get(1).map(of).unwrap_or_default()),
            OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_) => {
                out.extend(op.inputs.iter().flat_map(of));
            }
            _ => {}
        }
        if matches!(op.code, OpCode::Load | OpCode::Store)
            && let Some(Operand::Value(a)) = op.inputs.first()
            && let Some(c) = choice_of(choices, a.index())
        {
            out.extend(c.rels());
        }
    }
    out
}

/// Исходящие аргументы точки вызова `call` (индекс в `Frame::calls`) — по
/// четырём условиям сразу (R13, задача 5b).
///
/// 1. Слот лежит в окне исходящих **этой** точки вызова.
/// 2. Запись в него принадлежит этой точке: сделана до неё и после
///    предыдущей точки вызова того же блока ([`call_owners`]). Одного окна
///    мало: у -Od окна соседних вызовов совпадают, а локальные вызывающего
///    попадают в них наравне с аргументами, и `count()` сигнатуры у всех
///    функций `calls-x64-Od` выходил 12 при настоящей арности 0–6.
/// 3. Функция слот не читает (`reads == 0`): исходящий аргумент вызывающему
///    больше не нужен, а локальная, которую он читает обратно, — нужна.
/// 4. Слот ниже любого утёкшего адреса в окне ([`frame_escapes`]): `lea r8,
///    [rsp+30h]` — объект, чей адрес передан, с неизвестной протяжённостью
///    вверх, а не аргументы 6 и 7 (`lua-x64-O2`: локальный `TValue`, и у
///    цели выходили лишние параметры с «дырой»). Утечка с потерянным
///    смещением (`Lost`) закрывает окно целиком.
///
/// Слот `Saved` — не аргумент: каждая запись в него — входное значение
/// сохраняемого регистра, мусор вызывающего. Функция, кончающаяся
/// невозвратным вызовом (`lua_error`), не снимает `push esi`/`push edi`, и
/// слоты сохранения над аргументами выглядели исходящими (`luaB_error`
/// давал `luaL_optinteger` шесть параметров вместо четырёх).
pub(super) fn stack_args(
    slots: &[Slot],
    owners: &[Vec<usize>],
    call: usize,
    c: &CallSite,
    abi: &Abi,
    escapes: &[Rel],
) -> Vec<StackArg> {
    let mut area = outgoing_area(c, abi);
    for e in escapes {
        match *e {
            Rel::Known(k) | Rel::Indexed(k) if area.contains(&k) => area.end = k,
            Rel::Lost => area.end = area.start,
            _ => {}
        }
    }
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    slots
        .iter()
        .zip(owners)
        .filter(|(s, o)| {
            !matches!(s.kind, SlotKind::ReturnAddress | SlotKind::Saved { .. })
                && !s.reached
                && s.writes > 0
                && s.reads == 0
                && area.contains(&s.offset)
                && o.contains(&call)
        })
        .map(|(s, _)| StackArg {
            index: ((s.offset - area.start) / ptr) as usize + base,
            size: u16::try_from(s.size).unwrap_or(u16::MAX),
        })
        .collect()
}
