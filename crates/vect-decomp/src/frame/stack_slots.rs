//! Шаги 3 и 6 кадра: доступы к стеку, слоты и аргументы вызовов на стеке.

use smallvec::{SmallVec, smallvec};

use super::*;

mod index_sign;
mod reach;
mod roles;
mod sp_floor;

pub use reach::IndexedObject;
use reach::reach;
use roles::Role;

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
    /// A `push` stores it ([`pushed`]).
    pushed: bool,
    /// The instruction.
    at: u64,
    /// x86, an exact `indexed` access: a lower bound of the SP before it,
    /// from entry ([`sp_floor`]) — no object reaches below it.
    floor: Option<i64>,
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

#[allow(clippy::too_many_arguments)]
fn accesses(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    choices: &[Choice],
    calls: &[CallSite],
    meter: &mut Meter,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Access> {
    let index_of: ImageHashMap<u64, usize> =
        calls.iter().enumerate().map(|(i, c)| (c.at, i)).collect();
    let mut sign: Option<index_sign::Sign> = None;
    let mut out = Vec::new();
    let mut entries: Option<Vec<Option<i64>>> = None;
    for (bi, b) in ssa.blocks.iter().enumerate() {
        let owners = call_owners(b, &index_of);
        let mut sp: Option<Vec<Option<i64>>> = None;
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
                    pushed: false,
                    at: op.addr,
                    floor: None,
                    owner: None,
                }));
                continue;
            }
            let owner = if write { owners[i] } else { None };
            let push = addr.is_some_and(|a| pushed(ssa, abi, defs, a, op.addr));
            let floor = (indexed && abi.bits == 32)
                .then(|| {
                    let entries = entries.get_or_insert_with(|| {
                        // Out of budget: no floor — the walk goes down to
                        // whatever lies below, the safe answer.
                        sp_floor::sp_entries(ssa, abi, rel, defs, meter).unwrap_or_else(|e| {
                            diagnostics.push(Diagnostic {
                                kind: DiagnosticKind::BudgetExhausted,
                                addr: ssa.entry_addr,
                                message: format!("кадр: нижняя граница SP не посчитана: {e}"),
                            });
                            vec![None; ssa.blocks.len()]
                        })
                    });
                    sp.get_or_insert_with(|| sp_floor::sp_before(ssa, abi, rel, bi, entries[bi]))[i]
                })
                .flatten();
            out.push(Access {
                offset,
                size: u32::from(size),
                write,
                stored,
                indexed,
                above_only,
                maybe: false,
                pushed: push,
                at: op.addr,
                floor,
                owner,
            });
        }
    }
    out
}

/// Слоты кадра и, по тому же индексу, точки вызова, которым принадлежат
/// записи в каждый слот (R13). Отдельной парой, а не полем [`Slot`]: это
/// внутренняя связь доступа с вызовом, а не свойство слота, о котором
/// рассказывают наружу. `indexed` — the object of each indexed base
/// ([`reach()`]).
pub(super) struct Slots {
    pub(super) slots: Vec<Slot>,
    pub(super) owners: Vec<Vec<usize>>,
    pub(super) indexed: Vec<IndexedObject>,
}

/// The address `v` of a store at instruction `at` is the SP the same
/// instruction set — a `push`: the SP version itself, or (x86) its low
/// `SubPiece(_, 0)`, or a copy of either (`push` stores through a copy of
/// the new SP). `mov [esp], x` stores at an older SP: no push.
fn pushed(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    mut v: ValueId,
    at: u64,
) -> bool {
    for _ in 0..4 {
        let op = def_op(ssa, defs, v);
        if ssa.values.get(v.index()).is_some_and(|d| d.location == Location::Slot(abi.sp)) {
            return op.is_some_and(|o| o.addr == at);
        }
        let Some(op) = op else { return false };
        let low = op.code == OpCode::SubPiece && const_in(op, 1) == Some(0);
        match value_in(op, 0) {
            Some(w) if op.code == OpCode::Copy || low => v = w,
            _ => return false,
        }
    }
    false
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
    /// Exact-address reads (not `indexed`, not `maybe`), but for a cleanup
    /// `pop` after a call (`calls::cleanup_after`): that loads the call's
    /// argument back, and a local it frees is read nowhere else.
    known_reads: u32,
    /// Some exact-address write has no owning call ([`call_owners`]).
    unowned: bool,
    /// Every exact-address write is a `push` ([`pushed`]).
    pushed: bool,
    /// Indexed reads and writes merged into the slot (their base lies in
    /// it): a proven argument gives the reads back ([`reach()`]).
    indexed_reads: u32,
    indexed_writes: u32,
    /// The owners of the writes an x87 load read back ([`SsaFunc::spills`]).
    spills: Vec<Option<usize>>,
    /// What the other writes store.
    plain: Vec<Option<ValueId>>,
    /// What the slot is to an indexed object's walk ([`roles::roles`]);
    /// set only when the function has an indexed access.
    role: Role,
}

impl Building {
    /// A save ends no indexed object below the first data slot ([`reach()`]).
    fn save(&self) -> bool {
        self.save_like || matches!(self.slot.kind, SlotKind::Saved { .. })
    }

    /// One past the slot's last byte.
    fn end(&self) -> i64 {
        self.slot.offset.saturating_add(i64::from(self.slot.size))
    }

    /// `push ecx` makes room for a local as short as it can: what it stores is
    /// the caller's. A number an x87 load read back from that place later shows
    /// that it outlives the call after the `push`: a local, not its argument.
    /// A place pushed again is another argument each time.
    fn disown_reserved(&mut self, entry: impl Fn(ValueId) -> bool) {
        if !matches!(self.plain[..], [Some(v)] if entry(v)) {
            return;
        }
        let spills = &self.spills;
        self.owners.retain(|&c| spills.iter().all(|&s| s == Some(c)));
        if self.owners.is_empty() && self.slot.kind == SlotKind::Outgoing {
            self.slot.kind = SlotKind::Local;
        }
    }

    fn own(&mut self, owner: Option<usize>) {
        if let Some(o) = owner
            && !self.owners.contains(&o)
        {
            self.owners.push(o);
        }
    }
}

/// `(calls, escapes, pops)`: the call sites, the escaped frame addresses
/// ([`frame_escapes`]), which bound each call's arguments ([`stack_args`]),
/// and the instructions of the cleanup `pop`s (`calls::call_sites`).
#[allow(clippy::too_many_arguments)]
pub(super) fn slots(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    choices: &[Choice],
    defs: &[Option<(usize, usize)>],
    (calls, escapes, pops): (&[CallSite], &[Rel], &[u64]),
    realign: Option<&Realign>,
    meter: &mut Meter,
    diagnostics: &mut Vec<Diagnostic>,
) -> Slots {
    let mut accesses = accesses(ssa, abi, rel, defs, choices, calls, meter, diagnostics);
    accesses.sort_by_key(|a| (a.offset, a.size));
    let indexed: Vec<reach::Reach> = accesses
        .iter()
        .filter(|a| a.indexed)
        .map(|a| reach::Reach {
            base: a.offset,
            write: a.write,
            above_only: a.above_only,
            floor: a.floor,
        })
        .collect();
    let mut building: Vec<Building> = Vec::new();
    for a in accesses {
        let end = a.offset.saturating_add(i64::from(a.size));
        let known = !a.indexed && !a.maybe;
        let known_read = known && !a.write && pops.binary_search(&a.at).is_err();
        let spill = known && a.write && !a.pushed && ssa.spills.binary_search(&a.at).is_ok();
        match building.last_mut() {
            // Пересечение по байтам — тот же слот; соседство — нет.
            Some(last) if a.offset < last.slot.offset.saturating_add(i64::from(last.slot.size)) => {
                let last_end = last.slot.offset.saturating_add(i64::from(last.slot.size));
                last.slot.size = (end.max(last_end) - last.slot.offset) as u32;
                last.slot.indexed |= a.indexed;
                last.slot.maybe |= a.maybe;
                last.known |= known;
                let direct = a.indexed && !a.maybe;
                last.indexed_reads += u32::from(direct && !a.write);
                last.indexed_writes += u32::from(direct && a.write);
                if a.write {
                    last.slot.writes += 1;
                    last.stored.push(a.stored);
                    if known {
                        last.known_stored.push(a.stored);
                        last.unowned |= a.owner.is_none();
                        last.pushed &= a.pushed;
                    }
                    if spill {
                        last.spills.push(a.owner);
                    } else {
                        last.plain.push(a.stored);
                    }
                    last.own(a.owner);
                } else {
                    last.slot.reads += 1;
                    last.known_reads += u32::from(known_read);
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
                    known_reads: u32::from(known_read),
                    unowned: a.write && known && a.owner.is_none(),
                    pushed: !(a.write && known) || a.pushed,
                    indexed_reads: u32::from(a.indexed && !a.maybe && !a.write),
                    indexed_writes: u32::from(a.indexed && !a.maybe && a.write),
                    spills: if spill { vec![a.owner] } else { Vec::new() },
                    plain: if a.write && !spill { vec![a.stored] } else { Vec::new() },
                    role: Role::Bytes,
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
    if !indexed.is_empty() {
        roles::roles(&mut building, calls, &call_blocks(ssa, calls), abi, escapes);
    }
    let (changed, objects) = reach(&mut building, &indexed, realign);
    if changed {
        for b in &mut building {
            b.slot.kind = classify(ssa, abi, rel, defs, calls, &b.slot, &b.stored);
        }
    }
    let mut out =
        Slots { slots: Vec::with_capacity(building.len()), owners: Vec::new(), indexed: objects };
    for mut b in building {
        if !b.spills.is_empty() {
            b.disown_reserved(|v| entry_register(ssa, abi, defs, v).is_some());
        }
        out.slots.push(b.slot);
        out.owners.push(b.owners);
    }
    out
}

/// The SSA block of each call of `calls` (by index), `usize::MAX` for one
/// the blocks do not hold.
fn call_blocks(ssa: &SsaFunc, calls: &[CallSite]) -> Vec<usize> {
    let index_of: ImageHashMap<u64, usize> =
        calls.iter().enumerate().map(|(i, c)| (c.at, i)).collect();
    let mut out = vec![usize::MAX; calls.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for op in b.ops.iter().filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd)) {
            if let Some(&c) = index_of.get(&op.addr) {
                out[c] = bi;
            }
        }
    }
    out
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

/// The outgoing area of `c` ([`outgoing_area`]) below every escaped address
/// in it (condition 4 of [`stack_args`]): empty after an escape with a lost
/// offset.
fn argument_area(c: &CallSite, abi: &Abi, escapes: &[Rel]) -> std::ops::Range<i64> {
    let mut area = outgoing_area(c, abi);
    for e in escapes {
        match *e {
            Rel::Known(k) | Rel::Indexed(k) if area.contains(&k) => area.end = k,
            Rel::Lost => area.end = area.start,
            _ => {}
        }
    }
    area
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
    let area = argument_area(c, abi, escapes);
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
