//! Свёртка условий (спек §6.2): обратная таблица `control::condition`.
//!
//! Лифтер пишет флаги `cmp a, b` (и `sub`, `dec`, `cmpxchg`, `cmps`/`scas`)
//! одной формулой: `t = IntSub(a, b)`, `ZF = IntEqual(t, 0)`,
//! `SF = IntSLess(t, 0)`, `CF = IntLess(a, b)`, `OF = IntSBorrow(a, b)`; а
//! условие перехода собирает из них — `jl` читает `SF != OF`. Здесь эти
//! формулы разбираются назад: `SF != OF` — это `a <s b`, и так по всей
//! таблице.
//!
//! Правило одно: все флаги шаблона обязаны быть версиями от **одного и
//! того же** `t` — одной инструкции. `SF` от `cmp` и `OF` от следующего
//! `rol` — не условие, а совпадение, и его трогать нельзя (мутационные
//! ворота в `oracle2_test.rs`).

use rustc_hash::FxHashMap;
use smallvec::smallvec;
use vect_ir::{ImageHashMap, Location, OpCode, Operand, Origin, SsaFunc, SsaOp, ValueId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    Zf,
    Sf,
    Cf,
    Of,
}

/// `cmp`-цепочка, от которой определён флаг: `t = IntSub(a, b)`; `sub` —
/// само `t`, ключ цепочки. Два флага «от одного t» — с одним `sub`.
#[derive(Debug, Clone, Copy)]
struct Cmp {
    a: Operand,
    b: Operand,
    sub: ValueId,
}

/// Во что свёрнута операция этим проходом: код, операнды и ключ цепочки.
#[derive(Debug, Clone, Copy)]
struct Folded {
    code: OpCode,
    a: Operand,
    b: Operand,
    sub: ValueId,
}

/// Свернуть условия: флаговые выражения от одной `IntSub`-цепочки — в одно
/// сравнение её операндов.
///
/// Замена — **на месте**, тем же выходным значением: все читатели
/// сохраняются, ничего не вставляется и не сдвигается. Операнды `a`, `b` —
/// входы `IntSub`, определённые раньше любого флага этой цепочки, а значит
/// раньше любого её читателя: ставить их на место читателя законно.
///
/// Прямое чтение `ZF`/`CF` — `je`, `jb`, `setz`, `adc` после `cmp` — не
/// шаблон над операцией, а чтение самого флага; такому флагу заводится
/// безымянный двойник (`Location::Scratch`) с формулой через операнды —
/// `a == b`, `a < b`, — сразу после определения, и читатели переводятся на
/// него. Само определение флага остаётся — его снимет DCE, если больше
/// никто не читает; `pushf` тоже читает двойник, и ZF/CF от `cmp` перед ним
/// умирают: слово флагов собирается из тех же `a == b` и `a < b`.
/// `SF`/`OF`/`PF` двойников не получают — `js`, `jo`, `jp` читают флаг по
/// праву, короче через операнды он не пишется. И `ZF` от `test`/`and`
/// (`t = IntAnd`) — тоже: `IntEqual(t, 0)` уже минимально, двойник был бы
/// копией той же формулы, — а отличить его от `PF = IntEqual(IntAnd(…, 1),
/// 0)` раскладка регистров не даёт: имён у флагов в ней нет.
///
/// Проход идёт по операциям в порядке блока, и свёрнутая операция стоит
/// раньше читателя (`BoolOr` над `IntNotEqual` — одна инструкция), так что
/// одного обхода хватает; на всякий случай — до неподвижной точки, но не
/// больше трёх обходов.
pub fn fold_conditions(f: &mut SsaFunc) {
    let source = flag_sources(f);
    if source.is_empty() {
        return;
    }
    let cmp_of = |v: ValueId, flag: Flag| match source.get(&v) {
        Some((fl, c)) if *fl == flag => Some(*c),
        _ => None,
    };

    let mut folded: FxHashMap<ValueId, Folded> = FxHashMap::default();
    for _ in 0..3 {
        let mut changed = false;
        for b in &mut f.blocks {
            for op in &mut b.ops {
                let Some(out) = op.output else { continue };
                let r = match (op.code, op.inputs.as_slice()) {
                    // SF != OF → a <s b (jl).
                    (OpCode::IntNotEqual, [Operand::Value(x), Operand::Value(y)]) => {
                        match (cmp_of(*x, Flag::Sf), cmp_of(*y, Flag::Of)) {
                            (Some(s), Some(o)) if s.sub == o.sub => {
                                Some(Folded { code: OpCode::IntSLess, a: s.a, b: s.b, sub: s.sub })
                            }
                            _ => None,
                        }
                    }
                    // SF == OF → b <=s a (jge).
                    (OpCode::IntEqual, [Operand::Value(x), Operand::Value(y)]) => {
                        match (cmp_of(*x, Flag::Sf), cmp_of(*y, Flag::Of)) {
                            (Some(s), Some(o)) if s.sub == o.sub => Some(Folded {
                                code: OpCode::IntSLessEqual,
                                a: s.b,
                                b: s.a,
                                sub: s.sub,
                            }),
                            _ => None,
                        }
                    }
                    // (a <s b) | ZF → a <=s b (jle); CF | ZF → a <= b (jbe).
                    (OpCode::BoolOr, [Operand::Value(x), Operand::Value(y)]) => {
                        match (folded.get(x), cmp_of(*x, Flag::Cf), cmp_of(*y, Flag::Zf)) {
                            (Some(l), _, Some(z))
                                if l.code == OpCode::IntSLess && l.sub == z.sub =>
                            {
                                Some(Folded { code: OpCode::IntSLessEqual, ..*l })
                            }
                            (None, Some(c), Some(z)) if c.sub == z.sub => Some(Folded {
                                code: OpCode::IntLessEqual,
                                a: c.a,
                                b: c.b,
                                sub: c.sub,
                            }),
                            _ => None,
                        }
                    }
                    // !(a <= b) → b < a (jg, ja); !ZF → a != b (jne).
                    // !CF (jae) — не шаблон: остаётся `BoolNot` над
                    // двойником `a < b`, как в брифе.
                    (OpCode::BoolNot, [Operand::Value(x)]) => {
                        match (folded.get(x), cmp_of(*x, Flag::Zf)) {
                            (Some(l), _) if l.code == OpCode::IntSLessEqual => {
                                Some(Folded { code: OpCode::IntSLess, a: l.b, b: l.a, sub: l.sub })
                            }
                            (Some(l), _) if l.code == OpCode::IntLessEqual => {
                                Some(Folded { code: OpCode::IntLess, a: l.b, b: l.a, sub: l.sub })
                            }
                            (None, Some(z)) => Some(Folded {
                                code: OpCode::IntNotEqual,
                                a: z.a,
                                b: z.b,
                                sub: z.sub,
                            }),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if let Some(r) = r {
                    op.code = r.code;
                    op.inputs = smallvec![r.a, r.b];
                    folded.insert(out, r);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    twin_direct_reads(f, &source);
}

/// Флаги `cmp`-цепочек: `ValueId` → какой флаг и от какой цепочки.
///
/// Флаг — только выход во флаг-слот: та же формула с выходом во временную
/// — не флаг, её читатель и так читает формулу, а не регистр.
fn flag_sources(f: &SsaFunc) -> FxHashMap<ValueId, (Flag, Cmp)> {
    // `t` по значению — и `IntSub` по инструкции: CF/OF читают `a`, `b`
    // сами, а не через `t`, и «тот же t» для них — `IntSub` той же
    // инструкции с теми же операндами.
    //
    // «Те же» — не обязательно те же значения: чтение части регистра
    // (`eax`, `cl`) построитель заводит как `SubPiece(rax, 0)` на каждое
    // чтение, и у `IntSub` и `IntLess` одного `cmp eax, 8` операнды —
    // разные значения одной формулы. Такие операнды сравниваются по
    // формуле: тот же полный регистр, то же смещение, та же ширина.
    let mut subs: FxHashMap<ValueId, Cmp> = FxHashMap::default();
    let mut subs_at: ImageHashMap<u64, Vec<Cmp>> = ImageHashMap::default();
    let mut piece_of: FxHashMap<ValueId, (ValueId, u64, u16)> = FxHashMap::default();
    for b in &f.blocks {
        for op in &b.ops {
            let Some(out) = op.output else { continue };
            match (op.code, op.inputs.as_slice()) {
                (OpCode::IntSub, &[a, bb]) => {
                    let c = Cmp { a, b: bb, sub: out };
                    subs.insert(out, c);
                    subs_at.entry(op.addr).or_default().push(c);
                }
                (OpCode::SubPiece, &[Operand::Value(whole), Operand::Const { value, .. }]) => {
                    piece_of.insert(out, (whole, value, f.values[out.index()].size));
                }
                _ => {}
            }
        }
    }
    let is_flag = |v: ValueId| match f.values[v.index()].location {
        Location::Slot(slot) => f.layout.is_flag(slot),
        Location::Scratch => false,
    };
    let zero = |o: &Operand| matches!(o, Operand::Const { value: 0, .. });
    let same_operand = |x: Operand, y: Operand| match (x, y) {
        _ if x == y => true,
        (Operand::Value(x), Operand::Value(y)) => match (piece_of.get(&x), piece_of.get(&y)) {
            (Some(px), Some(py)) => px == py,
            _ => false,
        },
        _ => false,
    };
    let same_instruction = |addr: u64, a: Operand, b: Operand| {
        subs_at.get(&addr)?.iter().find(|c| same_operand(c.a, a) && same_operand(c.b, b)).copied()
    };

    let mut source = FxHashMap::default();
    for b in &f.blocks {
        for op in &b.ops {
            let Some(out) = op.output else { continue };
            if !is_flag(out) {
                continue;
            }
            let src = match (op.code, op.inputs.as_slice()) {
                (OpCode::IntEqual, [Operand::Value(t), z]) if zero(z) => {
                    subs.get(t).map(|c| (Flag::Zf, *c))
                }
                (OpCode::IntSLess, [Operand::Value(t), z]) if zero(z) => {
                    subs.get(t).map(|c| (Flag::Sf, *c))
                }
                (OpCode::IntLess, &[a, bb]) => {
                    same_instruction(op.addr, a, bb).map(|c| (Flag::Cf, c))
                }
                (OpCode::IntSBorrow, &[a, bb]) => {
                    same_instruction(op.addr, a, bb).map(|c| (Flag::Of, c))
                }
                _ => None,
            };
            if let Some(src) = src {
                source.insert(out, src);
            }
        }
    }
    source
}

/// Двойник, который предстоит вставить: за какой `IntSub` (блок, место),
/// какому флагу, с каким кодом и операндами.
struct Twin {
    at: (usize, usize),
    flag: ValueId,
    code: OpCode,
    cmp: Cmp,
    addr: u64,
}

/// Каждому `ZF`/`CF` с известной формулой, который всё ещё кто-то читает
/// (после свёртки шаблонов — прямые читатели: переход, `setcc`, выбор
/// `cmov`, `adc`, φ), — двойник с формулой через операнды, и читатели
/// переводятся на него.
///
/// Двойник встаёт сразу после `IntSub` цепочки (`c.sub`), а не после
/// определения флага: его входы — операнды `IntSub`, и после неё они
/// определены заведомо, а в каком порядке лифтер пишет флаги одной
/// инструкции относительно `IntSub` — дело лифтера, не прохода. Флаг
/// читается позже своей `IntSub` в любом случае, так что читатели
/// двойника стоят после него.
///
/// `live_out_candidates` не трогается — там версия слота, а двойник слотом
/// не является; DCE выбросит запись, если определение флага умрёт.
fn twin_direct_reads(f: &mut SsaFunc, source: &FxHashMap<ValueId, (Flag, Cmp)>) {
    let mut uses = vec![0u32; f.values.len()];
    for b in &f.blocks {
        for phi in &b.phis {
            for &(_, v) in &phi.args {
                uses[v.index()] += 1;
            }
        }
        for op in &b.ops {
            for input in &op.inputs {
                if let Operand::Value(v) = input {
                    uses[v.index()] += 1;
                }
            }
        }
    }

    // Где стоит каждая `IntSub`: блок и место в нём.
    let mut sub_at: FxHashMap<ValueId, (usize, usize)> = FxHashMap::default();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, op) in b.ops.iter().enumerate() {
            if let (OpCode::IntSub, Some(out)) = (op.code, op.output) {
                sub_at.insert(out, (bi, i));
            }
        }
    }

    // Сначала все двойники, потом вставка — по убыванию места, чтобы
    // вставленное не сдвигало места ещё не вставленных.
    let mut planned: Vec<Twin> = Vec::new();
    for b in &f.blocks {
        for op in &b.ops {
            let Some(out) = op.output else { continue };
            if uses[out.index()] == 0 {
                continue;
            }
            let (code, c) = match source.get(&out) {
                Some((Flag::Zf, c)) => (OpCode::IntEqual, *c),
                Some((Flag::Cf, c)) => (OpCode::IntLess, *c),
                _ => continue,
            };
            let at = *sub_at.get(&c.sub).expect("IntSub цепочки на месте: свёртка её не трогает");
            planned.push(Twin { at, flag: out, code, cmp: c, addr: op.addr });
        }
    }
    if planned.is_empty() {
        return;
    }
    planned.sort_by_key(|t| t.at);
    let mut twin_of: FxHashMap<ValueId, ValueId> = FxHashMap::default();
    for Twin { at: (bi, i), flag, code, cmp, addr } in planned.into_iter().rev() {
        let size = f.values[flag.index()].size;
        let twin = f.new_value(Location::Scratch, size, Origin::Op);
        let inputs = smallvec![cmp.a, cmp.b];
        f.blocks[bi].ops.insert(i + 1, SsaOp { code, output: Some(twin), inputs, addr });
        twin_of.insert(flag, twin);
    }
    for b in &mut f.blocks {
        for phi in &mut b.phis {
            for (_, arg) in &mut phi.args {
                if let Some(&t) = twin_of.get(arg) {
                    *arg = t;
                }
            }
        }
        for op in &mut b.ops {
            for input in &mut op.inputs {
                if let Operand::Value(v) = input
                    && let Some(&t) = twin_of.get(v)
                {
                    *v = t;
                }
            }
        }
    }
}
