//! Удаление мёртвого кода (спек §6.3).

use std::convert::Infallible;

use smallvec::SmallVec;
use vect_ir::{
    ImageHashMap, ImageHashSet, Location, OpCode, Operand, Origin, Space, SsaBlock, SsaFunc,
    ValueId, Varnode,
};

mod traps;

/// Живы: `Store`, передачи управления, `Load` (может дать ошибку страницы),
/// `Intrinsic` (побочные эффекты неизвестны) — и значения нефлаговых слотов,
/// достигающие каждой **точки выхода**: операции, которая может отдать
/// управление наружу функции (`Call`/`CallInd`, `Return`, `BranchInd`,
/// `Branch`/`CBranch` на адрес не из начал блоков), где бы в блоке она ни
/// стояла, — и конца блока, который может провалиться наружу. Флаги в этих
/// точках мертвы по ABI. Всё недостижимое от живых по входам — удаляется:
/// операции без эффекта с мёртвым выходом и φ, которых никто не читает.
///
/// Точка выхода — операция, а не блок: `call` завершает инструкцию, не
/// блок, и регистр, перезаписанный после вызова, в конце блока несёт уже
/// другую версию — а вызываемый видел прежнюю; а `CBranch`, уводящий наружу,
/// у `rep` стоит *первой* операцией блока витка. Оракул 2 останавливается
/// на уходе наружу и сравнивает регистры именно там.
///
/// Какие версии достигают точки — считает `EscapeWalk::visit_block`: по блоку, от
/// **объединения** `live_out_candidates` всех предшественников. φ здесь
/// заводится только на чтение (Braun), и без φ версии предшественников
/// *не* обязаны совпадать: если первое обращение блока к слоту — запись
/// после вызова, φ нет, а вызов видит версию того предшественника, откуда
/// пришли. Объединение держит их все — больше, чем нужно на каждом
/// отдельном пути, но ровно столько, сколько требует сквозная запись
/// исполнителя: версия слота — определение, которое пишет регистр.
///
/// Операция с эффектом остаётся, даже если её выход мёртв: `Load` в
/// значение, которое никто не читает, всё равно может отказать по странице,
/// и оракул сравнивает отказы. Так же деление, которое может отказать
/// (`#DE`), — если в блоке не живо равное ему без эффекта между ними
/// (модуль `traps`).
///
/// Вызов остаётся всегда, а его значения (`Origin::Call`) — как обычные:
/// версия волатильного слота после вызова живёт, если её кто-то читает или
/// она доходит до точки выхода, и удаляется иначе — флаги после вызова
/// мертвы, как флаги везде. После вызова текущая версия каждого
/// волатильного слота — его `Call`-значение, и именно оно, а не версия до
/// вызова, укореняется на следующей точке выхода.
///
/// После прохода `values` перенумерованы (`SsaFunc::compact`), и
/// `live_out_candidates` **неполон**: записи про удалённые значения
/// выброшены — флаги и версии, не дошедшие ни до одной точки выхода.
///
/// Возвращает карту перенумерации `compact`: старый `ValueId` → новый, `None`
/// у удалённых. Читают её ворота переписи (`ssa-census`): они проверяют по
/// версиям *до* прохода, что достигающие вызова определения выжили.
pub fn eliminate_dead(f: &mut SsaFunc) -> Vec<Option<ValueId>> {
    let n = f.values.len();
    let mut live = vec![false; n];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |v: ValueId, live: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if !live[v.index()] {
            live[v.index()] = true;
            work.push(v);
        }
    };

    // 1. Корни.
    let mut free = |_| Ok::<(), Infallible>(());
    let escapes = EscapeWalk::new(f, &mut free).unwrap_or_else(|e| match e {});
    for b in &f.blocks {
        for op in &b.ops {
            if !has_effect(op.code) {
                continue;
            }
            for input in &op.inputs {
                if let Operand::Value(v) = input {
                    mark(*v, &mut live, &mut work);
                }
            }
            if let Some(o) = op.output {
                mark(o, &mut live, &mut work);
            }
        }
        escapes
            .visit_block(b, &mut free, &mut |v| mark(v, &mut live, &mut work))
            .unwrap_or_else(|e| match e {});
    }

    // 2. Замыкание по входам операций и аргументам φ. Деление, которое может
    // отказать, — эффект, пока равное (та же знаковость, те же входы) в
    // том же блоке не живо без эффекта между ними: `div` даёт частное и
    // остаток, и обычно читают одно из них. Мёртвы оба — живо первое
    // ([`traps::trapping_division_roots`]).
    let def_inputs = index_defs(f);
    loop {
        while let Some(v) = work.pop() {
            for &u in &def_inputs[v.index()] {
                mark(u, &mut live, &mut work);
            }
        }
        for v in traps::trapping_division_roots(f, &live) {
            mark(v, &mut live, &mut work);
        }
        if work.is_empty() {
            break;
        }
    }

    // 3. Удаление — и перенумерация: определения, оставшиеся без операции
    // или φ, выбрасываются из `values`.
    let mut defined = vec![false; n];
    for b in &mut f.blocks {
        b.ops.retain(|op| has_effect(op.code) || op.output.is_some_and(|o| live[o.index()]));
        b.phis.retain(|p| live[p.output.index()]);
        for op in &b.ops {
            if let Some(o) = op.output {
                defined[o.index()] = true;
            }
        }
        for p in &b.phis {
            defined[p.output.index()] = true;
        }
    }
    let removed: Vec<bool> = f
        .values
        .iter()
        .enumerate()
        .map(|(i, d)| match d.origin {
            Origin::Entry => false,
            // Вызов остаётся (`has_effect`), так что живое значение вызова
            // определено; мёртвое — выбрасывается, как мёртвый выход.
            Origin::Call { .. } => !live[i],
            Origin::Op | Origin::Phi => !defined[i],
        })
        .collect();
    // ENG-10: удалённое значение, которое ещё читают, — ошибка этого
    // прохода. В debug — паника (тесты её ловят), в release — функция
    // остаётся без перенумерации, а не роняет анализ всего образа.
    match f.try_compact(&removed) {
        Ok(remap) => remap,
        Err(e) => {
            if cfg!(debug_assertions) {
                panic!("{e}");
            }
            f.try_compact(&[]).unwrap_or_default()
        }
    }
}

/// Операция, которую нельзя удалить независимо от того, читают ли её выход.
fn has_effect(c: OpCode) -> bool {
    if let OpCode::Intrinsic(id) = c {
        return !vect_lift::x86::is_value(id);
    }
    matches!(
        c,
        OpCode::Store
            | OpCode::Load
            | OpCode::Branch
            | OpCode::CBranch
            | OpCode::BranchInd
            | OpCode::Call
            | OpCode::CallInd
            | OpCode::Return
    )
}

/// Visit slot versions DCE conservatively keeps at possible architectural
/// escapes: before a call, return or transfer that may leave the function,
/// and at a block end that may fall through outside it.
///
/// These are liveness candidates, not evidence that an ABI argument is read.
/// A value can be visited more than once. Call order is not specified.
///
/// # Errors
///
/// Propagates the first error from `spend`. Visits made before that error
/// do not describe the complete escape set.
pub fn visit_architectural_escape_values<E>(
    f: &SsaFunc,
    mut spend: impl FnMut(u64) -> Result<(), E>,
    mut visit: impl FnMut(ValueId),
) -> Result<(), E> {
    let escapes = EscapeWalk::new(f, &mut spend)?;
    for b in &f.blocks {
        escapes.visit_block(b, &mut spend, &mut visit)?;
    }
    Ok(())
}

fn units(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

struct EscapeWalk<'a> {
    f: &'a SsaFunc,
    starts: ImageHashSet<u64>,
    call_results: ImageHashMap<u64, Vec<ValueId>>,
    flags: ImageHashSet<Varnode>,
}

impl<'a> EscapeWalk<'a> {
    fn new<E>(f: &'a SsaFunc, spend: &mut impl FnMut(u64) -> Result<(), E>) -> Result<Self, E> {
        spend(units(f.blocks.len()))?;
        let starts = f.blocks.iter().map(|b| b.start).collect();
        spend(units(f.values.len()))?;
        let call_results = f.call_results();
        let slots = f.layout.slots();
        // is_flag scans a subset of slots; pay that bound once rather
        // than repeat the linear lookup at every escape.
        let n = units(slots.len());
        spend(n.saturating_mul(n.saturating_add(1)))?;
        let flags = slots.iter().copied().filter(|&s| f.layout.is_flag(s)).collect();
        Ok(Self { f, starts, call_results, flags })
    }

    /// Версии нефлаговых регистровых слотов, достигающие точек выхода блока
    /// `b` — корни живости; повторы возможны, `mark` их снимает.
    ///
    /// Один обход блока. На входе — `cur`: слот → все версии, которые может
    /// нести слот, — объединение `live_out_candidates` **всех**
    /// предшественников (см. [`eliminate_dead`]: без φ они не обязаны
    /// совпадать). У блока без предшественников на входе только
    /// `Entry`-значения: их DCE не удаляет и входов у них нет, так что
    /// укоренять их нечего — `cur` начинается пустым. φ блока перекрывает слот
    /// одной версией — своим выходом; запись регистра в блоке — своим.
    /// Временная — сама себе слот (`Location::Slot` над `Space::Temp`), но
    /// регистром не является: снаружи её не видят.
    ///
    /// Перед каждой операцией, которая может отдать управление наружу, всё
    /// текущее в `cur` — корень: `Call`/`CallInd` (вызываемый видит регистры —
    /// аргументы лежат в волатильных), `Return`, `BranchInd`,
    /// `Branch`/`CBranch` на адрес не из `starts` (начал блоков). После вызова
    /// его `Call`-значения перекрывают свои слоты в `cur`. И в конце
    /// блока, если он может провалиться наружу: `b.end` не начало блока — за
    /// ним нет лидера, `recover_cfg` с границей сразу за инструкцией не заводит
    /// его, и дуги нет, — или преемников нет вовсе. Провалиться за `jmp` нельзя,
    /// но корень там лишний, а не ложный: лишняя живая версия — это лишнее
    /// определение в печати, а не расхождение.
    fn visit_block<E>(
        &self,
        b: &SsaBlock,
        spend: &mut impl FnMut(u64) -> Result<(), E>,
        visit: &mut impl FnMut(ValueId),
    ) -> Result<(), E> {
        let f = self.f;
        spend(1)?;
        let mut cur: ImageHashMap<Varnode, SmallVec<[ValueId; 2]>> = ImageHashMap::default();
        for &pred in &b.preds {
            spend(1)?;
            for &(slot, v) in &f.block(pred).live_out_candidates {
                spend(1)?;
                let versions = cur.entry(slot).or_default();
                // Charge the worst-case comparisons even if `contains`
                // happens to find an early duplicate.
                spend(units(versions.len()))?;
                if !versions.contains(&v) {
                    versions.push(v);
                }
            }
        }
        for phi in &b.phis {
            spend(1)?;
            if let Location::Slot(slot) = f.values[phi.output.index()].location {
                cur.insert(slot, SmallVec::from_slice(&[phi.output]));
            }
        }
        let leaves = |target: &Operand| match target {
            Operand::Const { value, .. } => !self.starts.contains(value),
            Operand::Value(_) => true,
        };
        for op in &b.ops {
            spend(1)?;
            let can_leave = match op.code {
                OpCode::Call | OpCode::CallInd | OpCode::Return | OpCode::BranchInd => true,
                OpCode::Branch | OpCode::CBranch => {
                    spend(1)?;
                    op.inputs.first().is_none_or(leaves)
                }
                _ => false,
            };
            if can_leave {
                self.visit_roots(&cur, spend, visit)?;
            }
            if let Some(o) = op.output
                && let Location::Slot(slot) = f.values[o.index()].location
                && slot.space == Space::Register
            {
                cur.insert(slot, SmallVec::from_slice(&[o]));
            }
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                spend(1)?;
                for &v in self.call_results.get(&op.addr).into_iter().flatten() {
                    spend(1)?;
                    if let Location::Slot(slot) = f.values[v.index()].location {
                        cur.insert(slot, SmallVec::from_slice(&[v]));
                    }
                }
            }
        }
        spend(1)?;
        if b.succs.is_empty() || !self.starts.contains(&b.end) {
            self.visit_roots(&cur, spend, visit)?;
        }
        Ok(())
    }

    fn visit_roots<E>(
        &self,
        cur: &ImageHashMap<Varnode, SmallVec<[ValueId; 2]>>,
        spend: &mut impl FnMut(u64) -> Result<(), E>,
        visit: &mut impl FnMut(ValueId),
    ) -> Result<(), E> {
        // Hash-table traversal can scan more buckets than it has entries.
        spend(units(cur.capacity()))?;
        for (slot, versions) in cur {
            spend(1)?;
            if !self.flags.contains(slot) {
                for &v in versions {
                    spend(1)?;
                    visit(v);
                }
            }
        }
        Ok(())
    }
}

/// `ValueId` → значения, которые читает его определение: входы операции
/// или аргументы φ. У `Entry` их нет.
fn index_defs(f: &SsaFunc) -> Vec<Vec<ValueId>> {
    let mut inputs: Vec<Vec<ValueId>> = vec![Vec::new(); f.values.len()];
    for b in &f.blocks {
        for p in &b.phis {
            inputs[p.output.index()] = p.args.iter().map(|&(_, v)| v).collect();
        }
        for op in &b.ops {
            if let Some(o) = op.output {
                inputs[o.index()] = op
                    .inputs
                    .iter()
                    .filter_map(|i| match i {
                        Operand::Value(v) => Some(*v),
                        Operand::Const { .. } => None,
                    })
                    .collect();
            }
        }
    }
    inputs
}
