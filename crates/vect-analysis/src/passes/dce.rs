//! Удаление мёртвого кода (спек §6.3).

use smallvec::SmallVec;
use vect_ir::{
    ImageHashMap, ImageHashSet, Location, OpCode, Operand, Origin, Space, SsaBlock, SsaFunc,
    ValueId, Varnode,
};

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
/// Какие версии достигают точки — считает `reaching_roots`: по блоку, от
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
/// (`#DE`), — если в блоке не живо равное ему.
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
    let starts: ImageHashSet<u64> = f.blocks.iter().map(|b| b.start).collect();
    let call_results = f.call_results();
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
        for v in reaching_roots(f, b, &starts, &call_results) {
            mark(v, &mut live, &mut work);
        }
    }

    // 2. Замыкание по входам операций и аргументам φ. Деление, которое может
    // отказать, — эффект, пока равное (та же знаковость, те же входы) в
    // том же блоке не живо: `div` даёт частное и остаток, и обычно читают
    // одно из них. Мёртвы оба — живо первое ([`trapping_division_roots`]).
    let def_inputs = index_defs(f);
    loop {
        while let Some(v) = work.pop() {
            for &u in &def_inputs[v.index()] {
                mark(u, &mut live, &mut work);
            }
        }
        for v in trapping_division_roots(f, &live) {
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

/// Выходы делений, которые могут отказать ([`OpCode::division_may_trap`]) и
/// чей отказ не вычисляет ни одно живое равное деление блока (та же
/// знаковость и те же входы — частное и остаток одного `div`): по одному на
/// такую группу, первое в блоке.
fn trapping_division_roots(f: &SsaFunc, live: &[bool]) -> Vec<ValueId> {
    let mut out = Vec::new();
    for b in &f.blocks {
        let mut groups: Vec<(bool, &[Operand], ValueId, bool)> = Vec::new();
        for op in &b.ops {
            let (Some(signed), Some(o)) = (op.code.division_signedness(), op.output) else {
                continue;
            };
            let divisor = match op.inputs.get(1) {
                Some(Operand::Const { value, size }) => Some((*value, *size)),
                _ => None,
            };
            if !op.code.division_may_trap(divisor) {
                continue;
            }
            let alive = live[o.index()];
            match groups.iter_mut().find(|g| g.0 == signed && g.1 == &op.inputs[..]) {
                Some(g) => g.3 |= alive,
                None => groups.push((signed, &op.inputs[..], o, alive)),
            }
        }
        out.extend(groups.into_iter().filter(|g| !g.3).map(|g| g.2));
    }
    out
}

/// Операция, которую нельзя удалить независимо от того, читают ли её выход.
fn has_effect(c: OpCode) -> bool {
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
            | OpCode::Intrinsic(_)
    )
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
fn reaching_roots(
    f: &SsaFunc,
    b: &SsaBlock,
    starts: &ImageHashSet<u64>,
    call_results: &ImageHashMap<u64, Vec<ValueId>>,
) -> Vec<ValueId> {
    let mut cur: ImageHashMap<Varnode, SmallVec<[ValueId; 2]>> = ImageHashMap::default();
    for &pred in &b.preds {
        for &(slot, v) in &f.block(pred).live_out_candidates {
            let versions = cur.entry(slot).or_default();
            if !versions.contains(&v) {
                versions.push(v);
            }
        }
    }
    for phi in &b.phis {
        if let Location::Slot(slot) = f.values[phi.output.index()].location {
            cur.insert(slot, SmallVec::from_slice(&[phi.output]));
        }
    }

    let mut roots = Vec::new();
    let mut root_all = |cur: &ImageHashMap<Varnode, SmallVec<[ValueId; 2]>>| {
        for (slot, versions) in cur {
            if !f.layout.is_flag(*slot) {
                roots.extend(versions.iter().copied());
            }
        }
    };
    let leaves = |target: &Operand| match target {
        Operand::Const { value, .. } => !starts.contains(value),
        Operand::Value(_) => true,
    };
    for op in &b.ops {
        let can_leave = match op.code {
            OpCode::Call | OpCode::CallInd | OpCode::Return | OpCode::BranchInd => true,
            OpCode::Branch | OpCode::CBranch => op.inputs.first().is_none_or(leaves),
            _ => false,
        };
        if can_leave {
            root_all(&cur);
        }
        if let Some(o) = op.output
            && let Location::Slot(slot) = f.values[o.index()].location
            && slot.space == Space::Register
        {
            cur.insert(slot, SmallVec::from_slice(&[o]));
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            for &v in call_results.get(&op.addr).into_iter().flatten() {
                if let Location::Slot(slot) = f.values[v.index()].location {
                    cur.insert(slot, SmallVec::from_slice(&[v]));
                }
            }
        }
    }
    if b.succs.is_empty() || !starts.contains(&b.end) {
        root_all(&cur);
    }
    roots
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
