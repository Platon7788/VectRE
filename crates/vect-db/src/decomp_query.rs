//! Запросы декомпилятора (B1–B3) — по строчке на ядро.
//!
//! `abi_of` — не запрос: `Abi::for_bits(bits)` дешевле, чем искать его в
//! кэше, как `queries::disassembler`. `frame` — простой запрос по функции:
//! `vir_ssa(f)` даёт SSA после проходов, `analyze_frame` из `vect-decomp`
//! считает кадр. Отказ лифтера (`vir_low(f).refused` не пуст) и отказ
//! построителя SSA — оба честно названы в `Diagnostic { kind: Refusal, .. }`
//! с `Frame::empty()`, а не паника и не пустой ответ: кадр наследует
//! тотальность decomp (спек §5.1). Лифтер проверяется первым — его отказ
//! называет инструкцию по адресу, тогда как `vir_ssa` на той же причине
//! вернул бы только общее «функция поднята не целиком».
//!
//! [`signature`] — первый **цикличный** запрос проекта: он спрашивает
//! `signature` своих прямых вызываемых, а рекурсия в графе вызовов делает
//! это настоящим циклом. Отсюда `cycle_fn`/`cycle_initial`: голова цикла
//! стартует с `Signature::bottom`, итерации идут до неподвижной точки, а
//! [`cap_cycle`] обрывает их на `Budget::deterministic(Default).iterations`.
//! Почему зависимости от вызывающих нет и как считается `FrameUnbalanced` —
//! в доке самого запроса.
//!
//! [`high`] — VIR-High функции: `build_high` + `simplify` + `deobf` на
//! `Budget::deterministic(Default)`. Цикла нет: запрос *читает* [`signature`]
//! (в том числе вызываемых), но `high` вызываемых не спрашивает.
//!
//! [`structure`] — дерево регионов из High (B3). Цикла нет: читает [`high`],
//! SSA и страницы (таблицы `switch`), зовёт `build_structure`. Отказ Low/SSA
//! — пустое дерево с `Refusal`, как у [`high`].
//!
//! [`decompile`] — печать C из дерева (B4). Цикла нет: читает [`structure`],
//! [`high`], [`signature`] и [`types`], зовёт `emit_c`. `vect-print` не
//! зовётся (цикл `vect-print` → `vect-db`). Отказ Low/SSA — пустой текст с
//! `Refusal`.
//!
//! [`types`] — арена типов функции (C). Цикла нет: читает [`high`] и
//! sidecar PDB из [`ImageInput::pdb`]. Нет PDB — [`infer`], `done` как у High.
//! PDB есть — `from_pdb` побеждает вывод (правило печати задачи 5), а типы
//! параметров — только из прототипа процедуры PDB по RVA функции. Битый
//! PDB — `PdbTypes`, арена как без PDB.
//!
//! `high`, `structure`, `types` и `decompile` — самые тяжёлые мемо базы
//! (e-граф, дерево, арена, текст на функцию), и нужны они по одной функции
//! за раз: у них `lru = 1024`, salsa вытесняет лишнее на смене ревизии
//! (патч, seed'ы). Ревизий интерактивный хост не создаёт, поэтому слой L2
//! целиком — эти четыре плюс `frame` и `vir_*` — вытесняется явно, до
//! рабочего набора (BD-11, `working_set`). `signature` — L1: мала, её
//! читают соседи, и вытеснение значило бы пересчёт по графу вызовов.

use std::collections::HashMap;

use vect_analysis::{LiftedFunc, Refusal, SsaBuildError};
use vect_decomp::abi::Abi;
use vect_decomp::frame::{Frame, analyze_frame_with};
use vect_decomp::high::{CalleeDeclarations, HighFunc, build_high_with_prototypes};
use vect_decomp::signature::Signature;
use vect_decomp::{
    Budget, CalleeReads, Decompiled, Diagnostic, DiagnosticKind, Meter, Partial, Profile,
    Structured, build_structure, infer, simplify, types_for_func,
};
use vect_ir::{Operand, SsaFunc};
use vect_types::{CallConv, Field, ThisArg, Type, TypeId, TypeStore};

use crate::queries::{Function, functions, vir_low, vir_ssa};
use crate::{Db, ImageInput, PageSource};

mod c_abi;
mod call_checks;
mod cycle_cap;
mod demand_query;
mod import_slots;
mod keeps;
mod local;
mod outside_calls;
mod provenance;
mod signature_query;
mod summary_query;
pub(crate) mod transient;
pub use transient::transient_divergence;

pub use cycle_cap::{cap_cycle, cycle_capped, mark_capped};
use import_slots::{import_slot_declaration, slot_calls_of, slot_tails_of};
pub(crate) use keeps::{calls_keeping, ssa_with_keeps};
pub use local::{FrameFacts, LocalFacts, frame_facts, local_facts, local_signature, local_summary};
use provenance::{inherit, inherit_all};
use signature_query::direct_calls_of;
pub(crate) use signature_query::signature_compute;
pub use signature_query::{CallFacts, call_facts, caller_sites, signature};
pub use summary_query::summary;

/// ABI образа: `bits` только из `ImageInput.parsed`, как у `disassembler`.
pub fn abi_of(db: &dyn Db, img: ImageInput) -> Abi {
    Abi::for_bits(img.parsed(db).bits())
}

/// Сколько отказов подъёма назвать поимённо; остальные — одной строкой.
pub const REFUSALS_SHOWN: usize = 16;

/// Ответ при отказе подъёма: по диагностике [`DiagnosticKind::Refusal`]
/// на каждую отказанную инструкцию — с **её** адресом, а не входом функции
/// (VERIFY-1: clmods `0x6D9E6530` — восемь `packuswb`, показывался один
/// по адресу входа), не больше [`REFUSALS_SHOWN`]; сверх — «и ещё N» по
/// адресу входа.
pub(crate) fn lift_refused<T>(value: T, entry: u64, refused: &[Refusal]) -> Partial<T> {
    let mut diagnostics: Vec<Diagnostic> = refused
        .iter()
        .take(REFUSALS_SHOWN)
        .map(|r| Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: r.addr,
            message: r.error.to_string(),
        })
        .collect();
    if refused.len() > REFUSALS_SHOWN {
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: entry,
            message: format!(
                "и ещё {} отказов подъёма (всего {})",
                refused.len() - REFUSALS_SHOWN,
                refused.len()
            ),
        });
    }
    Partial { value, done: false, diagnostics }
}

/// Отказ построителя SSA: если его причина — отказ подъёма, назвать сами
/// отказы ([`lift_refused`]), а не общее «функция поднята не целиком».
pub(crate) fn ssa_refused<T>(
    value: T,
    entry: u64,
    low: &LiftedFunc,
    error: &dyn std::fmt::Display,
) -> Partial<T> {
    if !low.refused.is_empty() {
        return lift_refused(value, entry, &low.refused);
    }
    Partial::partial(
        value,
        Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: error.to_string() },
    )
}

/// Кадр функции `f` (B1, задача 3): читает только `vir_low`/`vir_ssa` и
/// `bits` образа — `abi_of` не запрос, и патчей не видит сам, только через
/// то, что видят они.
///
/// **Бюджет — без стенных часов** ([`Budget::deterministic`], рулинг R12
/// задачи 5b). Мемоизированный запрос обязан быть чистой функцией от своих
/// входов: `Meter::check_wall` спрашивал `Instant::elapsed`, и под нагрузкой
/// `frame(f)` на том же входе мог ответить «посчитано» или
/// «`BudgetExhausted`» — а договор кэширования на этом держится целиком
/// (оракул A4 сравнивает живую базу со свежей и обязан видеть равенство).
/// Лимиты операций и итераций те же, что у профиля. Стенные часы остаются
/// **доступными** в `Budget`, но сегодня их не берёт никто: CLI и MCP ходят
/// через эти же запросы и своего бюджета не строят, так что
/// `Exhausted::Wall` вне тестов недостижим.
///
/// Слой L2 (BD-11): кадр — разметка SSA по `ValueId`, размером с саму SSA,
/// и читают его вместе с ней. `lru = 0` — вытеснение спит до рабочего
/// набора ([`crate::Database::set_decomp_working_set`]).
/// Мемо — `l2_memo::frame` (значение освобождает утилизатор, MEM-2).
pub fn frame<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> &'db Partial<Frame> {
    crate::l2_memo::frame(db, img, f)
}

/// Тело [`frame`].
pub(crate) fn frame_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Frame> {
    let _prof = prof_core::profile_scope!("db::frame", "{:#x}", f.entry(db));
    // MEM-1b: отмена задания (закрытие, выход, сторож памяти) — и на входе
    // этого слоя, не только у подъёма.
    let _ = crate::cancel::poll(db);
    db.note_l2();
    frame_of(db, img, f, vir_low(db, img, f), vir_ssa(db, img, f))
}

/// Кадр по готовым Low и SSA — тело [`frame`], общее с транзитным
/// конвейером ([`transient`], MEM-1a).
pub(crate) fn frame_of<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    low: &LiftedFunc,
    ssa: &Result<SsaFunc, SsaBuildError>,
) -> Partial<Frame> {
    let entry = f.entry(db);
    let refused = &low.refused;
    if !refused.is_empty() {
        return lift_refused(Frame::empty(), entry, refused);
    }
    let ssa = match ssa {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Frame::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    let mut fr = analyze_frame_with(
        ssa,
        &abi_of(db, img),
        crate::queries::noreturn_calls(db, img, f),
        Budget::deterministic(Profile::Default),
    );
    crate::purge_query::inherit_tail_purge(db, img, f, &mut fr.value);
    fr
}

/// VIR-High функции `f` (B2/G): SSA после проходов, кадр, сигнатура
/// и сигнатуры прямых вызываемых — в [`build_high_with_prototypes()`], затем [`simplify`],
/// затем [`vect_deobf::deobf`].
///
/// **Не цикличный.** [`signature`] цикличный, и `high` его читает (свою и
/// вызываемых), но `high` вызываемых не спрашивает: аргументы вызова ядро
/// берёт из уже посчитанной сигнатуры цели, а не из её деревьев.
///
/// Отказ лифтера проверяется первым, как у [`frame`]: его диагностика
/// называет инструкцию, а отказ построителя SSA на той же причине — только
/// общее «функция поднята не целиком». И то и другое — `HighFunc::empty()`
/// с `Refusal` (спек §5.1).
/// Полнота и диагностики кадра, своей и прочитанных сигнатур вызываемых
/// наследуются: локально построенное дерево не отменяет неполноту входов.
///
/// Бюджет — [`Budget::deterministic`] с профилем Default: мемоизированный
/// запрос обязан быть чистой функцией от входов (рулинг R12). Профиль
/// Default, поэтому `simplify` и `deobf` зовутся всегда; Fast (если
/// появится) их не зовёт — ядро `egraph_nodes` само в ноль не ставит.
/// Мемо — `l2_memo::high` (значение освобождает утилизатор, MEM-2).
pub fn high<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> &'db Partial<HighFunc> {
    crate::l2_memo::high(db, img, f)
}

/// Тело [`high`].
pub(crate) fn high_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<HighFunc> {
    let _prof = prof_core::profile_scope!("db::high", "{:#x}", f.entry(db));
    // MEM-1b: отмена задания (закрытие, выход, сторож памяти) — и на входе
    // этого слоя, не только у подъёма.
    let _ = crate::cancel::poll(db);
    db.note_l2();
    let entry = f.entry(db);
    let refused = &vir_low(db, img, f).refused;
    if !refused.is_empty() {
        return lift_refused(HighFunc::empty(), entry, refused);
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                HighFunc::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    let fr = frame(db, img, f);
    let self_sig = signature(db, img, f);
    let found = functions(db, img);
    let mut callees: Vec<(u64, Signature)> = Vec::new();
    // A callee's diagnostics are its own: they come labelled with the callee,
    // so the caller's list never shows a foreign address as if it were here.
    let mut callee_status: Vec<(bool, Vec<Diagnostic>)> = Vec::new();
    for (_, target) in direct_calls_of(ssa) {
        if found.binary_search(&target).is_err() {
            continue;
        }
        let sig = signature(db, img, Function::new(db, target));
        let labelled = sig
            .diagnostics
            .iter()
            .map(|d| Diagnostic {
                message: format!("в вызываемой {target:#x}: {}", d.message),
                ..d.clone()
            })
            .collect();
        callee_status.push((sig.done, labelled));
        callees.push((target, sig.value.clone()));
    }
    // Tail jumps (`jmp f`) whose target's signature is complete: High prints
    // them as `return f(args);` (`CallTarget::Tail`). An incomplete one leaves
    // the jump a transfer — the arguments would rest on what is not known —
    // and brings no diagnostics into this function.
    for (_, target) in vect_decomp::tail_targets(ssa, &fr.value) {
        if found.binary_search(&target).is_err() || callees.iter().any(|&(k, _)| k == target) {
            continue;
        }
        let sig = signature(db, img, Function::new(db, target));
        if sig.done {
            callees.push((target, sig.value.clone()));
        }
    }
    // Imports called (or tail-jumped to) through their IAT slot: the
    // declaration from the name.
    let mut imports = Vec::new();
    let mut seen_slots = vect_ir::ImageHashSet::default();
    for (_, slot) in slot_calls_of(ssa).into_iter().chain(slot_tails_of(ssa)) {
        if seen_slots.insert(slot)
            && let Some(declaration) = import_slot_declaration(db, img, slot)
        {
            imports.push((slot, declaration));
        }
    }
    // N3: calls and tails into a neighbour module — what the export's name
    // declares. A call whose stack contradicts it keeps the name and loses
    // the declaration, at every call of that target here, and says so.
    let outside = outside_calls::outside_calls(db, img, f, ssa, &fr.value);
    let conflicts = crate::queries::neighbour_conflicts(db, img, f);
    let contradicted: Vec<&outside_calls::OutsideCall> =
        outside.iter().filter(|c| conflicts.binary_search(&c.at).is_ok()).collect();
    for c in &outside {
        let Some(sig) = &c.signature else { continue };
        if contradicted.iter().any(|x| x.target == c.target)
            || callees.iter().any(|&(k, _)| k == c.target)
        {
            continue;
        }
        callees.push((c.target, sig.clone()));
    }
    let budget = Budget::deterministic(Profile::Default);
    let abi = abi_of(db, img);
    let variadic = if abi.bits == 32 { x86_variadic_words(db, img, &callees) } else { Vec::new() };
    let mut p = build_high_with_prototypes(
        ssa,
        &fr.value,
        &abi,
        &self_sig.value,
        CalleeDeclarations { direct: &callees, imports: &imports },
        &variadic,
        budget,
    );
    for c in contradicted {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: c.at,
            message: format!(
                "the stack at this call of {} contradicts the purge its name declares: the name \
                 is kept, its declaration is not used",
                c.token
            ),
        });
    }
    for (c, words, n) in outside_calls::short_variadic_calls(&p.value, &outside) {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: c.at,
            message: format!(
                "this call of {} passes {words} stack words, its name declares at least {n} \
                 before `...` and nothing in registers: the arguments are not what was read",
                c.token
            ),
        });
    }
    for (at, passed, freed) in call_checks::underpassed(&p.value, abi_of(db, img).bits) {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: at,
            message: format!(
                "this call passes {passed} bytes on the stack, its callee frees {freed}: an \
                 argument was not found"
            ),
        });
    }
    inherit_all(
        &mut p,
        [(fr.done, fr.diagnostics.as_slice()), (self_sig.done, self_sig.diagnostics.as_slice())]
            .into_iter()
            .chain(callee_status.iter().map(|(done, d)| (*done, d.as_slice()))),
    );
    let mut meter = Meter::new(budget);
    if let Err(e) = simplify(&mut p.value, &mut meter) {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: entry,
            message: e.to_string(),
        });
    }
    let pages = PageSource::new(db, img);
    // Свой счётчик: e-graph `simplify` исчерпывал общий, и deobf молча не шёл.
    let mut deobf_meter = Meter::new(budget);
    let bits = img.parsed(db).bits();
    // Сверка переписи CFF/VM сравнивает у вызова то, что вызываемая
    // читает на входе (её SSA и кадр), а не аргументы выведенной сигнатуры.
    let callee = |target: u64| callee_reads(db, img, target);
    let extra = vect_deobf::run_with_callees(
        &mut p.value,
        ssa,
        Some(&pages),
        bits,
        &callee,
        &mut deobf_meter,
    );
    inherit_all(&mut p, std::iter::once((extra.done, extra.diagnostics.as_slice())));
    p
}

/// Входы функции `target` — то, что она читает до первой записи: регистры
/// (значения `Origin::Entry` её SSA, у которых есть использования) и слоты
/// стека выше адреса возврата, которые её кадр читает. `None` — функции нет
/// среди найденных, её SSA не построен, кадр не сбалансирован или стек выше
/// адреса возврата читается по неизвестному индексу: тогда сверка
/// сравнивает все аргументы вызова.
pub fn callee_reads(db: &dyn Db, img: ImageInput, target: u64) -> Option<CalleeReads> {
    if functions(db, img).binary_search(&target).is_err() {
        return None;
    }
    let f = Function::new(db, target);
    if !vir_low(db, img, f).refused.is_empty() {
        return None;
    }
    let Ok(ssa) = vir_ssa(db, img, f) else {
        return None;
    };
    let mut used = vec![false; ssa.values.len()];
    for b in &ssa.blocks {
        for phi in &b.phis {
            for (_, v) in &phi.args {
                used[v.index()] = true;
            }
        }
        for op in &b.ops {
            for input in &op.inputs {
                if let Operand::Value(v) = input {
                    used[v.index()] = true;
                }
            }
        }
    }
    let mut regs: Vec<vect_ir::Varnode> = ssa
        .values
        .iter()
        .enumerate()
        .filter(|&(i, d)| used[i] && d.origin == vect_ir::Origin::Entry)
        .filter_map(|(_, d)| match d.location {
            vect_ir::Location::Slot(vn) => Some(vn),
            _ => None,
        })
        .collect();
    regs.sort_by_key(|vn| (vn.offset, vn.size));
    regs.dedup();
    let fr = frame(db, img, f);
    if !fr.done || !fr.value.balanced {
        return None;
    }
    let mut stack = Vec::new();
    for slot in fr.value.slots.iter().filter(|s| s.offset > 0) {
        if slot.indexed {
            return None;
        }
        if slot.reads > 0 && slot.kind != vect_decomp::frame::SlotKind::ReturnAddress {
            stack.push((slot.offset, u16::try_from(slot.size).ok()?));
        }
    }
    Some(CalleeReads { regs, stack })
}

/// Дерево регионов функции `f` (B3, задача 8): [`high`] + [`build_structure`]
/// на `Budget::deterministic(Default)` с SSA и страницами образа.
///
/// **Не цикличный.** Читает [`high`], но `structure` вызываемых не спрашивает.
///
/// Отказ лифтера проверяется первым, как у [`high`]: его диагностика называет
/// инструкцию, а отказ построителя SSA на той же причине — только общее
/// «функция поднята не целиком». И то и другое — `Structured::empty()` с
/// `Refusal` (спек §5.1). Иначе диагностики High и дерева сливаются; `done`
/// ложен, если любой из двух ответов частичный.
///
/// Бюджет — [`Budget::deterministic`] с профилем Default: мемоизированный
/// запрос обязан быть чистой функцией от входов (рулинг R12).
/// Мемо — `l2_memo::structure` (значение освобождает утилизатор, MEM-2).
pub fn structure<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Partial<Structured> {
    crate::l2_memo::structure(db, img, f)
}

/// Тело [`structure`].
pub(crate) fn structure_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Structured> {
    let _prof = prof_core::profile_scope!("db::structure", "{:#x}", f.entry(db));
    // MEM-1b: отмена задания (закрытие, выход, сторож памяти) — и на входе
    // этого слоя, не только у подъёма.
    let _ = crate::cancel::poll(db);
    db.note_l2();
    let entry = f.entry(db);
    let refused = &vir_low(db, img, f).refused;
    if !refused.is_empty() {
        return lift_refused(Structured::empty(), entry, refused);
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Structured::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    let h = high(db, img, f);
    let pages = PageSource::new(db, img);
    let mut p =
        build_structure(&h.value, Some(ssa), Some(&pages), Budget::deterministic(Profile::Default));
    inherit(&mut p, h);
    p
}

/// Арена типов функции `f` (C): [`infer`] по High и, если есть, TPI PDB.
///
/// **Не цикличный.** Читает [`high`], sidecar PDB с диска через
/// [`ImageInput::pdb`] (байты кладёт opener). `types` вызываемых не
/// спрашивает. PDB на образ мемоизируется отдельно, не на каждую функцию.
///
/// Нет PDB — выведенные типы, `done` как у High (на полном High — `true`),
/// не ошибка. PDB есть — `from_pdb` в той же арене, что вывод: печать
/// выбирает пользовательское имя (`point`, не `T_0`). Битый PDB —
/// `PdbTypes` и арена как без PDB. Отказ Low/SSA — пустая арена с
/// `Refusal`, как у [`high`].
/// Мемо — `l2_memo::types` (значение освобождает утилизатор, MEM-2).
pub fn types<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> &'db Partial<TypeStore> {
    crate::l2_memo::types(db, img, f)
}

/// Тело [`types`].
pub(crate) fn types_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<TypeStore> {
    let _prof = prof_core::profile_scope!("db::types", "{:#x}", f.entry(db));
    // MEM-1b: отмена задания (закрытие, выход, сторож памяти) — и на входе
    // этого слоя, не только у подъёма.
    let _ = crate::cancel::poll(db);
    db.note_l2();
    let entry = f.entry(db);
    let refused = &vir_low(db, img, f).refused;
    if !refused.is_empty() {
        return lift_refused(TypeStore::new(), entry, refused);
    }
    if let Err(e) = vir_ssa(db, img, f) {
        return Partial::partial(
            TypeStore::new(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
        );
    }
    let h = high(db, img, f);
    let inferred = infer(&h.value);
    let pdb = pdb_type_store(db, img);
    let merged = match &pdb.value {
        Some(store) => merge_pdb_over_infer(store, &inferred),
        None => inferred,
    };
    // Прототип — правда PDB о параметрах этой функции: процедура, что
    // начинается по её RVA. Нет — типы параметров только из вывода.
    let proto = entry
        .checked_sub(img.parsed(db).base())
        .and_then(|rva| u32::try_from(rva).ok())
        .and_then(|rva| pdb.value.as_ref()?.prototype_at(rva));
    let value = types_for_func(&h.value, &merged, proto);
    let mut p = Partial::complete(value);
    inherit(&mut p, h);
    inherit(&mut p, pdb);
    p
}

/// TPI образа: один раз на `ImageInput`, не на функцию. Нет байт — `None`
/// и `done`. Битый файл — `None` с `PdbTypes` по базе образа.
#[salsa::tracked(returns(ref))]
fn pdb_type_store(db: &dyn Db, img: ImageInput) -> Partial<Option<TypeStore>> {
    let _prof = prof_core::profile_scope!("db::pdb_type_store", category = "db");
    if let crate::PdbStatus::Rejected(message) = crate::pdb_status(db, img) {
        return Partial::partial(
            None,
            Diagnostic {
                kind: DiagnosticKind::PdbTypes,
                addr: img.parsed(db).base(),
                message: message.clone(),
            },
        );
    }
    let Some(bytes) = crate::pdb_query::accepted_pdb(db, img) else {
        return Partial::complete(None);
    };
    match TypeStore::from_pdb(bytes) {
        Ok(store) => Partial::complete(Some(store)),
        Err(e) => Partial::partial(
            None,
            Diagnostic {
                kind: DiagnosticKind::PdbTypes,
                addr: img.parsed(db).base(),
                message: e.to_string(),
            },
        ),
    }
}

/// Match declared x86 cdecl variadics with a known scalar word layout.
/// A PDB body-independent prefix is not a bound on optional reads.
fn x86_variadic_words(
    db: &dyn Db,
    img: ImageInput,
    callees: &[(u64, Signature)],
) -> Vec<(u64, usize)> {
    if callees.is_empty() {
        return Vec::new();
    }
    let Some(store) = pdb_type_store(db, img).value.as_ref() else { return Vec::new() };
    let base = img.parsed(db).base();
    let word = |id| matches!(store.get(id), Type::Int { size: 4, .. } | Type::Ptr { size: 4, .. });
    callees
        .iter()
        .filter_map(|(target, sig)| {
            let rva = u32::try_from(target.checked_sub(base)?).ok()?;
            let proto = store.prototype_at(rva)?;
            let ret = proto.ret?;
            (sig.purge == 0
                && proto.variadic
                && proto.convention == CallConv::NearC
                && proto.this == ThisArg::None
                && !proto.cxx_return_udt
                && (word(ret) || matches!(store.get(ret), Type::Void))
                && proto.params.iter().copied().all(word))
            .then_some((*target, proto.params.len()))
        })
        .collect()
}

/// PDB в арену, затем вывод: печать предпочтёт пользовательское имя.
fn merge_pdb_over_infer(pdb: &TypeStore, inferred: &TypeStore) -> TypeStore {
    let mut store = pdb.clone();
    intern_all(&mut store, inferred);
    store
}

fn intern_all(dst: &mut TypeStore, src: &TypeStore) {
    let mut map = HashMap::with_capacity(src.len());
    for (id, ty) in src.iter() {
        let mapped = remap_type(ty, &map);
        map.insert(id, dst.intern(mapped));
    }
}

fn remap_type(ty: &Type, map: &HashMap<TypeId, TypeId>) -> Type {
    let resolve = |id: TypeId| map.get(&id).copied().expect("TypeId interned in order");
    match ty {
        Type::Int { signed, size } => Type::Int { signed: *signed, size: *size },
        Type::Float { size } => Type::Float { size: *size },
        Type::Void => Type::Void,
        Type::Unknown { size } => Type::Unknown { size: *size },
        Type::Ptr { pointee, size } => Type::Ptr { pointee: resolve(*pointee), size: *size },
        Type::Array { elem, count } => Type::Array { elem: resolve(*elem), count: *count },
        Type::Struct { name, size, fields } => Type::Struct {
            name: name.clone(),
            size: *size,
            fields: fields
                .iter()
                .map(|f| Field { name: f.name.clone(), offset: f.offset, ty: resolve(f.ty) })
                .collect(),
        },
        Type::Union { name, size, fields } => Type::Union {
            name: name.clone(),
            size: *size,
            fields: fields
                .iter()
                .map(|f| Field { name: f.name.clone(), offset: f.offset, ty: resolve(f.ty) })
                .collect(),
        },
    }
}

/// Напечатанный C функции `f` (B4/C): `emit_c` из High, дерева, сигнатуры и [`types`].
///
/// **Не цикличный.** Читает [`structure`] (а через него [`high`]),
/// [`signature`] и [`types`], но `decompile` вызываемых не спрашивает. Ядро
/// печати salsa не видит: запрос зовёт [`vect_decomp::emit_c`], не
/// `vect-print` (цикл `vect-print` → `vect-db`).
///
/// Отказ лифтера проверяется первым, как у [`structure`]: его диагностика
/// называет инструкцию, а отказ построителя SSA на той же причине — только
/// общее «функция поднята не целиком». И то и другое — [`Decompiled::empty`]
/// с `Refusal` (спек §5.1). Иначе диагностики дерева (уже со слитыми High),
/// сигнатуры, типов и печати сливаются; `done` ложен, если High, дерево,
/// сигнатура или типы
/// частичны.
/// Мемо — `l2_memo::decompile` (значение освобождает утилизатор, MEM-2).
pub fn decompile<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Partial<Decompiled> {
    crate::l2_memo::decompile(db, img, f)
}

/// Inspect declaration type decisions only on an image with no PDB or persistent cache.
pub fn observe_decompiled_types<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Option<(Partial<Decompiled>, Vec<vect_decomp::c_print::TypeObservation>)> {
    if img.pdb(db).is_some() || img.cache_epoch(db).is_some() {
        return None;
    }
    let mut observed = Vec::new();
    let c = decompile_with_observer(db, img, f, None, Some(&mut observed));
    if !c.done {
        observed.clear();
    }
    Some((c, observed))
}

/// Тело [`decompile`].
pub(crate) fn decompile_value<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Decompiled> {
    db.note_l2();
    // CAS-1: печать без имён — продукт кэша (последние 4096 на эпоху).
    crate::cache::serve::<crate::cache::products::Decompile>(db, img, f.entry(db), || {
        decompile_with_names(db, img, f, None)
    })
}

/// Печать C с опциональными именами функций по адресу
/// ([`vect_decomp::NameLookup`]: карта или [`crate::FoldedNames`]). Overlay
/// в salsa не пишется: имена — аргумент CLI/MCP, не вход базы.
pub fn decompile_with_names<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    names: Option<&dyn vect_decomp::NameLookup>,
) -> Partial<Decompiled> {
    decompile_with_observer(db, img, f, names, None)
}

fn decompile_with_observer<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    names: Option<&dyn vect_decomp::NameLookup>,
    observer: Option<&mut Vec<vect_decomp::c_print::TypeObservation>>,
) -> Partial<Decompiled> {
    let _prof = prof_core::profile_scope!("db::decompile", "{:#x}", f.entry(db));
    // MEM-1b: отмена задания (закрытие, выход, сторож памяти) — и на входе
    // этого слоя, не только у подъёма.
    let _ = crate::cancel::poll(db);
    let entry = f.entry(db);
    let refused = &vir_low(db, img, f).refused;
    if !refused.is_empty() {
        return lift_refused(Decompiled::empty(), entry, refused);
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Decompiled::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    let h = high(db, img, f);
    let st = structure(db, img, f);
    let sig = signature(db, img, f);
    let t = types(db, img, f);
    let bits = img.parsed(db).bits();
    // DEC-4: имена ячеек IAT — из образа, всегда (не overlay, не аргумент);
    // F24: по двум путям ([`crate::iat_name`]) — у снимка процесса и слоты,
    // которые назвал только загрузчик.
    let imports = crate::iat_query::function_slot_names(db, img, f);
    // Имена данных образа по ссылкам функции: строки и ячейки.
    let data = crate::c_names_query::c_data_names(db, img, f);
    let eh = crate::exception_query::c_exception_notes(db, img, f);
    let c_abi = c_abi::evidence(db, img, f, ssa, &sig.value, &t.value);
    let mut emitted = if let Some(observer) = observer {
        let (c, rows) = vect_decomp::c_print::emit_c_with_type_observations(
            &h.value,
            &st.value,
            &sig.value,
            entry,
            bits,
            Some(&t.value),
            names,
            Some(imports),
            Some(&data),
            eh.as_ref(),
            &c_abi,
        );
        *observer = rows;
        c
    } else {
        vect_decomp::c_print::emit_c_with_machine_abi(
            &h.value,
            &st.value,
            &sig.value,
            entry,
            bits,
            Some(&t.value),
            names,
            Some(imports),
            Some(&data),
            eh.as_ref(),
            &c_abi,
        )
    };
    emitted.diagnostics.extend(vect_decomp::precision(ssa));
    let mut p = Partial {
        done: emitted.diagnostics.is_empty(),
        diagnostics: emitted.diagnostics,
        value: Decompiled {
            text: emitted.text,
            spans: emitted.spans,
            symbols: emitted.symbols,
            diagnostics: Vec::new(),
        },
    };
    inherit(&mut p, st);
    inherit(&mut p, sig);
    inherit(&mut p, t);
    p.value.diagnostics.clone_from(&p.diagnostics);
    p
}
