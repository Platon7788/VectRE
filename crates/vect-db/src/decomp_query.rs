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
//! [`high`], [`signature`] и [`types`], зовёт [`emit_c`]. `vect-print` не
//! зовётся (цикл `vect-print` → `vect-db`). Отказ Low/SSA — пустой текст с
//! `Refusal`.
//!
//! [`types`] — арена типов функции (C). Цикла нет: читает [`high`] и
//! sidecar PDB из [`ImageInput::pdb`]. Нет PDB — [`infer`], `done: true`.
//! PDB есть — `from_pdb` побеждает вывод (правило печати задачи 5). Битый
//! PDB — `PdbTypes`, арена как без PDB.
//!
//! `high`, `structure`, `types` и `decompile` — самые тяжёлые мемо базы
//! (e-граф, дерево, арена, текст на функцию), и нужны они по одной функции
//! за раз: у них `lru = 1024`, salsa вытесняет лишнее на смене ревизии
//! (патч, seed'ы). Ревизий интерактивный хост не создаёт, поэтому слой L2
//! целиком — эти четыре плюс `frame` и `vir_*` — вытесняется явно, до
//! рабочего набора (BD-11, `working_set`). `signature` — L1: мала, её
//! читают соседи, и вытеснение значило бы пересчёт по графу вызовов.

use std::collections::{BTreeMap, HashMap};

use vect_decomp::abi::Abi;
use vect_decomp::frame::{Frame, analyze_frame_with};
use vect_decomp::high::{HighFunc, build_high};
use vect_decomp::signature::{
    CallerSite, Signature, caller_sites as caller_sites_at, infer_signature,
};
use vect_decomp::{
    Budget, CalleeReads, Decompiled, Diagnostic, DiagnosticKind, Meter, Partial, Profile,
    Structured, build_structure, emit_c_named, infer, simplify, types_for_func,
};
use vect_ir::{OpCode, Operand, SsaFunc};
use vect_types::{Field, Type, TypeId, TypeStore};

use crate::calls_query::call_graph;
use crate::queries::{Function, functions, vir_low, vir_ssa};
use crate::{Db, ImageInput, PageSource};

/// ABI образа: `bits` только из `ImageInput.parsed`, как у `disassembler`.
pub fn abi_of(db: &dyn Db, img: ImageInput) -> Abi {
    Abi::for_bits(img.parsed(db).bits())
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
#[salsa::tracked(returns(ref), lru = 0)]
pub fn frame<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Frame> {
    let _prof = prof_core::profile_scope!("db::frame", "{:#x}", f.entry(db));
    db.note_l2();
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            Frame::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
    }
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Frame::empty(),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    analyze_frame_with(
        ssa,
        &abi_of(db, img),
        crate::queries::noreturn_calls(db, img, f),
        Budget::deterministic(Profile::Default),
    )
}

/// Итог кадра, который показывает заголовок функции в листинге: сошёлся ли
/// кадр целиком, сколько выходов `ret` и хвостовых переходов.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameFacts {
    pub balanced: bool,
    pub returns: u32,
    pub tails: u32,
}

/// [`FrameFacts`] функции `f` — L1 (RV-C 5): десяток байт вместо кадра
/// размером с SSA. Заголовки функций чанка листинга читают его, а не
/// [`frame`]: чанк с заголовками больше рабочего набора
/// ([`crate::INTERACTIVE_WORKING_SET`]) иначе вытеснял бы кадры своих же
/// функций на каждом показе и пересчитывал их. Читает кадр только своей
/// функции — межфункциональных рёбер через L2 нет (`working_set`).
#[salsa::tracked(returns(copy))]
pub fn frame_facts<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FrameFacts {
    let fr = frame(db, img, f);
    FrameFacts {
        balanced: fr.done,
        returns: u32::try_from(fr.value.returns.len()).unwrap_or(u32::MAX),
        tails: u32::try_from(fr.value.tails.len()).unwrap_or(u32::MAX),
    }
}

/// VIR-High функции `f` (B2/G): SSA после проходов, кадр, сигнатура
/// и сигнатуры прямых вызываемых — в [`build_high`], затем [`simplify`],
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
///
/// Бюджет — [`Budget::deterministic`] с профилем Default: мемоизированный
/// запрос обязан быть чистой функцией от входов (рулинг R12). Профиль
/// Default, поэтому `simplify` и `deobf` зовутся всегда; Fast (если
/// появится) их не зовёт — ядро `egraph_nodes` само в ноль не ставит.
#[salsa::tracked(returns(ref), lru = 1024)]
pub fn high<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<HighFunc> {
    let _prof = prof_core::profile_scope!("db::high", "{:#x}", f.entry(db));
    db.note_l2();
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            HighFunc::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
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
    for (_, target) in direct_calls_of(ssa) {
        if found.binary_search(&target).is_err() {
            continue;
        }
        callees.push((target, signature(db, img, Function::new(db, target)).value.clone()));
    }
    let budget = Budget::deterministic(Profile::Default);
    let mut p = build_high(ssa, &fr.value, &abi_of(db, img), &self_sig.value, &callees, budget);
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
    if !extra.done {
        p.done = false;
    }
    p.diagnostics.extend(extra.diagnostics);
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
#[salsa::tracked(returns(ref), lru = 1024)]
pub fn structure<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Structured> {
    let _prof = prof_core::profile_scope!("db::structure", "{:#x}", f.entry(db));
    db.note_l2();
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            Structured::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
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
    if !h.done {
        p.done = false;
    }
    if !h.diagnostics.is_empty() {
        let mut all = h.diagnostics.clone();
        all.append(&mut p.diagnostics);
        p.diagnostics = all;
    }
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
#[salsa::tracked(returns(ref), lru = 1024)]
pub fn types<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<TypeStore> {
    let _prof = prof_core::profile_scope!("db::types", "{:#x}", f.entry(db));
    db.note_l2();
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            TypeStore::new(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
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
    let value = types_for_func(&h.value, &merged);
    let mut diagnostics = h.diagnostics.clone();
    if !pdb.diagnostics.is_empty() {
        diagnostics.extend(pdb.diagnostics.iter().cloned());
    }
    Partial { value, done: h.done && pdb.done, diagnostics }
}

/// TPI образа: один раз на `ImageInput`, не на функцию. Нет байт — `None`
/// и `done`. Битый файл — `None` с `PdbTypes` по базе образа.
#[salsa::tracked(returns(ref))]
fn pdb_type_store(db: &dyn Db, img: ImageInput) -> Partial<Option<TypeStore>> {
    let _prof = prof_core::profile_scope!("db::pdb_type_store", category = "db");
    let Some(bytes) = img.pdb(db) else {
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
    }
}

/// Напечатанный C функции `f` (B4/C): [`emit_c`] из High, дерева, сигнатуры и [`types`].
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
/// типов и печати сливаются; `done` ложен, если High, дерево или типы
/// частичны.
#[salsa::tracked(returns(ref), lru = 1024)]
pub fn decompile<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Decompiled> {
    db.note_l2();
    decompile_with_names(db, img, f, None)
}

/// Печать C с опциональной картой имён. Overlay в salsa не пишется: карта —
/// аргумент CLI/MCP, не вход базы.
pub fn decompile_with_names<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    names: Option<&BTreeMap<u64, String>>,
) -> Partial<Decompiled> {
    let _prof = prof_core::profile_scope!("db::decompile", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    if let Some(r) = vir_low(db, img, f).refused.first() {
        return Partial::partial(
            Decompiled::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: r.error.to_string() },
        );
    }
    if let Err(e) = vir_ssa(db, img, f) {
        return Partial::partial(
            Decompiled::empty(),
            Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
        );
    }
    let h = high(db, img, f);
    let st = structure(db, img, f);
    let sig = signature(db, img, f);
    let t = types(db, img, f);
    let bits = img.parsed(db).bits();
    // DEC-4: имена ячеек IAT — из образа, всегда (не overlay, не аргумент).
    let imports = crate::names_query::import_slot_names(db, img);
    let emitted = emit_c_named(
        &h.value,
        &st.value,
        &sig.value,
        entry,
        bits,
        Some(&t.value),
        names,
        Some(imports),
    );
    let mut diagnostics = st.diagnostics.clone();
    if !t.diagnostics.is_empty() {
        diagnostics.extend(t.diagnostics.iter().cloned());
    }
    if !emitted.diagnostics.is_empty() {
        diagnostics.extend(emitted.diagnostics.iter().cloned());
    }
    Partial {
        value: Decompiled {
            text: emitted.text,
            spans: emitted.spans,
            diagnostics: diagnostics.clone(),
        },
        done: h.done && st.done && t.done && emitted.diagnostics.is_empty(),
        diagnostics,
    }
}

/// Сигнатура функции `f` (B1, задача 5) — **первый цикличный запрос
/// проекта**.
///
/// Зависит от `signature` своих прямых вызываемых, а граф вызовов содержит
/// циклы (рекурсия), поэтому запрос объявлен с неподвижной точкой:
/// [`signature_initial`] даёт голову цикла `Signature::bottom` («ничего не
/// известно»), а [`signature_cycle`] решает на каждой итерации, продолжать
/// или обрывать. Потолок — `Budget::deterministic(Profile::Default).iterations`
/// (32): он обязан сработать раньше собственного предела salsa
/// (`MAX_ITERATIONS = 200`), который не оговорка, а паника.
///
/// **Почему именно 32 — по замеру, а не на глаз.** Число итераций не
/// зависит от размера образа: salsa крутит одну компоненту сильной
/// связности графа вызовов, за итерацию знание переходит через одно ребро,
/// и граница — это высота решётки, помноженная на диаметр компоненты.
/// Замер задачи 5 (`Database::take_iterations` — события
/// `WillIterateCycle`, тот же счётчик, что `Cycle::iteration()`) по всем 80
/// бинарям корпуса, `notepad.exe` и `kernel32.dll`: наибольшая итерация —
/// **2** (`lua-x86-O2`, 72 функции на циклах, 9 голов), у всех остальных 0
/// или 1; ни одной сигнатуры с `BudgetExhausted`. Запас до потолка —
/// шестнадцатикратный, и он пинуется тестом
/// `the_fixpoint_stays_far_below_the_iteration_cap`.
///
/// **Потолок стережёт немонотонность, а не размер графа.** Неподвижная
/// точка над решёткой конечной высоты сходится сама, если шаг монотонен;
/// шаг здесь — `infer_signature` как функция от сигнатур вызываемых
/// (всё остальное в ревизии неизменно). Слияние свидетельств
/// (`Evidence::add`: уверенность — максимум, род — от первого свидетельства
/// с максимальной уверенностью) монотонно, **пока уверенности вызываемых не
/// падают**, а упасть они могут ровно одним способом: исчерпание бюджета в
/// `infer_signature` очищает `params` целиком. Пока в бюджете были стенные
/// часы, такое исчерпание было недетерминировано — на одной итерации
/// успели, на другой нет, — и значение могло колебаться сколь угодно долго;
/// рулинг R12 задачи 5b часы у запроса отнял
/// ([`Budget::deterministic`]), и теперь шаг — функция от одних входов:
/// исчерпание по операциям на одном и том же входе случается либо всегда,
/// либо никогда. Потолок всё равно остаётся: он дешёвая страховка от
/// немонотонности, которую в шаг может внести будущая стадия, и обрыв
/// `MAX_ITERATIONS = 200` у salsa — паника, а не оговорка.
///
/// **Зависимости от вызывающих нет — и это рулинг.** Свидетельство от
/// вызывающих (что они кладут в аргументные регистры и читают ли результат)
/// добывается [`caller_site`] по их **SSA и кадру**, а не по их сигнатуре:
/// возьми запрос зависимость от `signature` вызывающих — и каждое ребро
/// графа стало бы циклом, а вся компонента связности — одним fixpoint'ом.
/// Сквозная передача параметра («функция только передаёт `rdx` дальше»)
/// покрывается свидетельством от вызываемых, у которых зависимость есть.
///
/// **Диагностики: снимается ровно одна запись — слепой дубль ядра.** Ядро
/// `infer_signature` кадра-как-`Partial` не видит и, найдя
/// `!frame.balanced`, называет причину само — одной записью по адресу входа
/// («кадр не сбалансирован: стековые параметры ненадёжны»). `analyze_frame`
/// при этом уже назвал свою, и не одну: по адресу каждой виновной операции
/// и словами о том, что именно не сошлось. Запрос переносит в ответ
/// диагностики кадра (они точнее) и снимает **эту единственную** запись
/// ядра, опознавая её по тексту ([`BLIND_UNBALANCED`]), — и только если
/// кадр действительно сказал `FrameUnbalanced`: если он почему-либо
/// промолчал (например, оборвался по бюджету на фиксированной точке),
/// запись ядра остаётся, и факт не теряется.
///
/// Снимать **по роду** нельзя: тем же родом ядро называет ещё и позицию
/// параметра за `MAX_PARAMS` («столько параметров не бывает — кадр прочитан
/// неверно»), тоже по адресу входа. Это факт, которого у кадра нет вовсе, и
/// он доходит до потребителя целым. Поэтому `FrameUnbalanced` в ответе —
/// это все причины кадра плюс, если ядро её нашло, причина ядра про потолок
/// позиций.
///
/// Всякая диагностика кадра снимает `done`: сигнатура посчитана по кадру, за
/// который стадия кадра не поручилась целиком.
#[salsa::tracked(returns(ref), cycle_fn = signature_cycle, cycle_initial = signature_initial)]
pub fn signature<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Signature> {
    let _prof = prof_core::profile_scope!("db::signature", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    let abi = abi_of(db, img);
    // Отказ построителя SSA — честный `Refusal` с `Signature::bottom`, как у
    // `frame`: сигнатура наследует тотальность decomp (спек §5.1).
    let ssa = match vir_ssa(db, img, f) {
        Ok(ssa) => ssa,
        Err(e) => {
            return Partial::partial(
                Signature::bottom(&abi),
                Diagnostic { kind: DiagnosticKind::Refusal, addr: entry, message: e.to_string() },
            );
        }
    };
    let fr = frame(db, img, f);

    // Вызываемые: прямой `call` на найденную функцию. Цель вне `functions`
    // пропускается — у неё нет CFG, и спрашивать её сигнатуру значило бы
    // поднимать что попало (то же правило, что у `call_purges`). Здесь и
    // заводится цикл: `signature(f)` спрашивает `signature(цель)`.
    let found = functions(db, img);
    let mut callees: Vec<(u64, &Signature)> = Vec::new();
    for (at, target) in direct_calls_of(ssa) {
        if found.binary_search(&target).is_err() {
            continue;
        }
        callees.push((at, &signature(db, img, Function::new(db, target)).value));
    }

    // Вызывающие: их точки вызова (по их SSA и кадру), не их сигнатура (см.
    // рулинг в доке), — через L1-мемо [`caller_sites`], не через SSA
    // вызывающего напрямую (BD-11, там же почему).
    let mut callers: Vec<CallerSite> = Vec::new();
    for &caller in call_graph(db, img).callers.get(&entry).map_or(&[][..], Vec::as_slice) {
        let sites = caller_sites(db, img, Function::new(db, caller));
        callers.extend(sites.iter().filter(|(target, _)| *target == entry).map(|(_, s)| s.clone()));
    }

    let mut p = infer_signature(
        ssa,
        &fr.value,
        &abi,
        &callees,
        &callers,
        Budget::deterministic(Profile::Default),
    );
    // Снимается **ровно одна** запись — слепой дубль ядра, — и только если
    // кадр уже назвал причину сам. По роду снимать нельзя: `FrameUnbalanced`
    // ядро пишет ещё и о позиции параметра за `MAX_PARAMS`, а это факт,
    // которого у кадра нет вовсе, и терять его — прятать «кадр прочитан
    // неверно».
    if fr.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced)
        && let Some(i) = p.diagnostics.iter().position(|d| is_blind_unbalanced(d, entry))
    {
        p.diagnostics.remove(i);
    }
    if !fr.diagnostics.is_empty() {
        p.done = false;
        let mut all = fr.diagnostics.clone();
        all.append(&mut p.diagnostics);
        p.diagnostics = all;
    }
    p
}

/// Точки вызова функции `f` глазами вызывающего — свидетельство, которое
/// [`signature`] её вызываемых берёт о своих вызывающих: `(цель, точка)`
/// для каждого прямого `call` на функцию из `functions`, в порядке блоков
/// SSA. SSA не построилась — пусто: такой вызывающий свидетельства не даёт.
///
/// **Отдельный запрос ради слоёв памяти (BD-11).** Раньше `signature(g)`
/// читал `vir_ssa`/`frame` каждого вызывающего сам — межфункциональное ребро
/// прямо в слой L2. Вытесненное мемо L2, пересчитанное на новой ревизии,
/// дату откатить не может (сравнить не с чем) и считается изменённым; через
/// такое ребро один пересчитанный SSA будил сигнатуры всех вызываемых, те —
/// SSA своих вызывающих, и после любой ревизии (патч или просто 256-е
/// исключительное обращение к базе — счётчик отмен salsa восьмибитный)
/// клик пересчитывал всё замыкание по графу вызовов. Этот запрос — L1: мал
/// (десятки байт на вызов), не вытесняется, и его равный ответ откатывает
/// дату — волна останавливается на нём.
#[salsa::tracked(returns(ref))]
pub fn caller_sites<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Vec<(u64, CallerSite)> {
    let _prof = prof_core::profile_scope!("db::caller_sites", "{:#x}", f.entry(db));
    let Ok(ssa) = vir_ssa(db, img, f) else { return Vec::new() };
    let found = functions(db, img);
    let calls: Vec<(u64, u64)> =
        direct_calls_of(ssa).filter(|(_, target)| found.binary_search(target).is_ok()).collect();
    if calls.is_empty() {
        return Vec::new();
    }
    let ats: Vec<u64> = calls.iter().map(|&(at, _)| at).collect();
    let fr = frame(db, img, f);
    calls
        .iter()
        .zip(caller_sites_at(ssa, &fr.value, &abi_of(db, img), &ats))
        .filter_map(|(&(_, target), site)| site.map(|s| (target, s)))
        .collect()
}

/// Голова цикла: `Signature::bottom` — «про эту функцию не известно ничего».
///
/// `complete`, а не `partial`: незнание здесь — не диагностика, а точка
/// старта итерации, и первый же настоящий проход её перезапишет. Подпись
/// (`db`, `salsa::Id`, входы) — как у `min_initial` в `salsa/tests/cycle.rs`.
fn signature_initial<'db>(
    db: &'db dyn Db,
    _id: salsa::Id,
    img: ImageInput,
    _f: Function<'db>,
) -> Partial<Signature> {
    Partial::complete(Signature::bottom(&abi_of(db, img)))
}

/// Шаг неподвижной точки: [`cap_cycle`] с потолком из профиля по умолчанию.
/// Подпись (`db`, `cycle`, прошлое значение, новое, входы) — как у
/// `cycle_recover` в `salsa/tests/cycle.rs`.
fn signature_cycle<'db>(
    db: &'db dyn Db,
    cycle: &salsa::Cycle,
    last: &Partial<Signature>,
    value: Partial<Signature>,
    _img: ImageInput,
    f: Function<'db>,
) -> Partial<Signature> {
    let cap = Budget::deterministic(Profile::Default).iterations;
    cap_cycle(last, value, cycle.iteration(), cap, f.entry(db))
}

/// Рабочий набор L2 ([`crate::Database::set_decomp_working_set`]) для
/// запросов этого модуля: `set_lru_capacity` salsa видна только здесь.
pub(crate) fn set_l2_capacity(db: &mut dyn Db, functions: usize) {
    frame::set_lru_capacity(db, functions);
    high::set_lru_capacity(db, functions);
    structure::set_lru_capacity(db, functions);
    types::set_lru_capacity(db, functions);
    decompile::set_lru_capacity(db, functions);
}

/// Потолок итераций fixpoint'а: до `cap` — значение итерации, на `cap` и
/// выше — прошлое значение с `BudgetExhausted` по адресу `addr`.
///
/// Отдельная `pub fn`, а не тело `signature_cycle`: потолок можно проверить
/// тестом, не подбирая корпусу настоящий цикл длиной в тридцать две
/// итерации.
///
/// **Идемпотентна, и это обязательное свойство, а не удобство.** salsa видит
/// сходимость только тогда, когда `cycle_fn` вернёт значение, равное
/// прошлому; вернув «прошлое + ещё одна диагностика» дважды подряд, запрос
/// крутился бы до собственного предела salsa (`MAX_ITERATIONS = 200`), а тот
/// не оговорка, а паника. Поэтому вторая запись `BudgetExhausted` не
/// добавляется: обрыв на итерации `cap` даёт значение `X`, обрыв на `cap+1`
/// — то же `X`, и цикл закрывается.
pub fn cap_cycle(
    last: &Partial<Signature>,
    value: Partial<Signature>,
    iteration: u32,
    cap: u32,
    addr: u64,
) -> Partial<Signature> {
    if iteration < cap {
        return value;
    }
    let mut v = last.clone();
    if !v.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted) {
        v.done = false;
        v.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr,
            message: format!("fixpoint по графу вызовов не сошёлся за {cap} итераций"),
        });
    }
    v
}

/// Слепой `FrameUnbalanced` ядра — тот, который [`signature`] снимает: ядро
/// пишет его перед разбором, когда `!frame.balanced`, по адресу входа и
/// этими самыми словами (`vect-decomp/src/signature.rs`, `infer_signature`).
///
/// Опознаётся по тексту, а не по роду, и это сознательно: `FrameUnbalanced`
/// ядро пишет ещё и о позиции параметра за `MAX_PARAMS` — тоже по адресу
/// входа, — и тот факт кадру неизвестен, терять его нельзя. Ни рода, ни
/// адреса, ни порядка для различения не хватает; единственная устойчивая
/// зацепка сегодня — литерал. Заводить ради него отдельный
/// `DiagnosticKind` — менять словарь диагностик всего декомпилятора ради
/// одного потребителя; правильный дешёвый шаг — `pub const` с этим текстом
/// в `vect-decomp`, чтобы связь проверял компилятор (записано в отчёт
/// задачи 5).
const BLIND_UNBALANCED: &str = "кадр не сбалансирован: стековые параметры ненадёжны";

/// Та ли это запись: род, адрес входа и текст ядра — все три сразу.
fn is_blind_unbalanced(d: &Diagnostic, entry: u64) -> bool {
    d.kind == DiagnosticKind::FrameUnbalanced && d.addr == entry && d.message == BLIND_UNBALANCED
}

/// Прямые вызовы SSA: `(адрес вызова, цель)` для каждого `Call` с
/// константной целью, в порядке блоков. `CallInd` цели не имеет и сюда не
/// попадает.
fn direct_calls_of(ssa: &SsaFunc) -> impl Iterator<Item = (u64, u64)> + '_ {
    ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| op.code == OpCode::Call).filter_map(|op| {
        match op.inputs.first() {
            Some(Operand::Const { value, .. }) => Some((op.addr, *value)),
            _ => None,
        }
    })
}
