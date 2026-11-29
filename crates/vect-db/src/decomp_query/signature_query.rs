//! Сигнатура функции — цикличный запрос по графу вызовов, точки вызова глазами вызывающего и потолок неподвижной точки.

use vect_decomp::frame::Frame;
use vect_decomp::signature::{
    CallerSite, Confidence, ProofRole, RetFact, ReturnHints, Signature, SiteHints, ValueKind,
    caller_sites_kept, exit_call_leaves, infer_signature_with, kept_candidates,
    xmm_pass_candidates,
};
use vect_decomp::{Budget, Diagnostic, DiagnosticKind, Partial, Profile};
use vect_ir::{OpCode, Operand, SsaFunc};

use super::abi_of;
use super::local::local_signature;
use super::transient::transient;
use crate::cache::products::Sig;
use crate::call_budget::{CALLERS_MAX, DEPTH_BAND, SCC_MAX, call_sccs, depth_band};
use crate::calls_query::call_graph;
use crate::plausibility::excluded_region;
use crate::queries::{Function, functions};
use crate::{Db, ImageInput};

/// Сигнатура функции `f` (B1, задача 5) — цикличный запрос по графу
/// вызовов с неподвижной точкой; бюджеты, рулинги и диагностики — у мемо
/// (`signature_memo`).
///
/// **Кэш (CAS-1).** Мемо внутри неподвижной точки только *читает* кэш —
/// там лишь окончательные значения прошлых сеансов; пишет эта обёртка вне
/// цикла (и прогрев по компонентам), иначе в кэш попало бы промежуточное
/// значение итерации.
pub fn signature<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Partial<Signature> {
    let v = signature_memo(db, img, f);
    crate::cache::remember::<Sig>(db, img, f.entry(db), v);
    v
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
/// добывается [`caller_sites`] по их **SSA и кадру**, а не по их сигнатуре:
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
///
/// **Бюджеты и память (MEM-1a).** Свою SSA и кадр запрос строит транзитно
/// ([`transient`]) — после сигнатур вызываемых, так что рекурсия по графу не
/// держит SSA функций пути, и мемо L2 не остаётся. Неподвижная точка — только
/// в компоненте до [`SCC_MAX`] функций; вызываемый той же большей
/// компоненты и вызываемый из другой полосы глубины конденсации
/// ([`DEPTH_BAND`]) берутся по локальной сигнатуре, вызывающие — первые
/// [`CALLERS_MAX`] по адресу; каждый срабатывший бюджет —
/// `BudgetExhausted` с числами. Всё это функции графа вызовов
/// ([`call_sccs`]): ответ один на каждом прогоне, в каком бы порядке ни
/// спрашивали.
///
/// **Исключённые области (MEM-1b, [`excluded_region`]).** Функция в
/// области, исключённой из межпроцедурного анализа, — её локальная
/// сигнатура; вызов в исключённую область — «неизвестно»
/// (`Signature::bottom`), вызывающий оттуда — не свидетель. Каждое —
/// `ExcludedRegion` с доказательством области.
#[salsa::tracked(returns(ref), cycle_fn = signature_cycle, cycle_initial = signature_initial)]
pub(crate) fn signature_memo<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Signature> {
    let _prof = prof_core::profile_scope!("db::signature", "{:#x}", f.entry(db));
    if let Some(v) = crate::cache::served_checked::<Sig>(db, img, f.entry(db)) {
        return v;
    }
    crate::cache::computed::<Sig>(db, img);
    signature_compute(db, img, f)
}

/// Тело [`signature_memo`] — без кэша (самопроверка зовёт его вне цикла:
/// шаг неподвижной точки от окончательных сигнатур вызываемых должен дать
/// то же значение).
pub(crate) fn signature_compute<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Signature> {
    let entry = f.entry(db);
    let abi = abi_of(db, img);
    if let Some(region) = excluded_region(db, img, entry) {
        let mut p = local_signature(db, img, f).clone();
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::ExcludedRegion,
            addr: entry,
            message: format!(
                "сигнатура: функция в исключённой области — без межпроцедурного анализа; {}",
                region.proof()
            ),
        });
        return p;
    }
    // Отказ построителя SSA — честный `Refusal` с `Signature::bottom`, как у
    // `frame`: сигнатура наследует тотальность decomp (спек §5.1).
    let facts = call_facts(db, img, f);
    let calls = match &facts.calls {
        Ok(calls) => calls,
        Err(e) => {
            // SSA не построилась: если из-за отказа подъёма — назвать каждую
            // отказанную инструкцию (транзитный Low — L1 не читает L2).
            let low = transient(db, img, f).low;
            return super::ssa_refused(Signature::bottom(&abi), entry, &low, e);
        }
    };

    // Вызываемые: прямой `call` на найденную функцию (`call_facts`: цель вне
    // `functions` пропущена — у неё нет CFG). Здесь и заводится цикл:
    // `signature(f)` спрашивает `signature(цель)` — в пределах бюджетов
    // (`call_budget`): вызываемый той же компоненты сверх `SCC_MAX` и
    // вызываемый из другой полосы глубины — по локальной сигнатуре.
    // Сигнатуры вызываемых — **до** своей SSA: рекурсия по графу не держит
    // SSA функций пути (MEM-1a).
    let sccs = call_sccs(db, img);
    let me = sccs.scc_of(entry);
    let (mut in_big_scc, mut other_band) = (0usize, 0usize);
    let unknown = Signature::bottom(&abi);
    let mut into_excluded: Vec<&crate::RegionVerdict> = Vec::new();
    let mut callees: Vec<(u64, &Signature)> = Vec::with_capacity(calls.len());
    // Неполная сигнатура вызываемого (`done == false`) — по месту в `callees`.
    let mut partial_callee: Vec<Option<&Partial<Signature>>> = Vec::with_capacity(calls.len());
    // Calls and tails into this function's own component under the fixed
    // point (`ReturnHints::recursive`): their bottom is the iteration's start.
    let mut recursive: Vec<u64> = Vec::new();
    for &(at, target) in calls.iter().chain(&facts.tails) {
        if let Some(region) = excluded_region(db, img, target) {
            into_excluded.push(region);
            callees.push((at, &unknown));
            partial_callee.push(None);
            continue;
        }
        let g = Function::new(db, target);
        let mut same = false;
        let local = match (me, sccs.scc_of(target)) {
            (Some(m), Some(t)) if t.id == m.id => {
                let big = m.size > SCC_MAX;
                in_big_scc += usize::from(big);
                same = !big;
                big
            }
            (Some(m), Some(t)) => {
                let other = depth_band(t.depth) != depth_band(m.depth);
                other_band += usize::from(other);
                other
            }
            _ => false,
        };
        let sig = if local { local_signature(db, img, g) } else { signature_memo(db, img, g) };
        // Every member the fixpoint computes, by the call graph — not by
        // `done`, which a member's own diagnostic clears at every iteration
        // ([`vect_decomp::in_fixpoint`]). A refused member's bottom is no
        // iteration's start: it stays a callee not known. The graph has the
        // tail edges this loop follows ([`call_sccs`]): a cycle an ILT stub
        // `t: jmp f` or a forwarder `g: ...; jmp f` closes is one component
        // too, whichever member is asked first.
        if same && vect_decomp::in_fixpoint(sig) {
            recursive.push(at);
        }
        callees.push((at, &sig.value));
        partial_callee.push((!sig.done).then_some(sig));
    }

    // Вызывающие: их точки вызова (по их SSA и кадру), не их сигнатура (см.
    // рулинг в доке), — через L1-мемо [`call_facts`], не через SSA
    // вызывающего напрямую (BD-11, там же почему); первые `CALLERS_MAX` по
    // адресу.
    let all_callers = call_graph(db, img).callers.get(&entry).map_or(&[][..], Vec::as_slice);
    let mut callers: Vec<CallerSite> = Vec::new();
    let mut from_excluded: Vec<&crate::RegionVerdict> = Vec::new();
    for &caller in all_callers.iter().take(CALLERS_MAX) {
        if let Some(region) = excluded_region(db, img, caller) {
            from_excluded.push(region);
            continue;
        }
        callers.extend(sites_for(caller_sites(db, img, Function::new(db, caller)), entry));
    }

    let t = transient(db, img, f);
    let ssa = match &t.ssa {
        Ok(ssa) => ssa,
        Err(e) => return super::ssa_refused(Signature::bottom(&abi), entry, &t.low, e),
    };
    if let Some(mut sig) = thunk_signature(db, img, ssa) {
        let declared = RetFact::own(entry, ProofRole::Declared, true);
        sig.ret_proof = sig.ret.map(|_| declared).into_iter().collect();
        return Partial::complete(sig);
    }
    if let Some(i) = jump_thunk_signature(ssa, &callees) {
        let (at, g) = callees[i];
        return thunk_of(g, at, partial_callee[i], entry);
    }
    let fr = t.frame(db, img, f);
    // Whether the integer return is needed, over the callers' graph
    // (`ret_demand`, no signatures read), on x86 and x64 alike. Calls proven
    // to keep `eax`/`rax` (the /GS cookie check): the value before them
    // reaches the exits (summaries are L1 and read no signature).
    // A call proven neither way is no evidence of a `void` result.
    let keeps = kept_calls(db, img, entry, ssa, &abi, calls);
    // x64: the same walk over `xmm0` — the integer's demand says nothing
    // of a float return.
    let float_demand = if abi.bits == 64 {
        *super::demand_query::float_demand(db, img, f)
    } else {
        Default::default()
    };
    let (void_grounded, declared) = declared_leaves(db, img, ssa, &fr.value, &abi, &keeps);
    // x64: what the readers, behind the callers handing the result on too,
    // take of `rax` (`read_width`: no signature read either).
    let read_width = if abi.bits == 64 {
        *super::demand_query::read_width(db, img, f)
    } else {
        Default::default()
    };
    let hints = ReturnHints {
        demand: *super::demand_query::ret_demand(db, img, f),
        float_demand,
        read_width,
        kept: keeps.kept,
        unproven: keeps.unproven,
        void_grounded,
        callers_complete: super::demand_query::callers_complete(db, img, entry),
        recursive: {
            recursive.sort_unstable();
            recursive
        },
        declared,
    };
    let p = infer_signature_with(
        ssa,
        &fr.value,
        &abi,
        &callees,
        &callers,
        &hints,
        Budget::deterministic(Profile::Default),
    );
    let mut p = with_frame_diagnostics(p, &fr, entry);
    // Невозврат по графу вызовов (`noreturn_functions`: хвост в функцию,
    // которая не возвращается, — тоже невозврат); форма выходов одна его не
    // видит — хвостовой переход для неё выход.
    // A function that never returns has no result either: a caller's read
    // after the call is dead code, not demand.
    if crate::queries::is_noreturn(db, img, f) {
        p.value.noreturn = true;
        p.value.ret = None;
        p.value.ret_byte_fit = false;
        p.value.ret_pending = false;
        p.value.ret_width_guessed = false;
        p.value.ret_proof.clear();
    }
    let mut budget = |message: String| {
        p.done = false;
        p.push(Diagnostic { kind: DiagnosticKind::BudgetExhausted, addr: entry, message });
    };
    if let Some(m) = me.filter(|_| in_big_scc > 0) {
        budget(format!(
            "сигнатура: компонента графа вызовов из {} функций > {SCC_MAX} — без неподвижной \
             точки, {in_big_scc} вызовов внутри неё взяты по локальной сигнатуре",
            m.size
        ));
    }
    if let Some(m) = me.filter(|_| other_band > 0) {
        budget(format!(
            "сигнатура: глубина конденсации {} — {other_band} вызовов в другую полосу глубины \
             (по {DEPTH_BAND}) взяты по локальной сигнатуре",
            m.depth
        ));
    }
    if all_callers.len() > CALLERS_MAX {
        budget(format!(
            "сигнатура: вызывающих {} > {CALLERS_MAX} — свидетельства только первых \
             {CALLERS_MAX} по адресу",
            all_callers.len()
        ));
    }
    excluded_note(
        &mut p,
        entry,
        "вызовов в исключённую область взяты как неизвестные",
        &into_excluded,
    );
    excluded_note(
        &mut p,
        entry,
        "вызывающих из исключённой области — не свидетели",
        &from_excluded,
    );
    p
}

/// MEM-1b: диагностика `ExcludedRegion` — сколько свидетельств пропущено и
/// доказательство каждой области (по разу).
fn excluded_note(
    p: &mut Partial<Signature>,
    entry: u64,
    what: &str,
    regions: &[&crate::RegionVerdict],
) {
    if regions.is_empty() {
        return;
    }
    let mut proofs: Vec<String> = regions.iter().map(|r| r.proof()).collect();
    proofs.dedup();
    p.done = false;
    p.push(Diagnostic {
        kind: DiagnosticKind::ExcludedRegion,
        addr: entry,
        message: format!("сигнатура: {} {what}; {}", regions.len(), proofs.join("; ")),
    });
}

/// Перенести диагностики кадра в сигнатуру — общее у [`signature`] и
/// локальной сигнатуры ([`super::local_signature`]).
///
/// Снимается **ровно одна** запись — слепой дубль ядра, — и только если
/// кадр уже назвал причину сам. По роду снимать нельзя: `FrameUnbalanced`
/// ядро пишет ещё и о позиции параметра за `MAX_PARAMS`, а это факт,
/// которого у кадра нет вовсе, и терять его — прятать «кадр прочитан
/// неверно».
pub(super) fn with_frame_diagnostics(
    mut p: Partial<Signature>,
    fr: &Partial<Frame>,
    entry: u64,
) -> Partial<Signature> {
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

/// Calls of `caller` proven to keep `eax`/`rax` (`ReturnHints::kept`) and
/// those proven neither way (`ReturnHints::unproven`) — asked only of the
/// calls that can matter ([`kept_candidates`]), so the callees' summaries
/// are read for the /GS epilogue and not for every call.
fn kept_calls(
    db: &dyn Db,
    img: ImageInput,
    caller: u64,
    ssa: &SsaFunc,
    abi: &vect_decomp::Abi,
    calls: &[(u64, u64)],
) -> super::keeps::KeptCalls {
    let candidates = kept_candidates(ssa, abi);
    if candidates.is_empty() {
        return Default::default();
    }
    let asked: Vec<(u64, u64)> =
        calls.iter().copied().filter(|(at, _)| candidates.binary_search(at).is_ok()).collect();
    super::calls_keeping(db, img, caller, &asked, abi.ret_int)
}

/// Calls through an import slot whose `eax`/`rax` result reaches an exit of
/// the function, by the import's declaration: those declared `void`
/// (`free`, `clearerr`: `ReturnHints::void_grounded`) and the others' declared
/// result (`_gmtime64`, `strlen`: `ReturnHints::declared`). Asked only of the
/// calls at the exits ([`exit_call_leaves`]: `rax` and x64 `xmm0` leaves at
/// the `Return`s and the direct tails), and of the import tails the frame
/// takes for exits (`jmp [__imp_memcmp]`: by the jump's address). Declarations
/// are no signatures of the fixed point: no cycle — the local signature
/// reads them too ([`super::local::local_facts`], `keeps` empty).
///
/// A found callee is never grounded here, and asking would be wasted: its
/// result reaching this function's exit makes this function a caller that
/// hands it on (`CallerSite::ret_lo` `Forwarded`), so the callee's own
/// demand (`ret_demand`) is at most this function's — `Unused` only where
/// this function's is `Unused` too, and then nothing asks for a `void`
/// leaf (`exit_paths::infer_return`).
pub(super) fn declared_leaves(
    db: &dyn Db,
    img: ImageInput,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &vect_decomp::Abi,
    keeps: &super::keeps::KeptCalls,
) -> (Vec<u64>, Vec<(u64, vect_decomp::Return)>) {
    let tails: Vec<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let leaves = exit_call_leaves(ssa, abi, &keeps.kept, &keeps.unproven, &tails);
    let (mut void, mut declared) = (Vec::new(), Vec::new());
    // An import tail the frame takes for an exit (`jmp [__imp_X]`): the
    // exit's result is the import's, keyed by the jump's address.
    let slot_tails = slot_tails_of(ssa).into_iter().filter(|(at, _)| tails.contains(at));
    let slot_calls =
        slot_calls_of(ssa).into_iter().filter(|(at, _)| leaves.binary_search(at).is_ok());
    for (at, slot) in slot_calls.chain(slot_tails) {
        match import_slot_signature(db, img, slot) {
            Some(s) if s.ret.is_none() => void.push(at),
            Some(s) => declared.extend(s.ret.map(|r| (at, r))),
            None => {}
        }
    }
    void.sort_unstable();
    void.dedup();
    declared.sort_unstable_by_key(|&(at, _)| at);
    declared.dedup_by_key(|&mut (at, _)| at);
    (void, declared)
}

/// Точки вызова `caller` на функцию `entry` — в порядке блоков его SSA.
pub(super) fn sites_for(
    sites: &[(u64, CallerSite)],
    entry: u64,
) -> impl Iterator<Item = CallerSite> + '_ {
    let i = sites.partition_point(|(target, _)| *target < entry);
    sites[i..].iter().take_while(move |(target, _)| *target == entry).map(|(_, s)| s.clone())
}

/// Что функция `f` знает о своих прямых вызовах — L1, по одной SSA и кадру,
/// построенным транзитно (`transient`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallFacts {
    /// `(адрес вызова, цель)` прямых `call` на найденные функции, в порядке
    /// блоков SSA; `Err` — SSA не построилась (текст ошибки построителя).
    pub calls: Result<Vec<(u64, u64)>, String>,
    /// Точки вызова глазами вызывающего ([`caller_sites`]), **по цели**
    /// (устойчиво: у одной цели — в порядке блоков SSA).
    pub sites: Vec<(u64, CallerSite)>,
    /// `(адрес перехода, цель)` хвостовых переходов на найденные функции
    /// (`jmp f` вместо `call f; ret`): их сигнатура — такое же свидетельство
    /// о регистрах, что и у вызова.
    pub tails: Vec<(u64, u64)>,
}

/// [`CallFacts`] функции `f`.
///
/// **Отдельный запрос ради слоёв памяти (BD-11, MEM-1a).** Раньше
/// `signature(g)` читал `vir_ssa`/`frame` каждого вызывающего сам —
/// межфункциональное ребро прямо в слой L2. Вытесненное мемо L2,
/// пересчитанное на новой ревизии, дату откатить не может (сравнить не с
/// чем) и считается изменённым; через такое ребро один пересчитанный SSA
/// будил сигнатуры всех вызываемых, те — SSA своих вызывающих, и после любой
/// ревизии (патч или просто 256-е исключительное обращение к базе — счётчик
/// отмен salsa восьмибитный) клик пересчитывал всё замыкание по графу
/// вызовов. Этот запрос — L1: мал (десятки байт на вызов), не вытесняется,
/// его равный ответ откатывает дату — волна останавливается на нём; а SSA и
/// кадр он строит транзитно и мемо L2 не оставляет («L1 не читает L2»).
#[salsa::tracked(returns(ref))]
pub fn call_facts<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> CallFacts {
    let _prof = prof_core::profile_scope!("db::call_facts", "{:#x}", f.entry(db));
    crate::cache::serve::<crate::cache::products::Calls>(db, img, f.entry(db), || {
        call_facts_compute(db, img, f)
    })
}

/// Тело [`call_facts`] — без кэша.
fn call_facts_compute<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> CallFacts {
    let t = transient(db, img, f);
    let ssa = match &t.ssa {
        Ok(ssa) => ssa,
        Err(e) => {
            return CallFacts { calls: Err(e.to_string()), sites: Vec::new(), tails: Vec::new() };
        }
    };
    let found = functions(db, img);
    let calls: Vec<(u64, u64)> =
        direct_calls_of(ssa).filter(|(_, target)| found.binary_search(target).is_ok()).collect();
    let fr = t.frame(db, img, f);
    let tails: Vec<(u64, u64)> = vect_decomp::tail_targets(ssa, &fr.value)
        .into_iter()
        .filter(|(_, target)| found.binary_search(target).is_ok())
        .collect();
    if calls.is_empty() {
        return CallFacts { calls: Ok(calls), sites: Vec::new(), tails };
    }
    let ats: Vec<u64> = calls.iter().map(|&(at, _)| at).collect();
    let abi = abi_of(db, img);
    // A callee's result passed to the exit through a call that keeps
    // `eax`/`rax` (the /GS cookie check), or may keep it as far as anyone
    // can prove, is forwarded (`CallerSite::ret_lo`).
    let keeps = kept_calls(db, img, f.entry(db), ssa, &abi, &calls);
    // x64: an import declared without a float first argument (`tmpfile`,
    // `clock`) takes no `xmm0` left for it (`CallerSite::ret_xmm`). A
    // declaration's empty list is `(void)`: a variadic one gives no
    // signature (`import_signature`), and an import without one is not
    // asked here.
    // Declarations are no signatures of the fixed point: no cycle.
    // So is a found callee that provably never reads `xmm0` at its entry
    // (its full summary: L1 local summaries composed, no signature) —
    // asked only where another call's `xmm0` is left for it
    // ([`xmm_pass_candidates`]), so a chain `call next; ret` asks none.
    let mut no_float_first: Vec<u64> = match abi.ret_float.filter(|_| abi.bits == 64) {
        Some(xmm) => slot_calls_of(ssa)
            .into_iter()
            .filter(|&(_, slot)| {
                import_slot_signature(db, img, slot)
                    .is_some_and(|s| s.params.first().is_none_or(|p| p.kind != ValueKind::Float))
            })
            .map(|(at, _)| at)
            .chain(super::keeps::calls_not_reading(
                db,
                img,
                f.entry(db),
                &{
                    let asked = xmm_pass_candidates(ssa, &fr.value, &abi);
                    calls
                        .iter()
                        .chain(&tails)
                        .copied()
                        .filter(|(at, _)| asked.binary_search(at).is_ok())
                        .collect::<Vec<_>>()
                },
                xmm,
            ))
            .collect(),
        None => Vec::new(),
    };
    no_float_first.sort_unstable();
    let hints =
        SiteHints { kept: &keeps.kept, unproven: &keeps.unproven, no_float_first: &no_float_first };
    let mut sites: Vec<(u64, CallerSite)> = calls
        .iter()
        .zip(caller_sites_kept(ssa, &fr.value, &abi, &ats, &hints))
        .filter_map(|(&(_, target), site)| site.map(|s| (target, s)))
        .collect();
    sites.sort_by_key(|&(target, _)| target);
    CallFacts { calls: Ok(calls), sites, tails }
}

/// Точки вызова функции `f` глазами вызывающего — свидетельство, которое
/// [`signature`] её вызываемых берёт о своих вызывающих: `(цель, точка)`
/// для каждого прямого `call` на функцию из `functions`, по цели (у одной
/// цели — в порядке блоков SSA). SSA не построилась — пусто: такой
/// вызывающий свидетельства не даёт. Из L1-мемо [`call_facts`].
pub fn caller_sites<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db [(u64, CallerSite)] {
    &call_facts(db, img, f).sites
}

/// Голова цикла: `Signature::bottom` — «про эту функцию не известно ничего».
///
/// `complete`, а не `partial`: незнание здесь — не диагностика, а точка
/// старта итерации, и первый же настоящий проход её перезапишет. Подпись
/// (`db`, `salsa::Id`, прошлое предварительное значение, входы) — как у
/// `min_initial` в `salsa/tests/cycle.rs` (с salsa 0.28.6). Прошлое значение
/// (`Some`, когда участник большего цикла становится новой головой) не
/// берётся: старт всегда с низа, иначе итог зависел бы от порядка обхода.
fn signature_initial<'db>(
    db: &'db dyn Db,
    _id: salsa::Id,
    _previous: Option<&Partial<Signature>>,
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
pub fn cap_cycle<T: Clone>(
    last: &Partial<T>,
    value: Partial<T>,
    iteration: u32,
    cap: u32,
    addr: u64,
) -> Partial<T> {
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
pub(super) fn direct_calls_of(ssa: &SsaFunc) -> impl Iterator<Item = (u64, u64)> + '_ {
    ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| op.code == OpCode::Call).filter_map(|op| {
        match op.inputs.first() {
            Some(Operand::Const { value, .. }) => Some((op.addr, *value)),
            _ => None,
        }
    })
}

/// `call [slot]` through a constant cell: `(call address, slot)` — the slot an
/// import's signature is keyed by ([`crate::import_sig`]).
pub(super) fn slot_calls_of(ssa: &SsaFunc) -> Vec<(u64, u64)> {
    let loads = vect_decomp::high::slot_loads(ssa);
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::CallInd)
        .filter_map(|op| match op.inputs.first() {
            Some(Operand::Value(v)) => loads.get(v).map(|&slot| (op.addr, slot)),
            _ => None,
        })
        .collect()
}

/// `jmp [slot]` out of the function (a block without successors: an import
/// tail call): `(jump address, slot)` — for the C printer
/// (`CallTarget::Tail`) and, at an exit, for the return ([`declared_leaves`]).
pub(super) fn slot_tails_of(ssa: &SsaFunc) -> Vec<(u64, u64)> {
    let loads = vect_decomp::high::slot_loads(ssa);
    ssa.blocks
        .iter()
        .filter(|b| b.succs.is_empty())
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::BranchInd)
        .filter_map(|op| match op.inputs.first() {
            Some(Operand::Value(v)) => loads.get(v).map(|&slot| (op.addr, slot)),
            _ => None,
        })
        .collect()
}

/// A function whose whole body is `jmp [slot]` — an import thunk (the
/// CRT's `__libm_sse2_sin_precise` entry, an `/INCREMENTAL` stub): its
/// signature is the import's. Inferred from the body it would be `void ()`:
/// the jump reads nothing the function can see, so every caller's argument
/// and every read of the result after the call was lost.
///
/// Nothing but the slot's load may happen first: a register written before
/// the jump (`mov ecx, …; jmp [slot]`) would make the thunk's contract its
/// own, not the import's.
pub(super) fn thunk_signature(db: &dyn Db, img: ImageInput, ssa: &SsaFunc) -> Option<Signature> {
    let [b] = ssa.blocks.as_slice() else { return None };
    let temp = |op: &vect_ir::SsaOp| {
        op.output.is_some_and(|v| {
            matches!(ssa.values[v.index()].location,
                vect_ir::Location::Slot(s) if s.space == vect_ir::Space::Temp)
        })
    };
    let plain = b.ops.iter().all(|op| match op.code {
        OpCode::Copy | OpCode::Load => temp(op),
        OpCode::BranchInd => true,
        _ => false,
    });
    if !b.succs.is_empty() || !b.phis.is_empty() || !plain {
        return None;
    }
    let [(_, slot)] = slot_tails_of(ssa)[..] else { return None };
    import_slot_signature(db, img, slot)
}

/// A function whose whole body is `jmp g` to a found function with a known
/// signature (an `/INCREMENTAL` stub, a forwarding wrapper the compiler
/// reduced to its tail call): the jump hands `g` the caller's registers and
/// stack as they are, so its signature is `g`'s — the index of that jump in
/// `callees`. As with [`thunk_signature`], nothing may be written first.
pub(super) fn jump_thunk_signature(ssa: &SsaFunc, callees: &[(u64, &Signature)]) -> Option<usize> {
    let [b] = ssa.blocks.as_slice() else { return None };
    let [jump] = b.ops.as_slice() else { return None };
    if !b.succs.is_empty() || !b.phis.is_empty() || jump.code != OpCode::Branch {
        return None;
    }
    callees.iter().position(|&(at, sig)| {
        at == jump.addr && sig.confidence != vect_decomp::signature::Confidence::Unknown
    })
}

/// The answer of a [`jump_thunk_signature`] thunk at `entry`: `g`'s
/// signature with its confidence as it is, and as incomplete as `g`'s
/// (`partial` — `g`'s own answer when it was not done): a thunk knows no more
/// than its target.
fn thunk_of(
    sig: &Signature,
    at: u64,
    partial: Option<&Partial<Signature>>,
    entry: u64,
) -> Partial<Signature> {
    // What its return rests on: the target's (`at`, the jump), not the
    // target's own facts.
    let mut sig = sig.clone();
    sig.ret_proof = match sig.ret {
        Some(r) if r.confidence == Confidence::Confirmed => {
            vec![RetFact::callee(at, ProofRole::Thunk, Some(r))]
        }
        _ => Vec::new(),
    };
    let Some(g) = partial else { return Partial::complete(sig) };
    let why = g.diagnostics.first();
    Partial::partial(
        sig,
        Diagnostic {
            kind: why.map_or(DiagnosticKind::BudgetExhausted, |d| d.kind.clone()),
            addr: entry,
            message: format!(
                "сигнатура: переходник `jmp` берёт сигнатуру цели, а та неполна{}",
                why.map_or(String::new(), |d| format!(": {}", d.message))
            ),
        },
    )
}

/// The signature of the import a slot names, from its declaration.
pub(super) fn import_slot_signature(db: &dyn Db, img: ImageInput, slot: u64) -> Option<Signature> {
    let token = crate::iat_query::iat_name(db, img, slot).ok()?.token;
    let name = token.rsplit_once('!').map_or(token.as_str(), |(_, n)| n);
    crate::import_sig::import_signature(name, img.parsed(db).bits())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use vect_analysis::{CodeSource, build_ssa, lift_function, recover_cfg, run_passes};
    use vect_decomp::signature::{
        Confidence, Param, ParamLoc, ProofRole, RetFact, Return, Signature, ValueKind,
    };
    use vect_decomp::{Abi, Diagnostic, DiagnosticKind, Partial};
    use vect_lift::x86::X86Lifter;

    use super::jump_thunk_signature;

    const BASE: u64 = 0x40_1000;

    struct Bytes(Vec<u8>);

    impl CodeSource for Bytes {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            let off = usize::try_from(addr.checked_sub(BASE)?).ok()?;
            self.0.get(off..off.checked_add(len)?).map(Cow::Borrowed)
        }

        fn is_executable(&self, addr: u64) -> bool {
            (BASE..BASE + self.0.len() as u64).contains(&addr)
        }
    }

    fn ssa_of(bytes: Vec<u8>) -> vect_ir::SsaFunc {
        let code = Bytes(bytes);
        let dis = crate::queries::disassembler(32);
        let cfg = recover_cfg(&code, &dis, BASE, None);
        let lifter = X86Lifter::new(32);
        let low = lift_function(&code, &dis, &cfg, &lifter);
        let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
        run_passes(&mut ssa);
        ssa
    }

    fn stdcall_two() -> Signature {
        let mut s = Signature::bottom(&Abi::for_bits(32));
        for index in 0..2 {
            s.params.push(Param {
                index,
                loc: ParamLoc::Stack { offset: 4 + 4 * index as i64 },
                kind: ValueKind::Int,
                size: 4,
                confidence: Confidence::Confirmed,
            });
        }
        s.purge = 8;
        s.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
        s.confidence = Confidence::Confirmed;
        s
    }

    /// `jmp g` целиком — сигнатура `g`; запись регистра до перехода или
    /// неизвестная сигнатура цели — нет.
    #[test]
    fn a_whole_body_jump_takes_the_target_signature() {
        let g = stdcall_two();
        // E9 rel32: jmp 0x402000.
        let thunk = ssa_of(vec![0xE9, 0xFB, 0x0F, 0x00, 0x00]);
        let unknown = Signature::bottom(&Abi::for_bits(32));
        assert_eq!(jump_thunk_signature(&thunk, &[(BASE - 8, &unknown), (BASE, &g)]), Some(1));
        assert_eq!(jump_thunk_signature(&thunk, &[(BASE, &unknown)]), None);
        assert_eq!(jump_thunk_signature(&thunk, &[]), None);
        // mov ecx, 1; jmp 0x402000 — контракт свой, не цели.
        let own = ssa_of(vec![0xB9, 1, 0, 0, 0, 0xE9, 0xF6, 0x0F, 0x00, 0x00]);
        assert_eq!(jump_thunk_signature(&own, &[(BASE + 5, &g)]), None);
    }

    /// Переходник знает не больше цели: неполная сигнатура цели — неполный
    /// ответ переходника с причиной, уверенность цели (гипотеза) — его же.
    #[test]
    fn a_thunk_is_as_incomplete_and_as_uncertain_as_its_target() {
        let mut g = stdcall_two();
        // The thunk's return rests on its target's at the jump.
        let mut thunk = g.clone();
        thunk.ret_proof = vec![RetFact::callee(BASE, ProofRole::Thunk, g.ret)];
        assert_eq!(super::thunk_of(&g, BASE, None, BASE), Partial::complete(thunk));
        g.confidence = Confidence::Hypothesis;
        let partial = Partial::partial(
            g.clone(),
            Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: 0x40_2000,
                message: "budget".into(),
            },
        );
        let got = super::thunk_of(&g, BASE, Some(&partial), BASE);
        assert!(!got.done);
        assert_eq!(got.value.confidence, Confidence::Hypothesis);
        assert_eq!(got.diagnostics[0].kind, DiagnosticKind::BudgetExhausted);
        assert_eq!(got.diagnostics[0].addr, BASE);
    }
}
