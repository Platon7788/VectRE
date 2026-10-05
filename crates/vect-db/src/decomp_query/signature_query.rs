//! Сигнатура функции — цикличный запрос по графу вызовов, точки вызова глазами вызывающего и потолок неподвижной точки.

use vect_decomp::signature::{
    CallerSite, Signature, caller_sites as caller_sites_at, infer_signature,
};
use vect_decomp::{Budget, Diagnostic, DiagnosticKind, Partial, Profile};
use vect_ir::{OpCode, Operand, SsaFunc};

use super::{abi_of, frame};
use crate::calls_query::call_graph;
use crate::queries::{Function, functions, vir_ssa};
use crate::{Db, ImageInput};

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
pub(super) fn direct_calls_of(ssa: &SsaFunc) -> impl Iterator<Item = (u64, u64)> + '_ {
    ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| op.code == OpCode::Call).filter_map(|op| {
        match op.inputs.first() {
            Some(Operand::Const { value, .. }) => Some((op.addr, *value)),
            _ => None,
        }
    })
}
