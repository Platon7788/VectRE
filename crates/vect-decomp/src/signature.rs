//! Сигнатура функции: параметры, возврат, соглашение, сохранённые регистры
//! и «не возвращает» — из SSA и кадра (B1, задача 4).
//!
//! Ядро чистое, как и `frame`: на входе SSA после проходов, кадр, `Abi`,
//! сигнатуры уже посчитанных вызываемых, точки вызова от вызывающих и
//! бюджет. Базы не видит; цикл по графу вызовов заводит задача 5, здесь
//! только один шаг: «что известно про эту функцию при таких соседях».
//!
//! Каждое утверждение сигнатуры несёт [`Confidence`]: `Confirmed` — то, что
//! видно в самой функции или подтверждено соседом («этот регистр читают до
//! записи»); `Hypothesis` — то, что достроено правилом («соседи кладут сюда
//! значение», «пропуск между подтверждёнными позициями»); `Unknown` —
//! отказ. Уверенность сигнатуры целиком — минимум по её частям: одна
//! гипотеза делает гипотезой всю.
//!
//! # Правила вывода
//!
//! **Использование на входе.** `entry_used(r)` — `Entry`-значение слота `r`
//! читает хотя бы одна операция или **учтённая** φ, кроме двух чтений,
//! которые регистра не читают. Считается обходом `ops`/`phis`, а не
//! `SsaFunc::uses_of`: тот не отличает ни одного из них от настоящего.
//!
//! 1. `Store` этого значения в слот кадра рода `Saved { reg: r }`:
//!    сохранение callee-saved регистра в прологе — не использование
//!    параметра.
//! 2. `SubPiece(значение, k)` при `k >= abi.ptr` из восьмибайтового слота
//!    (R15, задача 5b): общий регистр лежит в слоте шириной восемь байт и в
//!    32-битном режиме, а 32-битное имя — четыре, поэтому
//!    `Builder::write_operand`, записывая `ecx`, достраивает слот целиком
//!    (`SubPiece(старое, 4)` + `Piece`). Байты `[ptr, 8)` в 32-битном
//!    режиме не называет ни одна инструкция — восьмибайтовое имя есть
//!    только у `R`-регистров. На 64 битах правило молчит (смещения `>= 8`
//!    в восьмибайтовом слоте не бывает), слоты шире восьми (xmm) не
//!    трогает. До R15 это была единственная причина, по которой
//!    `three`/`four`/`five`/`six` из `calls-x86-Od` выходили `Fastcall`.
//!
//! **Учтённая** φ — та, чей выход **транзитивно по φ** доходит до настоящей
//! операции (R16, задача 5b). Построитель снимает `live_out_candidates` по
//! каждому слоту каждого блока, поэтому на слиянии путей φ появляется и там,
//! где регистр никому не нужен; считать её аргумент использованием
//! параметра значит верить бухгалтерии построителя, а не коду. Считается
//! обходом назад от операций ([`values_reaching_an_op`]), а не правилом по
//! форме φ.
//!
//! «Настоящая операция» в этом обходе — не всякая: правило 2 действует и
//! здесь (R19, задача 5b). Значение, чей единственный потребитель — чтение
//! байт слота выше ширины регистра, не доходит до операции, **как бы оно
//! туда ни пришло** — прямо или через φ. Иначе бухгалтерия ширины слота
//! пролезала в счёт в обход R15: семь функций x86-корпуса из восемнадцати
//! ложных `Fastcall` держались ровно ею, и `reverse_bits` из `bits-x86-Od`
//! — образец, у которого выход φ по слоту `ecx` имеет во всей SSA ровно
//! одно использование, `SubPiece(выход, 4)`.
//!
//! Собирающий слот обратно `Piece` исключать **не** понадобилось, и это
//! проверено, а не предположено: его входы — временные
//! (`Location::Scratch`) половинки, которые `write_operand` только что
//! нарезал, а не само значение слота. Единственная дорога значения слота в
//! достройку — тот самый `SubPiece`, и фильтр обрывает её там.
//!
//! **Собственные свидетельства (`Confirmed`).** Win64: `int_args[i]`
//! использован → `(i, Int)`; `float_args[i]` → `(i, Float)`; оба на одном
//! `i` → `Int` (позиция на Win64 одна на оба файла, и `rcx` встречается
//! чаще; неоднозначность измерима — задача 7). Стековые слоты кадра рода
//! `Arg { index }` и `Home { index }` с `reads > 0` → `(index, Int)`:
//! чтение домашнего слота — такое же использование параметра, как чтение
//! регистра. Индекс пересчитывается по **выбранному** соглашению
//! ([`Abi::stack_arg_index`]), потому что кадр соглашения не знает и
//! нумерует по `Cdecl`/`Win64`. x86: `fastcall_args[i]` использован →
//! `(i, Int)`.
//!
//! **От вызываемых (через цикл задачи 5).** Для каждой пары «адрес вызова —
//! сигнатура цели» и каждого её регистрового параметра `p`: если версия
//! этого регистра, достигающая вызова, — `Entry`-значение, то функция
//! передала аргумент насквозь, и позиция берётся по слоту **того самого
//! `Entry`-значения** (а не по регистру параметра цели): после протяжки
//! копий `mov rcx, rdx; call g` доводит до вызова входное `rdx`, и это
//! свидетельство о параметре 1, а не 0. Если версий у регистра нет вовсе —
//! это тоже «входное значение»: построитель заводит `Entry` только по
//! чтению, а регистр, который функция лишь передаёт дальше, никто не
//! читает (после вызова его слот перекрывает `CALL_RESULT`), и «версий
//! нет» значит «не тронут». Уверенность — уверенность `p`.
//!
//! **От вызывающих (`Hypothesis`).** Каждое `placed` каждой [`CallerSite`]
//! — свидетельство о позиции с уверенностью гипотезы: вызывающий мог
//! класть в регистр мусор. «Положил» значит «написал операцией» (R17,
//! задача 5b): волатильный регистр после чужого `call` перекрыт
//! синтезированным результатом этого вызова, и это остаток, а не
//! аргумент. Единственная оговорка — [`passed_on`] (R18): результат
//! **непосредственно предыдущего** вызова того же блока, лежащий в
//! регистре возврата своего рода, — настоящий аргумент: на Win64
//! `float_args[0]` и `ret_float` — один и тот же `xmm0`, и `f(g())` с
//! `double` компилируется без единой инструкции между вызовами.
//!
//! **Слияние.** По позиции: уверенность — максимум, род — от свидетельства
//! с большей уверенностью (при равенстве — от первого; порядок: свои,
//! вызываемые, вызывающие). Пропуски до максимальной позиции заполняются
//! `(Int, Hypothesis)`: параметров без номеров не бывает. На x86
//! `Stdcall`/`Fastcall` число стековых параметров известно точно —
//! `purge / 4` (плюс два регистровых у `Fastcall`), — и список
//! достраивается до него. Место параметра — [`Abi::stack_arg_offset`] по
//! соглашению, иначе регистр по роду; ширина — ширина слота кадра для
//! стековых, `ptr` для регистровых (настоящая ширина регистрового
//! параметра — вопрос стадии C, не B1).
//!
//! **Соглашение.** На 64 битах — `Win64`, `Confirmed`: другого в корпусе
//! нет. На x86 решают `ret imm` и `ecx`/`edx`: `purge > 0` → `Fastcall`
//! при использованном `ecx`/`edx`, иначе `Stdcall`, и то и другое
//! `Confirmed` (вызываемый снял аргументы сам — значит их число зафиксировано
//! соглашением); `purge == 0` и `ecx`/`edx` использован → `Fastcall`,
//! `Hypothesis` (регистр мог быть и просто временным); `purge == 0` и хоть
//! один вызывающий чистит стек сам → `Cdecl`, `Confirmed`; иначе `Cdecl`,
//! `Hypothesis`.
//!
//! **Возврат.** Точки выхода — `Return`; если их нет, а кадр сбалансирован
//! хвостами, то сами хвосты («выход предположен», см. ниже). В каждой:
//! версия `ret_int`, достигающая операции. Входное значение **того же**
//! слота — свидетельства нет (регистр не тронут); иначе `Int` шириной:
//! `IntZExt` с более узким входом → его ширина; `Piece` — ширина той половины,
//! что не является `SubPiece` прежней версии слота (так лифтер пишет `al`,
//! `ax` и — на x86 — `eax`); иначе `ptr`. На x86 не-входной `ret_hi`
//! (`edx`) — `edx:eax`, ширина 8. `ret_float` (`xmm0`) не-входной → `Float`
//! шириной 8 (или 4, если версию собрал `Piece`/`IntZExt` из
//! четырёхбайтового куска). Вызывающие сильнее: `ret_used` хоть у одного —
//! `Confirmed`. Свои свидетельства — `Hypothesis`; `Int` и `Float` вместе —
//! `Int` (позиция одна, а `xmm0` часто просто не тронут); ничего — `None`,
//! то есть «похоже на void».
//!
//! **`preserved`.** Неволатильный `r` попадает сюда, если на **каждом**
//! `Return` каждая достигающая версия слота `r` — либо входное значение
//! этого же слота, либо `Load` (возможно, через `Copy`: после протяжки `pop
//! rbx` остаётся `Copy` от `Load`) по адресу `Known(k)`, где `k` — слот
//! рода `Saved { reg: r }`. Функция без `Return` — пустой список: хвостовой
//! вызов сам решает, что сохранять, и его цель здесь не видна.
//!
//! **`noreturn`.** В SSA нет `Return` и нет `BranchInd`, кадр не нашёл
//! хвостовых выходов (`Frame::tails` — та же «константная цель не из начал
//! блоков»), и каждый блок без преемников кончается вызовом или интринсиком
//! — то есть последняя **инструкция** такого блока — `Call`/`CallInd`/
//! `Intrinsic` (у вызова за операцией `Call` идёт ещё сдвиг SP того же
//! адреса, поэтому смотрим на адрес, а не на последнюю операцию). Функция
//! из одних циклов (блоков без преемников нет) — `noreturn`. Сигнатуры
//! вызываемых здесь **не** используются, и это рулинг: CFG `vect-db` уже
//! режет блок на вызове того, что не возвращается (`vect-analysis::noreturn`,
//! межпроцедурная неподвижная точка по сводкам выходов), так что факт о
//! цели дошёл сюда формой выхода.
//!
//! **Выход предположен.** Кадр вправе сказать `balanced` при пустых
//! `returns` и непустых `tails` — функция-переходник или фрагмент `.pdata`,
//! чей `ret` не виден. Тогда `purge = 0`, возврат считается на хвосте так
//! же, как считался бы на `Return`, а уверенность сигнатуры целиком
//! ограничена сверху `Hypothesis`: выхода мы не видели.
//!
//! **Потолок числа параметров.** Позиция за [`MAX_PARAMS`] — не параметр:
//! `frame` называет `Arg { index }` любой прочитанный слот выше адреса
//! возврата, и одно `[esp + 0x4000_0000]` дало бы список на сотни
//! миллионов позиций. Такие свидетельства отбрасываются, а причина
//! называется диагностикой `FrameUnbalanced`.
//!
//! **Бюджет и диагностики.** Обходы тратят по операции за операцию.
//! Исчерпание отнимает **только список параметров** (`params` пуст,
//! `confidence` — `Unknown`): наполовину слитая позиция — это не «знаем
//! меньше», а «знаем неправильно», тогда как соглашение, `purge`,
//! `preserved`, возврат и `noreturn`, если их успели посчитать целиком,
//! остаются в ответе вместе с `BudgetExhausted`. Задача 5 читает
//! `count`/`confirmed_count`, и честный «не знаю» там безопасен, а
//! выбрасывать уже выведенное соглашение — терять факт ни за чем. Кадр не
//! сбалансирован — `done = false` и `FrameUnbalanced`: смещения стековых
//! слотов ненадёжны, а собственных диагностик кадра ядро не видит (ему
//! передают `Frame`, а не `Partial<Frame>`).

use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use vect_ir::{
    BlockId, ImageHashMap, ImageHashSet, Location, OpCode, Operand, Origin, SsaFunc, SsaOp,
    ValueId, Varnode,
};

use crate::abi::{Abi, Convention};
use crate::frame::{Frame, Rel, Slot, SlotKind};
use crate::{Budget, Diagnostic, DiagnosticKind, Exhausted, Meter, Partial};

/// Насколько ядро ручается за утверждение сигнатуры.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Отказ: ядро не знает ничего.
    Unknown,
    /// Достроено правилом — может не подтвердиться.
    Hypothesis,
    /// Видно в самой функции или подтверждено соседом.
    Confirmed,
}

/// Род значения: в каком регистровом файле его передают.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    Int,
    Float,
}

/// Где лежит параметр.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamLoc {
    Reg(Varnode),
    /// Слот кадра относительно SP на входе (положительное смещение — выше
    /// адреса возврата).
    Stack {
        offset: i64,
    },
}

/// Один позиционный параметр.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub index: usize,
    pub loc: ParamLoc,
    pub kind: ValueKind,
    /// Ширина в байтах: у стековых — ширина слота кадра, у регистровых —
    /// `ptr` (настоящая ширина — вопрос стадии C).
    pub size: u16,
    pub confidence: Confidence,
}

/// Возвращаемое значение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Return {
    pub kind: ValueKind,
    pub size: u16,
    pub confidence: Confidence,
}

/// Сигнатура функции: всё, что B1 может сказать о её интерфейсе.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub convention: Convention,
    pub convention_confidence: Confidence,
    /// По `index`, без пропусков: `0..count`.
    pub params: Vec<Param>,
    /// `None` — похоже на void (гипотеза, не доказательство).
    pub ret: Option<Return>,
    /// Сколько байт аргументов снимает сама функция (`ret imm`).
    pub purge: u32,
    /// Неволатильные регистры, чьё значение на каждом `Return` — входное:
    /// напрямую или восстановленное из слота `Saved`.
    pub preserved: Vec<Varnode>,
    pub noreturn: bool,
    /// Минимум по соглашению, параметрам и возврату; `Unknown` у
    /// [`Signature::bottom`].
    pub confidence: Confidence,
}

impl Signature {
    /// Сигнатура, о которой ничего не известно. Соглашение — `Unknown`;
    /// на 64 битах оно известно и без анализа (`Win64` — единственное), но
    /// уверенность сигнатуры целиком всё равно `Unknown`: параметров нет.
    pub fn bottom(abi: &Abi) -> Signature {
        let (convention, convention_confidence) = if abi.bits == 64 {
            (Convention::Win64, Confidence::Confirmed)
        } else {
            (Convention::Unknown, Confidence::Unknown)
        };
        Signature {
            convention,
            convention_confidence,
            params: Vec::new(),
            ret: None,
            purge: 0,
            preserved: Vec::new(),
            noreturn: false,
            confidence: Confidence::Unknown,
        }
    }

    /// Сколько параметров в сигнатуре — считая достроенные гипотезами.
    pub fn count(&self) -> usize {
        self.params.len()
    }

    /// Сколько параметров подтверждено: единица плюс наибольшая
    /// подтверждённая позиция (гипотезы между ними считаются: позиция 2
    /// подтверждена — значит параметров не меньше трёх).
    pub fn confirmed_count(&self) -> usize {
        self.params
            .iter()
            .filter(|p| p.confidence == Confidence::Confirmed)
            .map(|p| p.index + 1)
            .max()
            .unwrap_or(0)
    }
}

/// Что вызывающий кладёт в одной точке вызова и что читает после неё.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerSite {
    /// Адрес входа вызывающей функции.
    pub caller: u64,
    /// Адрес самого вызова.
    pub at: u64,
    /// Позиционные индексы, значение для которых вызывающий **определил**
    /// (не своё входное): регистровые и стековые вперемешку, по возрастанию.
    pub placed: Vec<(usize, ValueKind)>,
    /// Сколько байт вызывающий снял со стека сам (`add esp, N`).
    pub cleanup: u32,
    /// Результат вызова, который кто-то читает.
    pub ret_used: Option<ValueKind>,
}

// ── Точка вызова глазами вызывающего ─────────────────────────────────────

/// Что кладёт и что читает вызывающий в точке `at`; `None`, если по этому
/// адресу вызова нет.
pub fn caller_site(ssa: &SsaFunc, frame: &Frame, abi: &Abi, at: u64) -> Option<CallerSite> {
    caller_site_in(&SiteCtx::new(ssa), ssa, frame, abi, at)
}

/// [`caller_site`] для многих точек вызова одной функции — по одному ответу
/// на каждый адрес из `ats`, в том же порядке. Карты функции ([`SiteCtx`])
/// считаются один раз на все точки, а не на каждую.
pub fn caller_sites(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    ats: &[u64],
) -> Vec<Option<CallerSite>> {
    let ctx = SiteCtx::new(ssa);
    ats.iter().map(|&at| caller_site_in(&ctx, ssa, frame, abi, at)).collect()
}

/// Карты функции, нужные [`caller_site`] и [`reaching_versions`]: вызовы
/// по адресу, их синтезированные результаты и входные значения слотов.
/// Считаются один раз на функцию, а не на каждый вызов (DEC-6): High
/// спрашивает о каждом вызове дважды, и каждый вопрос обходил все операции.
pub(crate) struct SiteCtx {
    call_ops: ImageHashMap<u64, (usize, usize)>,
    pub(crate) calls: ImageHashMap<u64, Vec<ValueId>>,
    entries: ImageHashMap<Varnode, ValueId>,
}

impl SiteCtx {
    pub(crate) fn new(ssa: &SsaFunc) -> Self {
        SiteCtx { call_ops: call_ops(ssa), calls: ssa.call_results(), entries: entry_values(ssa) }
    }
}

/// [`caller_site`] на заранее посчитанных картах функции.
pub(crate) fn caller_site_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
) -> Option<CallerSite> {
    let (block, index) = ctx.call_ops.get(&at).copied()?;
    let calls = &ctx.calls;
    let entries = &ctx.entries;

    let mut placed: Vec<(usize, ValueKind)> = Vec::new();
    // Ближайший предшествующий вызов **того же блока** — половина условия
    // R18; вторая половина (в слот между ним и `at` никто не писал) выходит
    // из `reaching` даром: она отдаёт последнее определение слота, и будь
    // между ними запись, версия была бы `Origin::Op`.
    let prev_call = ssa.blocks[block].ops[..index]
        .iter()
        .rev()
        .find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr);
    let positions = abi.int_args.len().max(abi.fastcall_args.len()).max(abi.float_args.len());
    for i in 0..positions {
        let int_reg = if abi.bits == 64 { abi.int_args.get(i) } else { abi.fastcall_args.get(i) };
        // Положил — значит **написал операцией**. Ни входное значение
        // (регистр не тронут), ни синтезированный результат предыдущего
        // вызова (`Origin::Call`) аргументом не являются: волатильный
        // регистр после чужого `call` перекрыт остатком этого вызова, и
        // спрашивать «не `Origin::Entry`» значило бы считать мусор
        // аргументом (R17, задача 5b). Единственная оговорка — [`passed_on`]
        // (R18).
        let defined = |r: Option<&Varnode>| {
            r.is_some_and(|&r| {
                reaching(ssa, calls, entries, block, index, r).iter().any(|&v| {
                    match ssa.values[v.index()].origin {
                        Origin::Op | Origin::Phi => true,
                        Origin::Call { at } => passed_on(abi, r, at, prev_call),
                        Origin::Entry => false,
                    }
                })
            })
        };
        if defined(int_reg) {
            placed.push((i, ValueKind::Int));
        } else if defined(abi.float_args.get(i)) {
            placed.push((i, ValueKind::Float));
        }
    }
    let site = frame.calls.iter().find(|c| c.at == at);
    for arg in site.iter().flat_map(|c| &c.stack_args) {
        placed.push((arg.index, ValueKind::Int));
    }
    placed.sort_by_key(|&(i, _)| i);
    placed.dedup_by_key(|&mut (i, _)| i);

    let used = |slot: Option<Varnode>| {
        slot.is_some_and(|slot| {
            calls.get(&at).into_iter().flatten().any(|&v| {
                ssa.values[v.index()].location == Location::Slot(slot) && ssa.uses_of(v) > 0
            })
        })
    };
    let ret_used = if used(Some(abi.ret_int)) {
        Some(ValueKind::Int)
    } else if used(abi.ret_float) {
        Some(ValueKind::Float)
    } else {
        None
    };

    Some(CallerSite {
        caller: ssa.entry_addr,
        at,
        placed,
        cleanup: site.map_or(0, |c| c.cleanup),
        ret_used,
    })
}

/// Единственная оговорка к «положил — значит написал операцией» (R18,
/// задача 5b): результат вызова, переданный дальше **как есть**.
///
/// На Win64 `float_args[0]` и `ret_float` — один и тот же варнод (`xmm0`),
/// поэтому `f(g())` с `double` компилируется без единой инструкции между
/// вызовами: `g` кладёт результат в `xmm0`, `f` его оттуда и берёт. Версия,
/// достигающая вызова `f`, — синтезированный `Origin::Call` вызова `g`, и
/// одно правило R17 потеряло бы здесь **настоящий** аргумент.
///
/// Оговорка узкая — конъюнкция трёх условий, а не «любой `Origin::Call` на
/// аргументном регистре»:
///
/// 1. `at` — ближайший предшествующий вызов **того же блока** (`prev`);
/// 2. между ним и точкой вызова в слот никто не писал — иначе `reaching`
///    отдала бы `Origin::Op`, и оговорка не понадобилась бы;
/// 3. слот — регистр возврата своего рода: `abi.ret_float` или `abi.ret_int`
///    там, где тот же регистр является ещё и аргументным (на Win64 и x86 не
///    является, поэтому целочисленный путь оговорки не касается вовсе:
///    `RAX` не аргумент, а `ECX`/`EDX` не возврат).
///
/// Всё прочее остаётся остатком чужого вызова.
fn passed_on(abi: &Abi, slot: Varnode, at: u64, prev: Option<u64>) -> bool {
    prev == Some(at) && (abi.ret_float == Some(slot) || abi.ret_int == slot)
}

// ── Достигающие версии ───────────────────────────────────────────────────

/// Версии слота `slot`, достигающие операции `op_index` блока `block` (сама
/// операция не в счёт).
///
/// Тот же обход, что `reaching_roots` в DCE, но по одному слоту и до одной
/// операции: объединение `live_out_candidates` предшественников, поверх —
/// φ блока, поверх — записи блока до операции, и `Call`-значения вызова,
/// если вызов был раньше. Пусто на входе функции (у входного блока нет
/// предшественников, у синтетического их и подавно) — тогда ответ —
/// `Entry`-значение слота. Пусто и тогда, когда входного значения у слота
/// нет вовсе: построитель заводит их только по чтению, и слот, который
/// функция не трогает, а после вызова перекрывает `CALL_RESULT`, остаётся
/// без версии.
///
/// **Предусловие для чтения пустого ответа как «регистр не тронут».**
/// Так его можно понимать только в точках, где DCE укореняет живые версии,
/// — перед `Call`/`CallInd`/`Return`/`BranchInd` и перед
/// `Branch`/`CBranch` наружу функции (`dce.rs`, `reaching_roots`); ядро
/// спрашивает только их. В произвольной точке блока пустой ответ значит
/// лишь «версия сюда не дошла или её удалил DCE»: после прохода
/// `live_out_candidates` неполон (`ssa.rs`, `SsaFunc::compact`), и
/// отсутствие версии там — не утверждение о регистре.
///
/// # Panics
///
/// Паникует, если `block` получен от другой функции — как
/// [`SsaFunc::block`].
pub fn reaching_versions(
    ssa: &SsaFunc,
    block: BlockId,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    reaching(ssa, &ssa.call_results(), &entry_values(ssa), block.index(), op_index, slot)
}

/// [`reaching_versions`] на заранее посчитанных картах функции.
pub(crate) fn reaching_in(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    block: BlockId,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    reaching(ssa, &ctx.calls, &ctx.entries, block.index(), op_index, slot)
}

/// Рабочая форма [`reaching_versions`]: карты вызовов и входных значений
/// считаются один раз на всю сигнатуру, а не на каждый слот.
fn reaching(
    ssa: &SsaFunc,
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    block: usize,
    op_index: usize,
    slot: Varnode,
) -> SmallVec<[ValueId; 2]> {
    let b = &ssa.blocks[block];
    let mut cur: SmallVec<[ValueId; 2]> = SmallVec::new();
    for &pred in &b.preds {
        for &(s, v) in &ssa.block(pred).live_out_candidates {
            if s == slot && !cur.contains(&v) {
                cur.push(v);
            }
        }
    }
    let here = |v: ValueId| ssa.values[v.index()].location == Location::Slot(slot);
    if let Some(phi) = b.phis.iter().find(|p| here(p.output)) {
        cur = SmallVec::from_slice(&[phi.output]);
    }
    for op in b.ops.iter().take(op_index) {
        if let Some(o) = op.output
            && here(o)
        {
            cur = SmallVec::from_slice(&[o]);
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd)
            && let Some(&v) = calls.get(&op.addr).into_iter().flatten().find(|&&v| here(v))
        {
            cur = SmallVec::from_slice(&[v]);
        }
    }
    if cur.is_empty()
        && let Some(&v) = entries.get(&slot)
    {
        cur.push(v);
    }
    cur
}

/// `Entry`-значение каждого слота — по одному на слот.
///
/// Собирается обходом, а не индексом по `values`: `ValueId` снаружи
/// `vect-ir` не сконструировать, и единственный способ получить его —
/// встретить. Встречается каждое существующее входное значение: построитель
/// заводит их только по чтению, а всякое чтение — либо вход операции, либо
/// аргумент φ, либо снимок `live_out_candidates`, который он делает по всем
/// слотам всех настоящих блоков.
fn entry_values(ssa: &SsaFunc) -> ImageHashMap<Varnode, ValueId> {
    let mut out: ImageHashMap<Varnode, ValueId> = ImageHashMap::default();
    let note = |v: ValueId, out: &mut ImageHashMap<Varnode, ValueId>| {
        let def = ssa.values[v.index()];
        if let (Origin::Entry, Location::Slot(slot)) = (def.origin, def.location) {
            out.entry(slot).or_insert(v);
        }
    };
    for b in &ssa.blocks {
        for &(_, v) in &b.live_out_candidates {
            note(v, &mut out);
        }
        for phi in &b.phis {
            for &(_, v) in &phi.args {
                note(v, &mut out);
            }
        }
        for op in &b.ops {
            for input in &op.inputs {
                if let Operand::Value(v) = *input {
                    note(v, &mut out);
                }
            }
        }
    }
    out
}

/// Адрес вызова → (индекс блока, индекс операции) первого `Call`/`CallInd`
/// по этому адресу.
fn call_ops(ssa: &SsaFunc) -> ImageHashMap<u64, (usize, usize)> {
    let mut out = ImageHashMap::default();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                out.entry(op.addr).or_insert((bi, oi));
            }
        }
    }
    out
}

// ── Вывод сигнатуры ──────────────────────────────────────────────────────

/// Сигнатура функции по её SSA, кадру и тому, что известно про соседей.
///
/// `callees` — пары «адрес прямого вызова в этой функции — сигнатура цели»;
/// `callers` — точки вызова этой функции у вызывающих ([`caller_site`]).
/// Цикл до неподвижной точки по графу вызовов строит задача 5; здесь — один
/// шаг.
pub fn infer_signature(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    budget: Budget,
) -> Partial<Signature> {
    let mut meter = Meter::new(budget);
    let mut diagnostics = Vec::new();
    if !frame.balanced {
        // Собственных диагностик кадра ядро не видит: ему передают `Frame`,
        // а не `Partial<Frame>`. Названа причина, по которой сигнатуре
        // нельзя верить целиком, — смещения стековых слотов считались по
        // несошедшемуся выходу.
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::FrameUnbalanced,
            addr: ssa.entry_addr,
            message: "кадр не сбалансирован: стековые параметры ненадёжны".into(),
        });
    }
    // Черновик заполняется по частям: что успели посчитать целиком, то и
    // остаётся в ответе, если бюджет кончится на следующем шаге.
    let mut signature = Signature::bottom(abi);
    if let Err(e) =
        fill(ssa, frame, abi, callees, callers, &mut meter, &mut signature, &mut diagnostics)
    {
        // Список параметров — единственное, что нельзя отдать наполовину:
        // позиция без части свидетельств — это не «знаем меньше», а «знаем
        // неправильно». Остальное посчитано целиком и остаётся: задача 5
        // читает `count`/`confirmed_count`, и честный «не знаю» там
        // безопасен, а выбрасывать уже выведенное соглашение — терять факт
        // ни за чем. `confidence` черновика так и осталась `Unknown`: её
        // ставит последний шаг `fill`, до которого не дошли.
        signature.params.clear();
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: ssa.entry_addr,
            message: e.to_string(),
        });
    }
    if diagnostics.is_empty() {
        Partial::complete(signature)
    } else {
        Partial { value: signature, done: false, diagnostics }
    }
}

/// Заполнить черновик сигнатуры по шагам. Каждый шаг кладёт в `signature`
/// уже готовую часть, так что исчерпание бюджета отнимает только то, до чего
/// не дошли. `confidence` ставится последним шагом — у неполного ответа её
/// нет.
#[allow(clippy::too_many_arguments)]
fn fill(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    meter: &mut Meter,
    signature: &mut Signature,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), Exhausted> {
    let defs = definitions(ssa, meter)?;
    let calls = ssa.call_results();
    let entries = entry_values(ssa);
    let entry_slot = entry_slots(ssa);
    let used = entry_uses(ssa, frame, abi, &entry_slot, meter)?;
    let call_ops = call_ops(ssa);

    // 1. Соглашение и снятие — от них зависят номера стековых позиций.
    let (convention, convention_confidence) = convention(abi, frame, &used, callers);
    let purge = if abi.bits == 64 { 0 } else { frame.purge.unwrap_or(0) };
    signature.convention = convention;
    signature.convention_confidence = convention_confidence;
    signature.purge = purge;

    // 2. Свидетельства о параметрах: свои, от вызываемых, от вызывающих.
    let mut evidence = Evidence::default();
    own_registers(abi, convention, &used, &mut evidence);
    own_stack_slots(abi, convention, frame, &mut evidence);
    for &(at, sig) in callees {
        meter.spend_ops(1)?;
        let Some(&(block, index)) = call_ops.get(&at) else { continue };
        for p in &sig.params {
            let ParamLoc::Reg(r) = p.loc else { continue };
            let versions = reaching(ssa, &calls, &entries, block, index, r);
            if versions.is_empty() {
                // Версий нет — значит регистр не тронут, и до вызова доходит
                // входное значение, которого в SSA просто нет: построитель
                // заводит `Entry` только по чтению, а после вызова слот
                // перекрывает `CALL_RESULT`, и читать его входное значение
                // некому.
                if let Some(j) = arg_index(abi, convention, r) {
                    evidence.add(j, p.kind, p.confidence);
                }
                continue;
            }
            for v in versions {
                // Насквозь передан тот регистр, чьё входное значение дошло
                // до вызова, — не обязательно тот же, что у параметра цели.
                let Some(Some(slot)) = entry_slot.get(v.index()) else { continue };
                if let Some(j) = arg_index(abi, convention, *slot) {
                    evidence.add(j, p.kind, p.confidence);
                }
            }
        }
    }
    for c in callers {
        for &(index, kind) in &c.placed {
            evidence.add(index, kind, Confidence::Hypothesis);
        }
    }

    // 3. Число параметров: до наибольшей позиции со свидетельством, а на
    // x86 со снятием — до точного числа, которое снял вызываемый. И то и
    // другое приходит из кадра и потому обрезается потолком.
    let mut count = evidence.count();
    if abi.bits == 32 && matches!(convention, Convention::Stdcall | Convention::Fastcall) {
        let on_stack = purge as usize / usize::from(abi.ptr);
        let regs = if convention == Convention::Fastcall { abi.fastcall_args.len() } else { 0 };
        let total = evidence.cap(on_stack + regs);
        count = count.max(total);
    }
    if let Some(index) = evidence.dropped {
        let offset = abi.stack_arg_offset(convention, index);
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::FrameUnbalanced,
            addr: ssa.entry_addr,
            message: format!(
                "позиция параметра {index} (слот кадра {offset:?}) за потолком {MAX_PARAMS}: \
                 столько параметров не бывает — кадр прочитан неверно"
            ),
        });
    }
    signature.params = (0..count)
        .map(|index| {
            let (kind, confidence) = evidence.at(index);
            let loc = param_loc(abi, convention, index, kind);
            let size = match loc {
                ParamLoc::Stack { offset } => slot_at(frame, offset)
                    .and_then(|s| u16::try_from(s.size).ok())
                    .unwrap_or(abi.ptr),
                ParamLoc::Reg(_) => abi.ptr,
            };
            Param { index, loc, kind, size, confidence }
        })
        .collect();

    // 4. Выход: `Return`, а при их отсутствии — хвосты (выход предположен).
    let exits = exits(ssa, frame, meter)?;
    signature.ret = infer_return(ssa, abi, &defs, &calls, &entries, &exits.points, callers);
    signature.preserved = if exits.assumed {
        Vec::new()
    } else {
        preserved(ssa, frame, abi, &defs, &calls, &entries, &exits.points, meter)?
    };
    signature.noreturn = noreturn(ssa, frame, meter)?;

    // 5. Уверенность целиком — минимум по частям; у отказавшегося кадра
    // (пустой `rel`) её нет вовсе.
    signature.confidence = if frame.rel.is_empty() {
        Confidence::Unknown
    } else {
        let params_confidence =
            signature.params.iter().map(|p| p.confidence).min().unwrap_or(Confidence::Confirmed);
        let ret_confidence = signature.ret.map_or(Confidence::Confirmed, |r| r.confidence);
        let whole = convention_confidence.min(params_confidence).min(ret_confidence);
        if exits.assumed { whole.min(Confidence::Hypothesis) } else { whole }
    };
    Ok(())
}

/// Потолок числа параметров.
///
/// Настоящий прототип — ни Win64, ни x86 — до шестидесяти четырёх позиций не
/// доходит; всё, что выше, приходит из неверно прочитанного кадра: `frame`
/// называет `Arg { index }` любой прочитанный слот выше адреса возврата, и
/// одно `[esp + 0x4000_0000]` в обфусцированном или неверно разобранном коде
/// даёт позицию под триста миллионов — а с ней `Vec` на гигабайты. Обрыв по
/// памяти хуже паники, которую запрещает тотальность, поэтому позиции за
/// потолком отбрасываются, а причина называется диагностикой.
const MAX_PARAMS: usize = 64;

/// Свидетельства по позициям — с потолком.
#[derive(Default)]
struct Evidence {
    by_index: FxHashMap<usize, (ValueKind, Confidence)>,
    /// Наибольшая отброшенная позиция, если такие были.
    dropped: Option<usize>,
}

impl Evidence {
    /// Слить свидетельство в позицию: уверенность — максимум, род — от более
    /// уверенного (при равенстве остаётся уже записанный, то есть первый).
    /// Позиция за потолком — не параметр, а признак неверного кадра.
    fn add(&mut self, index: usize, kind: ValueKind, confidence: Confidence) {
        if index >= MAX_PARAMS {
            self.dropped = Some(self.dropped.map_or(index, |d| d.max(index)));
            return;
        }
        match self.by_index.get_mut(&index) {
            Some(old) if confidence > old.1 => *old = (kind, confidence),
            Some(_) => {}
            None => {
                self.by_index.insert(index, (kind, confidence));
            }
        }
    }

    /// Обрезать число позиций потолком, запомнив, что обрезали.
    fn cap(&mut self, count: usize) -> usize {
        if count > MAX_PARAMS {
            self.dropped = Some(self.dropped.map_or(count - 1, |d| d.max(count - 1)));
            return MAX_PARAMS;
        }
        count
    }

    /// Сколько позиций набралось.
    fn count(&self) -> usize {
        self.by_index.keys().map(|i| i + 1).max().unwrap_or(0)
    }

    /// Свидетельство о позиции; пропуск — гипотеза о целом параметре.
    fn at(&self, index: usize) -> (ValueKind, Confidence) {
        self.by_index.get(&index).copied().unwrap_or((ValueKind::Int, Confidence::Hypothesis))
    }
}

/// Собственные свидетельства из регистров: аргументный регистр, прочитанный
/// до записи, — параметр.
fn own_registers(
    abi: &Abi,
    convention: Convention,
    used: &ImageHashSet<Varnode>,
    evidence: &mut Evidence,
) {
    let int = if abi.bits == 64 {
        abi.int_args
    } else if convention == Convention::Fastcall {
        abi.fastcall_args
    } else {
        &[]
    };
    for (i, r) in int.iter().enumerate() {
        if used.contains(r) {
            evidence.add(i, ValueKind::Int, Confidence::Confirmed);
        }
    }
    for (i, r) in abi.float_args.iter().enumerate() {
        if used.contains(r) {
            evidence.add(i, ValueKind::Float, Confidence::Confirmed);
        }
    }
}

/// Собственные свидетельства из кадра: прочитанный слот аргумента (на Win64
/// — и домашний слот) — параметр той позиции, которую даёт соглашение.
fn own_stack_slots(abi: &Abi, convention: Convention, frame: &Frame, evidence: &mut Evidence) {
    for slot in &frame.slots {
        if slot.reads == 0 || !matches!(slot.kind, SlotKind::Arg { .. } | SlotKind::Home { .. }) {
            continue;
        }
        if let Some(index) = abi.stack_arg_index(convention, slot.offset) {
            evidence.add(index, ValueKind::Int, Confidence::Confirmed);
        }
    }
}

/// Позиция регистра среди аргументных этой функции — по обоим файлам:
/// на Win64 позиция общая, четвёртый параметр занимает либо `r9`, либо
/// `xmm3`.
fn arg_index(abi: &Abi, convention: Convention, slot: Varnode) -> Option<usize> {
    let int = if abi.bits == 64 {
        abi.int_args
    } else if convention == Convention::Fastcall {
        abi.fastcall_args
    } else {
        &[]
    };
    int.iter().position(|&r| r == slot).or_else(|| abi.float_args.iter().position(|&r| r == slot))
}

/// Место параметра позиции `index`: стековый слот по соглашению, иначе
/// регистр по роду. Если регистрового файла для этого рода на этой
/// разрядности нет (вещественный аргумент на x86), место берётся из
/// целочисленного: позиция важнее файла.
fn param_loc(abi: &Abi, convention: Convention, index: usize, kind: ValueKind) -> ParamLoc {
    if let Some(offset) = abi.stack_arg_offset(convention, index) {
        return ParamLoc::Stack { offset };
    }
    let int = if abi.bits == 64 { abi.int_args } else { abi.fastcall_args };
    let regs = match kind {
        ValueKind::Int => int,
        ValueKind::Float => abi.float_args,
    };
    regs.get(index)
        .or_else(|| int.get(index))
        .map(|&r| ParamLoc::Reg(r))
        .unwrap_or(ParamLoc::Stack { offset: i64::from(abi.ptr) * (index as i64 + 1) })
}

/// Соглашение о вызове и уверенность в нём.
fn convention(
    abi: &Abi,
    frame: &Frame,
    used: &ImageHashSet<Varnode>,
    callers: &[CallerSite],
) -> (Convention, Confidence) {
    if abi.bits == 64 {
        return (Convention::Win64, Confidence::Confirmed);
    }
    let fast = abi.fastcall_args.iter().any(|r| used.contains(r));
    let cleans = callers.iter().any(|c| c.cleanup > 0);
    match (frame.purge.unwrap_or(0), fast, cleans) {
        (p, true, _) if p > 0 => (Convention::Fastcall, Confidence::Confirmed),
        (p, false, _) if p > 0 => (Convention::Stdcall, Confidence::Confirmed),
        (_, true, _) => (Convention::Fastcall, Confidence::Hypothesis),
        (_, false, true) => (Convention::Cdecl, Confidence::Confirmed),
        (_, false, false) => (Convention::Cdecl, Confidence::Hypothesis),
    }
}

// ── Использование входных значений ───────────────────────────────────────

/// По индексу значения: слот, чьё это входное значение.
fn entry_slots(ssa: &SsaFunc) -> Vec<Option<Varnode>> {
    ssa.values
        .iter()
        .map(|d| match (d.origin, d.location) {
            (Origin::Entry, Location::Slot(slot)) => Some(slot),
            _ => None,
        })
        .collect()
}

/// Ширина слота общего регистра в обоих режимах. В 32-битном режиме
/// называемы только младшие `abi.ptr` его байт: восьмибайтовое имя есть
/// лишь у `R`-регистров, а их не декодировать в 32 битах.
const GP_SLOT: u16 = 8;

/// Читает ли операция байты слота **выше** ширины регистра (R15, задача 5b).
///
/// Построитель держит общий регистр в восьмибайтовом слоте и в 32-битном
/// режиме тоже, а 32-битному имени даёт ширину четыре; поэтому
/// `Builder::write_operand`, записывая `ecx`, обязан достроить слот целиком
/// — `SubPiece(старое, 4)` для старшей половины и `Piece`. Это не чтение
/// регистра, а бухгалтерия ширины слота, и на x86-корпусе она была
/// единственным «чтением» входных `ecx`/`edx` у 14 функций из 19.
///
/// Правило точное, а не эвристическое: назвать байты `[ptr, 8)` в 32-битном
/// режиме нечем. На 64 битах оно молчит — в восьмибайтовом слоте смещения
/// `>= 8` не бывает; слоты шире восьми (xmm) не трогаются вовсе: у них
/// называема вся ширина.
/// Слот, в котором живёт значение; `None` у временных (`Location::Scratch`).
fn slot_of(ssa: &SsaFunc, v: ValueId) -> Option<Varnode> {
    match ssa.values.get(v.index())?.location {
        Location::Slot(s) => Some(s),
        _ => None,
    }
}

fn reads_above_the_register(abi: &Abi, slot: Varnode, op: &SsaOp, input: usize) -> bool {
    if op.code != OpCode::SubPiece || input != 0 || slot.size != GP_SLOT {
        return false;
    }
    matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= u64::from(abi.ptr))
}

/// Значения, чьё содержимое доходит до настоящей операции (R16, задача 5b).
///
/// Обход **назад от операций по φ**, а не эвристика: сначала помечается
/// всё, что читает хоть одна не-φ операция, затем метка переносится с
/// выхода φ на её аргументы — значение, втекающее в φ, доходит до операции
/// ровно тогда, когда до неё доходит выход этой φ. Списком работ, а не
/// итерациями: каждое значение метится один раз.
///
/// Нужно потому, что φ в этой SSA заводится не по чтению: построитель
/// снимает `live_out_candidates` по **каждому** слоту каждого блока, и на
/// слиянии путей φ появляется даже там, где регистр никому не нужен. Считать
/// её аргумент использованием параметра значит верить бухгалтерии
/// построителя, а не коду.
fn values_reaching_an_op(
    ssa: &SsaFunc,
    abi: &Abi,
    meter: &mut Meter,
) -> Result<Vec<bool>, Exhausted> {
    let mut reaches = vec![false; ssa.values.len()];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |v: ValueId, reaches: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if let Some(seen) = reaches.get_mut(v.index())
            && !*seen
        {
            *seen = true;
            work.push(v);
        }
    };
    for b in &ssa.blocks {
        for op in &b.ops {
            meter.spend_ops(1)?;
            for (i, input) in op.inputs.iter().enumerate() {
                let Operand::Value(v) = *input else { continue };
                // Достройка слота — не настоящая операция, и здесь, за φ,
                // тоже (R19, задача 5b): то же правило R15, что и на прямых
                // входах, только одним шагом дальше. Без него бухгалтерия
                // ширины слота пролезала в счёт через φ, и семь функций
                // x86-корпуса из восемнадцати ложных `Fastcall` держались
                // ровно ею.
                if slot_of(ssa, v).is_some_and(|s| reads_above_the_register(abi, s, op, i)) {
                    continue;
                }
                mark(v, &mut reaches, &mut work);
            }
        }
    }
    let mut args_of: FxHashMap<ValueId, &[(BlockId, ValueId)]> = FxHashMap::default();
    for b in &ssa.blocks {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            args_of.insert(phi.output, &phi.args);
        }
    }
    // Перенос метки: своей платы не берёт, и это не поблажка. Значение
    // метится ровно один раз, поэтому списком работ пройдёт не больше
    // `values.len()` шагов, а их появление уже оплачено обходами выше —
    // операциями, которые их определили, и φ, которые их слили.
    while let Some(v) = work.pop() {
        let Some(args) = args_of.get(&v).copied() else { continue };
        for &(_, a) in args {
            mark(a, &mut reaches, &mut work);
        }
    }
    Ok(reaches)
}

/// Слоты, чьё входное значение читают: `entry_used` для всех сразу.
fn entry_uses(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    entry_slot: &[Option<Varnode>],
    meter: &mut Meter,
) -> Result<ImageHashSet<Varnode>, Exhausted> {
    let reaches = values_reaching_an_op(ssa, abi, meter)?;
    let mut used = ImageHashSet::default();
    for b in &ssa.blocks {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            // φ, чей выход не доходит ни до одной операции, — бухгалтерия
            // построителя, а не чтение регистра (R16).
            if !reaches.get(phi.output.index()).copied().unwrap_or(false) {
                continue;
            }
            for &(_, v) in &phi.args {
                if let Some(Some(slot)) = entry_slot.get(v.index()) {
                    used.insert(*slot);
                }
            }
        }
        for op in &b.ops {
            meter.spend_ops(1)?;
            for (i, input) in op.inputs.iter().enumerate() {
                let Operand::Value(v) = *input else { continue };
                let Some(Some(slot)) = entry_slot.get(v.index()) else { continue };
                // Пролог, сохраняющий callee-saved регистр, параметра не
                // читает: `Store` входного значения в свой слот `Saved`.
                if op.code == OpCode::Store && i == 1 && saves(frame, op, *slot) {
                    continue;
                }
                // Байты слота выше ширины регистра — не регистр (R15).
                if reads_above_the_register(abi, *slot, op, i) {
                    continue;
                }
                used.insert(*slot);
            }
        }
    }
    Ok(used)
}

/// Кладёт ли `op` входное значение `reg` в слот кадра рода `Saved { reg }`.
fn saves(frame: &Frame, op: &SsaOp, reg: Varnode) -> bool {
    let Some(Operand::Value(addr)) = op.inputs.first().copied() else { return false };
    let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else { return false };
    slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg })
}

/// Слот кадра, в который попадает смещение `k`.
fn slot_at(frame: &Frame, k: i64) -> Option<&Slot> {
    frame.slots.iter().find(|s| s.offset <= k && k < s.offset + i64::from(s.size))
}

// ── Выходы, возврат, сохранённые регистры, noreturn ──────────────────────

/// Точки выхода функции и то, предположены они или видны.
struct Exits {
    /// (индекс блока, индекс операции) каждого выхода; пусто у функции, из
    /// которой выхода не видно вовсе.
    points: Vec<(usize, usize)>,
    /// Выхода-`Return` не видно: считаем по хвостовым переходам, а
    /// уверенность сигнатуры ограничиваем гипотезой.
    assumed: bool,
}

fn exits(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<Exits, Exhausted> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let mut returns = Vec::new();
    let mut tail_points = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            match op.code {
                OpCode::Return => returns.push((bi, oi)),
                OpCode::Branch | OpCode::CBranch if tails.contains(&op.addr) => {
                    tail_points.push((bi, oi));
                }
                _ => {}
            }
        }
    }
    // «Выход предположен» — только там, где выход правда есть, но не
    // `Return`: у функции без единого выхода (`noreturn`) предполагать
    // нечего, и ограничивать её уверенность не за что.
    Ok(match (returns.is_empty(), tail_points.is_empty()) {
        (true, false) => Exits { points: tail_points, assumed: true },
        (true, true) => Exits { points: Vec::new(), assumed: false },
        _ => Exits { points: returns, assumed: false },
    })
}

fn infer_return(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    callers: &[CallerSite],
) -> Option<Return> {
    let mut int: Option<u16> = None;
    let mut float: Option<u16> = None;
    for &(block, index) in points {
        // Целое: версия `rax`/`eax`, доходящая до выхода.
        for v in reaching(ssa, calls, entries, block, index, abi.ret_int) {
            if is_entry_of(ssa, v, abi.ret_int) {
                continue;
            }
            let mut width = width_of(ssa, defs, v, abi.ptr);
            // `edx:eax`: старшая половина тоже написана — возврат восьми байт.
            if let Some(hi) = abi.ret_hi
                && reaching(ssa, calls, entries, block, index, hi)
                    .iter()
                    .any(|&h| !is_entry_of(ssa, h, hi))
            {
                width = 8;
            }
            int = Some(int.map_or(width, |w| w.max(width)));
        }
        // Вещественное: `xmm0`, если он есть у этой разрядности.
        let Some(ret_float) = abi.ret_float else { continue };
        for v in reaching(ssa, calls, entries, block, index, ret_float) {
            if is_entry_of(ssa, v, ret_float) {
                continue;
            }
            let width = width_of(ssa, defs, v, 8);
            float = Some(float.map_or(width, |w| w.max(width)));
        }
    }

    // Вызывающий, который читает результат, сильнее собственных признаков:
    // он видел, что значение кому-то нужно.
    let from_callers = if callers.iter().any(|c| c.ret_used == Some(ValueKind::Int)) {
        Some(ValueKind::Int)
    } else if callers.iter().any(|c| c.ret_used == Some(ValueKind::Float)) {
        Some(ValueKind::Float)
    } else {
        None
    };
    let width = |kind: ValueKind| match kind {
        ValueKind::Int => int.unwrap_or(abi.ptr),
        ValueKind::Float => float.unwrap_or(8),
    };
    match (from_callers, int, float) {
        (Some(kind), _, _) => {
            Some(Return { kind, size: width(kind), confidence: Confidence::Confirmed })
        }
        (None, Some(size), _) => {
            Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Hypothesis })
        }
        (None, None, Some(size)) => {
            Some(Return { kind: ValueKind::Float, size, confidence: Confidence::Hypothesis })
        }
        (None, None, None) => None,
    }
}

/// Входное ли это значение того же слота — то есть «регистр не тронут».
fn is_entry_of(ssa: &SsaFunc, v: ValueId, slot: Varnode) -> bool {
    let def = ssa.values[v.index()];
    def.origin == Origin::Entry && def.location == Location::Slot(slot)
}

/// Ширина значения, попавшего в слот возврата: лифтер пишет узкий регистр
/// либо расширением (`IntZExt` на x64), либо сборкой слота из половин
/// (`Piece` — на x86 и для `al`/`ax`). Всё остальное — `default`.
fn width_of(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId, default: u16) -> u16 {
    let Some(op) = def_op(ssa, defs, v) else { return default };
    match op.code {
        OpCode::IntZExt => match operand_width(ssa, op.inputs.first()) {
            Some(w) if w < default => w,
            _ => default,
        },
        OpCode::Piece => {
            // Старая половина слота приходит `SubPiece` прежней версии —
            // ширину даёт другая, новая.
            let old_first = op.inputs.first().and_then(as_value).is_some_and(|x| {
                is_sub_piece_of_slot(ssa, defs, x, ssa.values[v.index()].location)
            });
            let new = if old_first { op.inputs.get(1) } else { op.inputs.first() };
            match operand_width(ssa, new) {
                Some(w) if w < default => w,
                _ => default,
            }
        }
        _ => default,
    }
}

/// Кусок прежней версии того же слота: так лифтер сохраняет нетронутую
/// половину при записи узкого регистра.
fn is_sub_piece_of_slot(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    slot: Location,
) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    op.code == OpCode::SubPiece
        && op
            .inputs
            .first()
            .and_then(as_value)
            .is_some_and(|x| ssa.values[x.index()].location == slot)
}

fn as_value(operand: &Operand) -> Option<ValueId> {
    match *operand {
        Operand::Value(v) => Some(v),
        Operand::Const { .. } => None,
    }
}

fn operand_width(ssa: &SsaFunc, operand: Option<&Operand>) -> Option<u16> {
    match operand? {
        Operand::Value(v) => Some(ssa.values[v.index()].size),
        Operand::Const { size, .. } => Some(*size),
    }
}

/// Неволатильные регистры, доходящие до каждого `Return` входным значением
/// — прямо или восстановленные из своего слота `Saved`.
#[allow(clippy::too_many_arguments)]
fn preserved(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    meter: &mut Meter,
) -> Result<Vec<Varnode>, Exhausted> {
    if points.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for &r in abi.nonvolatile {
        meter.spend_ops(1)?;
        let kept = points.iter().all(|&(block, index)| {
            reaching(ssa, calls, entries, block, index, r)
                .iter()
                .all(|&v| is_entry_of(ssa, v, r) || restores(ssa, frame, defs, v, r))
        });
        if kept {
            out.push(r);
        }
    }
    Ok(out)
}

/// Восстановлено ли значение `v` из слота `Saved { reg }`: `Load` по адресу
/// `Known(k)` — возможно, через `Copy`, который оставляет после себя
/// протяжка копий на `pop reg`.
fn restores(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
) -> bool {
    let mut cur = v;
    for _ in 0..ssa.values.len() {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Copy => match op.inputs.first().and_then(as_value) {
                Some(next) => cur = next,
                None => return false,
            },
            OpCode::Load => {
                let Some(addr) = op.inputs.first().and_then(as_value) else { return false };
                let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else {
                    return false;
                };
                return slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg });
            }
            _ => return false,
        }
    }
    false
}

/// Не возвращает ли функция управление — по форме её выходов.
fn noreturn(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<bool, Exhausted> {
    if !frame.tails.is_empty() {
        return Ok(false);
    }
    for b in &ssa.blocks {
        for op in &b.ops {
            meter.spend_ops(1)?;
            if matches!(op.code, OpCode::Return | OpCode::BranchInd) {
                return Ok(false);
            }
        }
    }
    for b in &ssa.blocks {
        if !b.succs.is_empty() {
            continue;
        }
        // Последняя инструкция блока, а не последняя операция: за `Call`
        // построитель кладёт ещё сдвиг SP с тем же адресом.
        let Some(last) = b.ops.last().map(|op| op.addr) else { return Ok(false) };
        let ends_in_call = b
            .ops
            .iter()
            .rev()
            .take_while(|op| op.addr == last)
            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_)));
        if !ends_in_call {
            return Ok(false);
        }
    }
    Ok(true)
}

// ── Определения значений ─────────────────────────────────────────────────

/// По индексу значения — операция, которая его определяет (блок и место в
/// блоке); `None` у φ, входных значений и значений вызова.
fn definitions(ssa: &SsaFunc, meter: &mut Meter) -> Result<Vec<Option<(usize, usize)>>, Exhausted> {
    let mut out = vec![None; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if let Some(o) = op.output {
                out[o.index()] = Some((bi, oi));
            }
        }
    }
    Ok(out)
}

fn def_op<'a>(ssa: &'a SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> Option<&'a SsaOp> {
    let (bi, oi) = (*defs.get(v.index())?)?;
    ssa.blocks.get(bi)?.ops.get(oi)
}
