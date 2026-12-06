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
//! обходом назад от операций по байтам (`entry_uses::demanded_bytes`), а не правилом по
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
//! нумерует по `Cdecl`/`Win64`. x86: регистр соглашения
//! ([`Abi::reg_args`]: `ecx edx` у `fastcall`, `ecx` у `thiscall`)
//! использован → `(i, Int)`.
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
//! аргумент. Единственная оговорка — `passed_on` (R18): результат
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
//! `Confirmed`, кроме предполагаемого широкого целого возврата x86:
//! `CallerSite` подтверждает род, но не чтение старшей половины `EDX:EAX`.
//! Ширина такого возврата остаётся `Hypothesis`. Свои свидетельства — `Hypothesis`; `Int` и `Float` вместе —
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
//! **Потолок числа параметров.** Позиция за `MAX_PARAMS` — не параметр:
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

mod neighbours;
pub use neighbours::tail_targets;
mod byte_fit;
mod caller_return;
mod compose;
mod dead_inputs;
mod demand;
mod edx_calls;
mod edx_vn;
mod entry_uses;
mod exit_leaves;
mod exit_paths;
mod exit_points;
mod exit_values;
mod float_params;
mod float_site;
mod kept_edx;
mod out_params;
mod params;
mod proof;
mod reads;
mod register_evidence;
mod reservation_eax;
mod reservation_status;
mod sites;
mod summary;
mod summary_outputs;
mod summary_passes;
mod tail_ret;
mod takes;
mod unread_stack;
mod varargs;
mod word_pair;
mod x87;

pub use compose::{Callee, Summary, compose};
pub use demand::{Demand, ImportRegs, ReadWidth, ReturnHints, in_fixpoint};
use entry_uses::{entry_slots, entry_uses, reads_above_the_register, slot_at, slot_of};
pub(crate) use exit_leaves::reaches_exit;
pub use exit_leaves::{exit_call_leaves, kept_candidates};
use exit_paths::infer_return;
use exit_points::{exits, noreturn, preserved};
pub use float_site::xmm_pass_candidates;
pub use out_params::{OutParam, ReservationAccess};
use params::{Evidence, MAX_PARAMS, arg_index, fill};
pub use proof::{ProofRole, RetFact, ret_proof_violations};
pub(crate) use reads::value_read;
use reads::{LowReads, Span, low_bytes_read, low_reads};
pub(crate) use sites::{CalleeKey, caller_site_with_register_gaps, passed_on, reaching_in};
pub use sites::{SiteHints, caller_site, caller_sites, caller_sites_kept, reaching_versions};
use sites::{call_ops, entry_values, reaching};
pub use summary::{
    CallPass, Kept, KeptHow, LocalSummary, PASSES_MAX, Proof, RegDeps, RetDeps, RetSite, SITES_MAX,
    SummaryCall, WriteBy, Written, local_summary, summary_registers,
};

/// Насколько ядро ручается за утверждение сигнатуры.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Confidence {
    /// Отказ: ядро не знает ничего.
    Unknown,
    /// Достроено правилом — может не подтвердиться.
    Hypothesis,
    /// Видно в самой функции или подтверждено соседом.
    Confirmed,
}

/// Род значения: в каком регистровом файле его передают.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ValueKind {
    Int,
    Float,
}

/// Где лежит параметр.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ParamLoc {
    Reg(Varnode),
    /// Слот кадра относительно SP на входе (положительное смещение — выше
    /// адреса возврата).
    Stack {
        offset: i64,
    },
}

/// Один позиционный параметр.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Return {
    pub kind: ValueKind,
    pub size: u16,
    pub confidence: Confidence,
}

/// Сигнатура функции: всё, что B1 может сказать о её интерфейсе.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
    /// Указательные параметры, через которые функция пишет до каждого
    /// возврата и которые никуда больше не уходят ([`OutParam`]): вызывающий,
    /// отдавший адрес своей локальной, знает, что вызов её записал.
    #[serde(default)]
    pub out_params: Vec<OutParam>,
    /// x86 stack-pointer arguments that cannot observe the initial DWORD
    /// or let its address escape. These are not unconditional out-params.
    #[serde(default)]
    pub reservation_access: Vec<ReservationAccess>,
    /// Exact low EAX on all normal x86 returns, without relying on type hints.
    #[serde(default)]
    pub fixed_x86_status: Option<u32>,
    /// Proof a private-loan callee cannot observe or forward incoming EAX.
    #[serde(default)]
    pub ignores_entry_x86_eax: bool,
    /// The integer return's own evidence fits a byte whatever the callers
    /// read — positive evidence at every leaf (`byte_fit::byte_fit`: a byte
    /// written, extended or masked, a constant of a byte, a zero, a callee's
    /// result that fits; an indirect or unknown callee, a guess, an entry
    /// value clear it): set only with an `Int` return no wider than a
    /// register. A caller handing this result on (`return g();`) has own
    /// evidence that fits a byte by it even where `g` stays `Int:4` — `g`'s
    /// forwarding caller kept `g` from narrowing, not a wider value.
    #[serde(default)]
    pub ret_byte_fit: bool,
    /// Every integer leaf at the exits is a call or tail into the function's
    /// own call-graph component still at the fixpoint's bottom (`return
    /// f(..);` of a pure forwarder `g` while `f` is the cycle head): its
    /// `ret` and `ret_byte_fit` rest on no evidence yet. A caller of the same
    /// component reads it as the bottom itself (`ReturnHints::recursive`),
    /// so the fixed point does not depend on which member Salsa makes the
    /// cycle head; for anyone else it is a `ret` like another (never more
    /// than a `Hypothesis` width, `ret_byte_fit` unset, and
    /// [`ret_width_guessed`](Self::ret_width_guessed)).
    #[serde(default)]
    pub ret_pending: bool,
    /// The integer return's width rests on a guess: the widest leaf behind
    /// it is a width nobody proved (an indirect or unknown callee's full
    /// register, a call not proven to keep `eax`, a callee's own guessed
    /// width, the fixpoint's bottom) and no leaf known for sure is as wide.
    /// Set only with an `Int` return that is not `Confirmed`. A caller
    /// handing such a result on (`return g(s);`) has a guessed width too,
    /// whatever its own readers: they confirm the kind, not a width only `g`
    /// decides. A `Hypothesis` without the bit only lacks a reading caller;
    /// its width is as sure as a confirmed one's.
    #[serde(default)]
    pub ret_width_guessed: bool,
    /// What a `Confirmed` return rests on ([`RetFact`]): the facts of callees,
    /// tail targets, callers and own exits counted as its proof, each with
    /// whether it is proven ([`ret_proof_violations`]). Empty for any other
    /// return.
    #[serde(default)]
    pub ret_proof: Vec<RetFact>,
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
            out_params: Vec::new(),
            reservation_access: Vec::new(),
            fixed_x86_status: None,
            ignores_entry_x86_eax: false,
            ret_byte_fit: false,
            ret_pending: false,
            ret_width_guessed: false,
            ret_proof: Vec::new(),
            confidence: Confidence::Unknown,
        }
    }

    /// Сколько параметров в сигнатуре — считая достроенные гипотезами.
    pub fn count(&self) -> usize {
        self.params.len()
    }

    /// Наименьшая доказанная арность (граница префикса): единица плюс
    /// наибольшая подтверждённая позиция. Гипотезы ниже неё считаются —
    /// «дыры»: позиция 2 подтверждена, 0 и 1 — гипотезы, значит параметров
    /// не меньше трёх, хотя подтверждён один ([`Self::confirmed_params`]).
    /// Имя историческое (MCP-02): это не число подтверждённых позиций.
    pub fn confirmed_count(&self) -> usize {
        self.params
            .iter()
            .filter(|p| p.confidence == Confidence::Confirmed)
            .map(|p| p.index + 1)
            .max()
            .unwrap_or(0)
    }

    /// Сколько позиций подтверждено кодом самой функции — число параметров
    /// с [`Confidence::Confirmed`], без дыр (MCP-02; ср.
    /// [`Self::confirmed_count`]).
    pub fn confirmed_params(&self) -> usize {
        self.params.iter().filter(|p| p.confidence == Confidence::Confirmed).count()
    }
}

/// Что вызывающий кладёт в одной точке вызова и что читает после неё.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallerSite {
    /// Адрес входа вызывающей функции.
    pub caller: u64,
    /// Адрес самого вызова.
    pub at: u64,
    /// Позиционные индексы, значение для которых вызывающий **определил**
    /// (не своё входное), по возрастанию. На x64 — регистровые и стековые
    /// вперемешку (у Win64 это один счёт: позиция 4 — первый стековый). На
    /// x86 — только стековые, от `[esp]` в точке вызова: регистры —
    /// [`placed_regs`](Self::placed_regs), счёт у них свой.
    pub placed: Vec<(usize, ValueKind)>,
    /// x86: позиции fastcall (`ecx`, `edx`), которые вызывающий определил.
    /// Аргумент это лишь у fastcall/thiscall-цели; у cdecl- и
    /// stdcall-цели — мусор вычисления, и стековую позицию с тем же номером
    /// он не означает. На x64 пусто.
    pub placed_regs: Vec<(usize, ValueKind)>,
    /// Сколько байт вызывающий снял со стека сам (`add esp, N`).
    pub cleanup: u32,
    /// Результат вызова, который кто-то читает.
    pub ret_used: Option<ValueKind>,
    /// x86: что вызывающий делает со старшей половиной `edx:eax` после
    /// вызова ([`HighHalf`]). На x64 — всегда [`HighHalf::Unused`].
    pub ret_hi: HighHalf,
    /// Что вызывающий делает с `eax`/`rax` вызова ([`HighHalf`], как с
    /// `edx`): читает операцией его младшие байты, отдаёт как есть в свой
    /// выход или ни то ни другое. Новая запись `eax` пересобирает слот
    /// (`Piece(SubPiece(старый, 4), новое)`) и результата не читает; φ без
    /// читателя — не чтение.
    pub ret_lo: HighHalf,
    /// x64: what the caller does with the call's `xmm0`, as `ret_lo` with
    /// `rax` — read by an operation or passed straight into a later call as
    /// its first float argument ([`HighHalf::Read`]), handed to its own
    /// exit, or neither. x86 — always [`HighHalf::Unused`].
    pub ret_xmm: HighHalf,
    /// Every operation reading the call's `eax`/`rax` reads only its low
    /// byte (`test al, al`, `movzx ecx, al`, `mov [m], al`): MSVC reads a
    /// `bool` or `char` result so, an `int` by `test eax, eax`. Meaningful
    /// only where [`ret_lo`](Self::ret_lo) is [`HighHalf::Read`]; a read
    /// through a φ counts as wide.
    pub ret_byte: bool,
    /// x64: some operation reading the call's `rax` takes more than its low
    /// dword (`add rsi, rax`, `test rax, rax`, an address; not `lea ecx,
    /// [rax+1]`, `test ah, 1`, nor `mov r8, rax` for a call — a copy nothing
    /// takes, the callee's `r8d` as likely), directly or
    /// through a φ read so — the caller's compiler knew the callee writes all
    /// of `rax`: an `int` result's upper half is undefined, and a 32-bit
    /// write is a zero-extended 8-byte one (`lu_mem traversetable(..)`
    /// returning `lea eax, ..`). Meaningful only where
    /// [`ret_lo`](Self::ret_lo) is [`HighHalf::Read`]; x86 — always `false`.
    pub ret_full: bool,
    /// x64: every reader of the call's `rax` among the caller's own
    /// operations is proven to take its low dword alone (`test eax, eax`,
    /// `mov ecx, eax`, `lea ecx, [rax+1]`), and none takes it unseen — no
    /// copy into a call's argument register (`mov rcx, rax; call h`), into
    /// a tail, no dead copy, no operation not modelled. The caller's own
    /// exit is not among them: what it hands there
    /// ([`ret_handed`](Self::ret_handed), `mov [rbx], eax; ret` of `size_t
    /// g() { size_t n = f(); o->cnt = (int)n; return n; }`) its own callers
    /// take, and only a walk over them proves a width of
    /// ([`ReadWidth`]). Meaningful only where [`ret_lo`](Self::ret_lo) is
    /// [`HighHalf::Read`]; x86 — always `false`.
    pub ret_dword: bool,
    /// The call's `eax`/`rax` also reaches the caller's own exit — x64 any
    /// byte of it past the low dword, through copies, φs, slot rebuilds and
    /// the calls keeping it; x86 as it is, behind φs and those calls: its
    /// readers include the caller's own callers, so a walk over the
    /// readers' widths goes on through this caller even where it reads the
    /// value too ([`ReadWidth`]).
    pub ret_handed: bool,
}

/// Старшая половина возврата (`edx` на x86) у вызывающего после вызова —
/// свидетельство ширины возврата цели (`exit_paths::infer_return`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HighHalf {
    /// Не читает и дальше не отдаёт: для этого вызывающего возврат — слово.
    #[default]
    Unused,
    /// Отдаёт как есть в свой выход (`return f(x)`): ширину решает его
    /// собственный возврат, а не этот вызов.
    Forwarded,
    /// Читает операцией (`mov edi, edx`): возврат цели шире слова.
    Read,
}

/// Карты функции, нужные [`caller_site`] и [`reaching_versions`]: вызовы
/// по адресу, их синтезированные результаты и входные значения слотов.
/// Считаются один раз на функцию, а не на каждый вызов (DEC-6): High
/// спрашивает о каждом вызове дважды, и каждый вопрос обходил все операции.
pub(crate) struct SiteCtx {
    call_ops: ImageHashMap<u64, (usize, usize)>,
    /// x86: bytes of stack arguments a call's callee takes by its signature
    /// (`high::passing::stack_bytes`); calls of unknown callees are not here.
    pub(crate) takes: ImageHashMap<u64, i64>,
    /// x86 High only: declared fixed one-word parameters, by call address.
    pub(crate) variadic_words: ImageHashMap<u64, usize>,
    pub(crate) calls: ImageHashMap<u64, Vec<ValueId>>,
    entries: ImageHashMap<Varnode, ValueId>,
    /// Читает ли значение операция (сама или через φ) — для всех сразу,
    /// при первом вопросе: вопрос на вызов обходил всю функцию (MEM-1a).
    read: std::cell::OnceCell<Vec<bool>>,
    /// Адрес вызова → место в `Frame::calls` (первое с этим адресом) — при
    /// первом вопросе; кадр у всех вопросов одного `SiteCtx` один.
    frame_sites: std::cell::OnceCell<ImageHashMap<u64, usize>>,
    /// MEM-1b: first declaration of a direct target, indexed lazily.
    callee_at: std::cell::OnceCell<ImageHashMap<u64, usize>>,
    /// First declaration of a confirmed IAT cell, in its own namespace.
    import_at: std::cell::OnceCell<ImageHashMap<u64, usize>>,
    /// Нижняя граница утёкших адресов кадра (`high::args::escape_floor`) —
    /// при первом вопросе; кадр у всех вопросов одного `SiteCtx` один.
    pub(crate) escape_floor: std::cell::OnceCell<i64>,
    /// Записи слотов по блокам — при первом вопросе (`sites::reaching_in`).
    pub(crate) writes: std::cell::OnceCell<sites::Writes>,
    /// Definition of each φ, indexed only if an argument reaches through one.
    register_phis: std::cell::OnceCell<register_evidence::PhiIndex>,
    /// x86: the `edx` and `eax` leaves reaching each `Return` — at the
    /// first question ([`HighHalf::Forwarded`]).
    exit_pairs: std::cell::OnceCell<exit_leaves::ExitPairs>,
    /// Версии `eax`/`rax` у выходов и их листья за φ — при первом вопросе
    /// ([`CallerSite::ret_lo`]).
    exit_lo: std::cell::OnceCell<exit_leaves::ExitLo>,
    /// x64: `xmm0` versions at the exits and into calls — at the first
    /// question ([`CallerSite::ret_xmm`]).
    xmm_flow: std::cell::OnceCell<float_site::XmmFlow>,
    /// Вызовы, сохраняющие `eax`/`rax` ([`ReturnHints::kept`]), по
    /// возрастанию.
    kept_ret: Vec<u64>,
    /// Calls proven neither to keep nor to clobber `eax`/`rax`
    /// ([`ReturnHints::unproven`]), ascending.
    unproven_ret: Vec<u64>,
    /// x64: calls whose declared first argument is not a float
    /// ([`SiteHints::no_float_first`]), ascending.
    no_float_first: Vec<u64>,
    /// x64: direct tails into a target proven to write `rax`
    /// ([`SiteHints::clobbering_tails`]), ascending.
    clobbering_tails: Vec<u64>,
    /// Читает ли операция младшие (архитектурные) байты значения —
    /// при первом вопросе ([`HighHalf::Read`]); and whether a read takes
    /// more than the low byte ([`CallerSite::ret_byte`]).
    hi_read: std::cell::OnceCell<LowReads>,
    /// Значение, загруженное из константной ячейки, → её адрес — при первом
    /// вопросе ([`Self::callee_key`]: `call [slot]` импорта).
    slot_loads: std::cell::OnceCell<ImageHashMap<ValueId, u64>>,
    /// x86: читает ли значение настоящая операция сквозь `Copy` и φ — при
    /// первом вопросе ([`x87::demanded`]: `ST0` после вызова).
    demanded: std::cell::OnceCell<Vec<bool>>,
}

impl SiteCtx {
    pub(crate) fn new(ssa: &SsaFunc) -> Self {
        SiteCtx {
            call_ops: call_ops(ssa),
            calls: ssa.call_results(),
            entries: entry_values(ssa),
            read: std::cell::OnceCell::new(),
            frame_sites: std::cell::OnceCell::new(),
            callee_at: std::cell::OnceCell::new(),
            import_at: std::cell::OnceCell::new(),
            escape_floor: std::cell::OnceCell::new(),
            writes: std::cell::OnceCell::new(),
            register_phis: std::cell::OnceCell::new(),
            exit_pairs: std::cell::OnceCell::new(),
            exit_lo: std::cell::OnceCell::new(),
            xmm_flow: std::cell::OnceCell::new(),
            kept_ret: Vec::new(),
            unproven_ret: Vec::new(),
            no_float_first: Vec::new(),
            clobbering_tails: Vec::new(),
            hi_read: std::cell::OnceCell::new(),
            slot_loads: std::cell::OnceCell::new(),
            takes: ImageHashMap::default(),
            variadic_words: ImageHashMap::default(),
            demanded: std::cell::OnceCell::new(),
        }
    }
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
    let hints = ReturnHints { demand: Demand::from_sites(callers), ..Default::default() };
    infer_signature_with(ssa, frame, abi, callees, callers, &hints, budget)
}

/// [`infer_signature`] с тем, что база знает о возврате ([`ReturnHints`]:
/// спрос по графу вызывающих, вызовы, сохраняющие `eax`/`rax`) — на обеих
/// разрядностях.
pub fn infer_signature_with(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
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
        fill(ssa, frame, abi, callees, callers, hints, &mut meter, &mut signature, &mut diagnostics)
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

/// Точки выхода функции и то, предположены они или видны.
struct Exits {
    /// (индекс блока, индекс операции) каждого выхода; пусто у функции, из
    /// которой выхода не видно вовсе.
    points: Vec<(usize, usize)>,
    /// The tail jumps beside the `Return`s (`points` are the `Return`s):
    /// exits of the result too — `if (!p) return NULL; return g(p);` by `jmp
    /// g` — though not of the preserved registers.
    side: Vec<(usize, usize)>,
    /// Выхода-`Return` не видно: считаем по хвостовым переходам, а
    /// уверенность сигнатуры ограничиваем гипотезой.
    assumed: bool,
    /// Адреса хвостовых переходов с SP входа (`Rel::Known(0)`), по возрастанию.
    balanced_tails: Vec<u64>,
}

/// The stack bytes a call to `callee` writes through its pointer arguments
/// ([`crate::frame_dead::OutArgs`]): each out-parameter of the callee's
/// signature that lies on the stack, at the entry offset the callee sees.
pub(crate) fn out_args_of(callee: Option<&Signature>) -> crate::frame_dead::CallEffects {
    let Some(sig) = callee else { return crate::frame_dead::CallEffects::default() };
    let offset = |index: usize| match sig.params.get(index)?.loc {
        ParamLoc::Stack { offset } => Some(offset),
        ParamLoc::Reg(_) => None,
    };
    crate::frame_dead::CallEffects {
        written: sig.out_params.iter().filter_map(|o| Some((offset(o.index)?, o.size))).collect(),
        loans: sig
            .reservation_access
            .iter()
            .filter_map(|o| Some((offset(o.index)?, o.incomplete_statuses.clone())))
            .collect(),
        eax_not_input: sig.ignores_entry_x86_eax,
    }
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
