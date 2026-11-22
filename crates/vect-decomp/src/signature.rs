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
mod compose;
mod dead_inputs;
mod demand;
mod entry_uses;
mod exit_paths;
mod exit_values;
mod float_site;
mod out_params;
mod reads;
mod sites;
mod summary;
mod summary_passes;
mod varargs;
mod x87;

pub use compose::{Callee, Summary, compose};
pub use demand::{Demand, ReturnHints};
use entry_uses::{entry_slots, entry_uses, reads_above_the_register, slot_at, slot_of};
use exit_paths::{exits, infer_return, noreturn, preserved};
pub use float_site::xmm_pass_candidates;
pub use out_params::OutParam;
pub(crate) use reads::value_read;
use reads::{LowReads, low_bytes_read, low_reads};
pub use sites::{
    SiteHints, caller_site, caller_sites, caller_sites_kept, exit_call_leaves, kept_candidates,
    reaching_versions,
};
use sites::{call_ops, entry_values, reaching};
pub(crate) use sites::{caller_site_in, passed_on, reaches_exit, reaching_in};
pub use summary::{
    CallPass, Kept, KeptHow, LocalSummary, PASSES_MAX, Proof, RegDeps, SITES_MAX, SummaryCall,
    WriteBy, Written, local_summary, summary_registers,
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
    pub(crate) calls: ImageHashMap<u64, Vec<ValueId>>,
    entries: ImageHashMap<Varnode, ValueId>,
    /// Читает ли значение операция (сама или через φ) — для всех сразу,
    /// при первом вопросе: вопрос на вызов обходил всю функцию (MEM-1a).
    read: std::cell::OnceCell<Vec<bool>>,
    /// Адрес вызова → место в `Frame::calls` (первое с этим адресом) — при
    /// первом вопросе; кадр у всех вопросов одного `SiteCtx` один.
    frame_sites: std::cell::OnceCell<ImageHashMap<u64, usize>>,
    /// MEM-1b: адрес цели → место в списке сигнатур вызываемых (первое) —
    /// при первом вопросе ([`Self::callee`]); список у `SiteCtx` один.
    callee_at: std::cell::OnceCell<ImageHashMap<u64, usize>>,
    /// Нижняя граница утёкших адресов кадра (`high::args::escape_floor`) —
    /// при первом вопросе; кадр у всех вопросов одного `SiteCtx` один.
    pub(crate) escape_floor: std::cell::OnceCell<i64>,
    /// Записи слотов по блокам — при первом вопросе (`sites::reaching_in`).
    pub(crate) writes: std::cell::OnceCell<sites::Writes>,
    /// x86: версии `edx`, доходящие до `Return`, — при первом вопросе
    /// ([`HighHalf::Forwarded`]).
    exit_hi: std::cell::OnceCell<ImageHashSet<ValueId>>,
    /// Версии `eax`/`rax` у выходов и их листья за φ — при первом вопросе
    /// ([`CallerSite::ret_lo`]).
    exit_lo: std::cell::OnceCell<sites::ExitLo>,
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
            escape_floor: std::cell::OnceCell::new(),
            writes: std::cell::OnceCell::new(),
            exit_hi: std::cell::OnceCell::new(),
            exit_lo: std::cell::OnceCell::new(),
            xmm_flow: std::cell::OnceCell::new(),
            kept_ret: Vec::new(),
            unproven_ret: Vec::new(),
            no_float_first: Vec::new(),
            hi_read: std::cell::OnceCell::new(),
            slot_loads: std::cell::OnceCell::new(),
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
    hints: &ReturnHints,
    meter: &mut Meter,
    signature: &mut Signature,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), Exhausted> {
    let defs = definitions(ssa, meter)?;
    let calls = ssa.call_results();
    let entries = entry_values(ssa);
    let entry_slot = entry_slots(ssa);
    let va = varargs::va_floor(ssa, frame, abi, &calls, &entries);
    let callee_at: ImageHashMap<u64, &Signature> = callees.iter().copied().collect();
    let out_args = |op: &SsaOp| out_args_of(callee_at.get(&op.addr).copied());
    let used = entry_uses(ssa, frame, abi, &entry_slot, va, &out_args, meter)?;
    // Хвостовой переход отдаёт регистры цели, как вызов.
    let mut call_ops = call_ops(ssa);
    neighbours::add_tail_ops(ssa, frame, &mut call_ops);

    // 1. Соглашение и снятие — от них зависят номера стековых позиций.
    let (convention, convention_confidence) = convention(abi, frame, &used, callers);
    let purge = if abi.bits == 64 { 0 } else { frame.purge.unwrap_or(0) };
    signature.convention = convention;
    signature.convention_confidence = convention_confidence;
    signature.purge = purge;

    // 2. Свидетельства о параметрах: свои, от вызываемых, от вызывающих.
    let mut evidence = Evidence::default();
    own_registers(abi, convention, &used, &mut evidence);
    own_stack_slots(ssa, abi, convention, frame, va, &mut evidence);
    let flow = neighbours::Flow {
        calls: &calls,
        entries: &entries,
        entry_slot: &entry_slot,
        phis: neighbours::phi_args(ssa),
        reach: sites::EntryReach::new(ssa),
    };
    neighbours::from_callees(
        ssa,
        abi,
        convention,
        callees,
        &call_ops,
        &flow,
        meter,
        &mut evidence,
    )?;
    neighbours::from_tail_stack(frame, abi, convention, callees, &mut evidence);
    neighbours::add(ssa, frame, abi, convention, callees, callers, &used, va, &flow, &mut evidence);
    let regs = if abi.bits == 32 { abi.reg_args(convention).len() } else { 0 };

    // 3. Число параметров: до наибольшей позиции со свидетельством, а на
    // x86 со снятием — до точного числа, которое снял вызываемый. И то и
    // другое приходит из кадра и потому обрезается потолком.
    let mut count = evidence.count();
    if abi.bits == 32
        && matches!(
            convention,
            Convention::Stdcall
                | Convention::Fastcall
                | Convention::Thiscall
                | Convention::Vectorcall
        )
    {
        let on_stack = purge as usize / usize::from(abi.ptr);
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
    // Evidence is keyed by position (a register, then a stack word); a
    // parameter wider than a word (x86 `double` at `[esp+8]`) covers the
    // next words, which are no parameters of their own — params stay
    // numbered without gaps, so after such a one the index runs behind the
    // word position.
    let mut position_of: Vec<usize> = Vec::new();
    let mut covered_to: Option<i64> = None;
    signature.params = Vec::new();
    for position in 0..count {
        let (kind, confidence) = evidence.at(position);
        let loc = param_loc(abi, convention, position, kind);
        let size = match loc {
            ParamLoc::Stack { offset } => {
                slot_at(frame, offset).and_then(|s| u16::try_from(s.size).ok()).unwrap_or(abi.ptr)
            }
            ParamLoc::Reg(_) => abi.ptr,
        };
        if let ParamLoc::Stack { offset } = loc {
            if covered_to.is_some_and(|end| offset < end) {
                continue;
            }
            covered_to = offset.checked_add(i64::from(size));
        }
        let index = signature.params.len();
        signature.params.push(Param { index, loc, kind, size, confidence });
        position_of.push(position);
    }

    // 4. Выход: `Return`, а при их отсутствии — хвосты (выход предположен).
    let exits = exits(ssa, frame, meter)?;
    signature.ret =
        infer_return(ssa, abi, &defs, &calls, &entries, &exits, callers, callees, hints);
    signature.preserved = if exits.assumed {
        Vec::new()
    } else {
        preserved(ssa, frame, abi, &defs, &calls, &entries, &exits.points, meter)?
    };
    signature.noreturn = noreturn(ssa, frame, meter)?;
    // Out-parameters last: the least of the facts, it must not take the
    // budget from the return and the preserved registers. Out of budget
    // here, the function has none (knowing less, not wrong): the parameters
    // stay, the diagnostic says the answer is incomplete.
    let count = signature.params.len();
    let callee_sig = |at: u64| callee_at.get(&at).copied();
    let seen = out_params::Seen { calls: &calls, entries: &entries, callee: &callee_sig };
    match out_params::out_params(ssa, frame, abi, convention, &seen, meter) {
        // `out_params` names a position; the parameter there keeps its index.
        Ok(out) => {
            signature.out_params = out
                .into_iter()
                .filter_map(|o| {
                    let index = position_of.iter().position(|&p| p == o.index)?;
                    (index < count).then_some(OutParam { index, size: o.size })
                })
                .collect()
        }
        Err(e) => diagnostics.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: ssa.entry_addr,
            message: format!("out-параметры не доказаны: {e}"),
        }),
    }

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
    let int = abi.reg_args(convention);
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
fn own_stack_slots(
    ssa: &SsaFunc,
    abi: &Abi,
    convention: Convention,
    frame: &Frame,
    va: Option<i64>,
    evidence: &mut Evidence,
) {
    for slot in &frame.slots {
        if slot.reads == 0 || !matches!(slot.kind, SlotKind::Arg { .. } | SlotKind::Home { .. }) {
            continue;
        }
        // The variadic part of the home area ([`varargs`]), or a home slot the function
        // never spilled its register into (a local reusing it).
        if matches!(slot.kind, SlotKind::Home { .. })
            && (va.is_some_and(|f| slot.offset >= f)
                || !varargs::spills_own_register(ssa, frame, abi, slot.offset))
        {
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
    let int = abi.reg_args(convention);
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
    let int = abi.reg_args(convention);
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
    // `edx` прочитан — `fastcall` (`ecx edx`); только `ecx` — `thiscall`:
    // `this` в `ecx`, остальное на стеке. Для одного регистрового аргумента
    // оба соглашения — один и тот же машинный контракт, а `edx` в нём не
    // параметр; модель `fastcall` вписывала его каждому методу C++.
    let ecx = used.contains(&abi.fastcall_args[0]);
    let edx = abi.fastcall_args[1..].iter().any(|r| used.contains(r));
    let regs = match (ecx, edx) {
        (_, true) => Some(Convention::Fastcall),
        (true, false) => Some(Convention::Thiscall),
        (false, false) => None,
    };
    let cleans = callers.iter().any(|c| c.cleanup > 0);
    match (frame.purge.unwrap_or(0), regs, cleans) {
        (p, Some(conv), _) if p > 0 => (conv, Confidence::Confirmed),
        (p, None, _) if p > 0 => (Convention::Stdcall, Confidence::Confirmed),
        (_, Some(conv), _) => (conv, Confidence::Hypothesis),
        (_, None, true) => (Convention::Cdecl, Confidence::Confirmed),
        (_, None, false) => (Convention::Cdecl, Confidence::Hypothesis),
    }
}

/// Точки выхода функции и то, предположены они или видны.
struct Exits {
    /// (индекс блока, индекс операции) каждого выхода; пусто у функции, из
    /// которой выхода не видно вовсе.
    points: Vec<(usize, usize)>,
    /// Выхода-`Return` не видно: считаем по хвостовым переходам, а
    /// уверенность сигнатуры ограничиваем гипотезой.
    assumed: bool,
    /// Адреса хвостовых переходов с SP входа (`Rel::Known(0)`), по возрастанию.
    balanced_tails: Vec<u64>,
}

/// The stack bytes a call to `callee` writes through its pointer arguments
/// ([`crate::frame_dead::OutArgs`]): each out-parameter of the callee's
/// signature that lies on the stack, at the entry offset the callee sees.
pub(crate) fn out_args_of(callee: Option<&Signature>) -> Vec<(i64, u16)> {
    let Some(sig) = callee else { return Vec::new() };
    sig.out_params
        .iter()
        .filter_map(|o| match sig.params.get(o.index)?.loc {
            ParamLoc::Stack { offset } => Some((offset, o.size)),
            ParamLoc::Reg(_) => None,
        })
        .collect()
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
