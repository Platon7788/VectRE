//! Выход из SSA для печати C (DQ-1): φ-переменные High → обычные
//! переменные C с копиями, слитыми по интерференции.
//!
//! # Что было и почему неверно
//!
//! Печать раньше «рассылала последнее значение слота» всем переменным того
//! же регистра в порядке печати (`emit_leaf_phis` / `emit_loop_entry_phis`).
//! Порядок печати — не путь исполнения: на ребре, которое печать не
//! обошла, φ не получала значения (`luaO_ceillog2`: then-ветка читает `v22`,
//! которой никто не присвоил), а объявление `= 0` это маскировало.
//!
//! # Перевод: копии на рёбрах по аргументам SSA
//!
//! Классика (Sreedhar et al., 1999, метод I; Boissinot et al., 2009): для
//! φ `P = φ(a_1 из p_1, …, a_k из p_k)` в блоке `B` заводится свежая
//! переменная `M`; на каждом входящем ребре `p_i → B` — копия `M = a_i`,
//! на входе `B` — `P = M`. Аргументы — из SSA ([`HighFunc::phi_args`]),
//! переменными High.
//!
//! - **Место копии ребра** — конец листа предшественника, перед переходом
//!   (конец ветки `then`/`else`, перед `continue`/обратным ребром, перед
//!   `break`: переход печатает дерево, лист — операторы). Критическое ребро
//!   не расщепляется: `M` свежая, её читает только `P = M` на входе `B`,
//!   поэтому копия, исполненная и на ребре в другой блок, безвредна — до
//!   любого входа в `B` путь пройдёт копию своего ребра. Пустой блок, которого
//!   нет в дереве (переход, схлопнутый построителем), ничего не исполняет —
//!   копия поднимается в концы его предшественников (аргумент-φ этого блока
//!   заменяется её аргументом с того ребра); сошлись в одной точке два
//!   разных значения — φ идёт по запасной модели (ниже).
//! - **Параллельная копия и последовательность.** Копии одного ребра
//!   пишут разные свежие `M_i`, а читают аргументы — не `M`; копии входа
//!   `P_i = M_i` читают только `M`. Ни в одной группе назначение не
//!   читается другой копией той же группы, поэтому последовательный порядок
//!   любой и временная для цикла не нужна **до слияния**. Слияние (ниже)
//!   решает по интерференции в уже последовательной программе и не сливает
//!   переменные, одна из которых жива в точке определения другой с иным
//!   значением, — так «swap» (Briggs et al., 1998) печатается через
//!   временную (`t = a; a = b; b = t`), а «lost copy» — с копией, которая
//!   переживает цикл: цикл из копий не возникает ни на каком шаге.
//! - **Возврат.** Значение `return` — значение регистра возврата на выходе
//!   блока по SSA ([`HighFunc::ret_values`]), а не «последняя запись
//!   `rax`». Это важно: протяжка копий убирает восстановление
//!   (`mov rbx, rax; call f; mov rax, rbx`), и слот в High на пути через
//!   вызов пишет только порча вызова, хотя вернуть надо `rbx`
//!   (`lua_pushlstring`: `return getstr(ts)` после `luaC_step`).
//!
//! Входы, у которых нет значения: аргумент φ — регистр, испорченный
//! вызовом (значение волатильного регистра после вызова, которого High не
//! присваивает). Копия `M = ⊥` — отметка, в C её нет (переменная хранит
//! устаревшее); если C это прочитает — диагностика (см. «Честность»).
//! Регистр на входе функции, не ставший параметром, — не «без значения»:
//! это неназванный вход, C читает его переменной (вопрос сигнатуры).
//!
//! # Запасная модель: «последняя запись слота»
//!
//! У High без связи с SSA (деобфускатор переписал CFG — связь очищена
//! [`HighFunc::drop_ssa_provenance`]; High, собранный руками; φ, аргумент
//! которой не переменная) — прежний перевод по модели, которую проверяют
//! оракулы 2′/2″: вход φ слота `S` блока `B` — значение `S` на входе `B`,
//! т. е. **последняя запись `S`** на пути (High пишет регистр сквозь каждым
//! присваиванием `LiveOut { slot: S }`): для каждого сливающего чтения `U`
//! заводится `M`, сразу после **каждого** достигающего `U` определения `S`
//! — копия `M = d` (порча вызовом — `M = ⊥`), на входе `B` — `P = M`. На
//! любом пути к `U` последняя запись `S` — какое-то достигающее `d`, и после
//! неё копий в `M` нет. Слабость модели — та же, что у 2′: восстановление,
//! убранное протяжкой копий, слот не пишет.
//!
//! Уровень — High, не текст: результат — новый [`HighFunc`] без φ (кроме
//! SP/FP, см. ниже) с теми же [`BlockId`] и выражениями, так что дерево
//! регионов подходит к нему без перестройки, а [`c_semantics`] даёт из него
//! исполнимую модель C для оракула O4-lite (`out_of_ssa_gate`: модель C
//! против `run_ssa`, по всему корпусу).
//!
//! # Слияние (coalescing)
//!
//! Копий до слияния много. Дальше — слияние по интерференции (Chaitin;
//! ценностная интерференция Boissinot et al., 2009, «Revisiting out-of-SSA
//! translation for correctness, code quality, and efficiency»): живость по
//! блокам, граф интерференции на переменных, связанных копиями; `a` и `b`
//! интерферируют, если одна жива в точке определения другой и значения там
//! различны. Равенство значений: (1) переменная с единственным
//! определением — копией переменной с единственным определением — имеет
//! значение источника (цепочки копий SSA); (2) в точке копии `d = s` живая
//! `y`, скопированная из того же `s` раньше в этом блоке (ни `s`, ни `y` с
//! тех пор не переопределены), держит то же значение — так сливаются копии
//! двух φ из одного предшественника (`M_loop = x; M_exit = x`). Копия
//! `x = y` не делает `x` и `y` интерферирующими (правило Chaitin). Копии
//! сливаются жадно: сначала вставленные, затем копии самого High
//! (`v26 = v25`, `live_S_* = v`). Копия внутри класса удаляется. Затем
//! мёртвые чистые присваивания (без чтений памяти и интринсиков) удаляются
//! по живости — рассылка `arg_*`/`live_*`, ставшая ненужной. Слияние ничего
//! не ломает: без него остаются лишние копии, но смысл тот же, и при
//! исчерпании предела работы оно просто не делается.
//!
//! # Что не трогается
//!
//! - SP/FP (`rsp`/`rbp` — [`Abi::sp`]/[`Abi::fp`]): печать их присваивания
//!   пропускает, а адреса кадра печатает именами слотов; их φ остаются φ.
//! - Переменные кадра ([`VarOrigin::Frame`]): имя совпадает со слотом кадра.
//! - Входы машины: неприсвоенные не-φ переменные (регистр на входе, значение
//!   волатильного регистра после вызова) — их не сливают.
//! - x86: произведение, чью старшую половину печать выводит как
//!   `__vect_umulh(x, y)` по его присваиванию, не сливается, а `x`, `y`
//!   считаются прочитанными в точке старшей половины.
//!
//! # Честность
//!
//! Если C на каком-то пути читает значение, которого нет (вход φ или
//! возврата — регистр, испорченный вызовом; вход не определён с начала
//! функции; переменная читается до определения), или копию некуда поставить
//! (блок не напечатан деревом) — это [`DiagnosticKind::OutOfSsa`], а не
//! `= 0` в объявлении. «Читает» — по сильной живости напечатанного C: копия
//! в мёртвую переменную не чтение. Чаще всего это аргумент вызова из
//! раздутой сигнатуры вызываемого (DQ-10) — так и сказано в тексте.

// Анализы — над параллельными массивами по номерам переменных и блоков;
// индексный цикл здесь читается яснее итератора с `enumerate`.
#![allow(clippy::needless_range_loop)]

use std::collections::BTreeSet;

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{BlockId, ImageHashMap, ImageHashSet, OpCode, Varnode};
use vect_vir_interp::clobber;

use crate::abi::Abi;
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, Var, VarId, VarOrigin};
use crate::signature::ParamLoc;
use crate::structure::{Region, RegionId, Structured};

mod bitset;
use bitset::*;
mod c_model;
pub use c_model::c_semantics;
mod check;
mod coalesce;
mod helpers;
pub(crate) use helpers::return_blocks;
use helpers::*;
mod liveness;
mod lower;
mod params;
pub(crate) use params::integer_hint;
mod reaching;
use reaching::*;
mod traps;

/// Предел работы построения графа интерференции по умолчанию (обход живых
/// связанных переменных в точках определений). Выше — слияние не делается:
/// копии остаются, смысл тот же, и это названо `BudgetExhausted`.
///
/// Замер RV-F3: на корпусе (4 сборки lua, 4339 функций O4-lite) и на
/// kernel32 + ntdll предел не задет ни разу; наибольшая работа — 78 036
/// (lua-x64-O2 `0x14002b710`, 8458 переменных × 770 блоков) — в 770 раз ниже.
/// Предел — страховка от вырожденного графа, а не рабочая граница.
pub const INTERFERENCE_WORK: u64 = 60_000_000;

/// Глубина подъёма копии ребра через пустые блоки вне дерева ([`Cx::place`]):
/// держит глубину рекурсии; глубже копия встаёт в сам пустой блок (и
/// `check` называет её «вне дерева регионов»).
const PLACE_DEPTH: usize = 64;

/// Аргументы φ из SSA: φ → (блок-предшественник → аргумент); при повторе
/// ребра — первый, как у прежнего поиска по списку.
type ByPhi = FxHashMap<VarId, FxHashMap<BlockId, VarId>>;

fn by_phi(high: &HighFunc) -> ByPhi {
    let mut out: ByPhi = FxHashMap::default();
    for &(p, pred, a) in &high.phi_args {
        if a.index() < high.vars.len() {
            out.entry(p).or_default().entry(pred).or_insert(a);
        }
    }
    out
}

/// Итог выхода из SSA.
#[derive(Clone, Debug)]
pub struct OutOfSsa {
    /// High без φ (кроме SP/FP) с копиями и переименованием по классам.
    pub high: HighFunc,
    /// Копии, которые исполняются один раз в начале функции (вход φ —
    /// параметр или регистр на входе). Печать ставит их после объявлений.
    pub prologue: Vec<Stmt>,
    /// Значение возврата блока с `Return` — переменная (после слияния).
    pub returns: FxHashMap<BlockId, VarId>,
    /// Регистр результата каждого вызова (адрес `call` → слот, ширина) — как
    /// у переменной результата до слияния. Печати не нужен; [`c_semantics`]
    /// принимает результат в переменную этого слота, чтобы синтетика вызова
    /// совпала с исходным High.
    pub call_rets: ImageHashMap<u64, (u64, u16)>,
    /// Блоки с `Return`, где регистр возврата не пишется ни на одном пути:
    /// функция значения не вычисляет — печать `return;`.
    pub void_returns: FxHashSet<BlockId>,
    /// Точки, где переменная получает «значение без значения» `m = ⊥`: вход
    /// сливающего чтения на этом пути — регистр, испорченный вызовом, или не
    /// писанный с начала функции. В C такого присваивания нет (переменная
    /// там хранит устаревшее), в `high` его тоже нет; прочитанное C после
    /// такой точки названо диагностикой. [`c_semantics`] ставит здесь чтение
    /// регистра — то, что видит машина.
    pub undef_sites: Vec<UndefSite>,
    /// Что выразить в C не удалось.
    pub diagnostics: Vec<Diagnostic>,
    /// Счётчики для ворот и отчёта.
    pub stats: OutOfSsaStats,
    /// Slots of the φs lowered by the slot model (the slot's last write)
    /// rather than by copies on their SSA edges. The C printer's split of
    /// 16-byte moves (`c_print::lanes::split`) keeps a group whole when one
    /// of its registers is here.
    pub slot_phi_slots: Vec<u64>,
}

/// Точка `var = ⊥` (см. [`OutOfSsa::undef_sites`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UndefSite {
    /// Блок `high` (`None` — пролог [`OutOfSsa::prologue`]).
    pub block: Option<BlockId>,
    /// Позиция вставки в операторах блока (или пролога): перед оператором с
    /// этим номером; равна длине — в конец.
    pub at: usize,
    /// Переменная (после слияния).
    pub var: VarId,
    /// Регистр, чьё значение здесь у машины.
    pub slot: u64,
}

/// Счётчики выхода из SSA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutOfSsaStats {
    /// φ, переведённые в копии.
    pub phis: usize,
    /// Из них — по аргументам SSA, копиями на рёбрах (остальные — по модели
    /// «последняя запись слота»).
    pub by_edges: usize,
    /// Копий вставлено до слияния.
    pub copies_inserted: usize,
    /// Копий (вставленных и самого High) после слияния и удаления мёртвых.
    pub copies_left: usize,
    /// Удалено мёртвых присваиваний.
    pub dead_removed: usize,
    /// Анализов живости удаления мёртвых (раунды закрепления делений,
    /// которые могут отказать: не больше `traps::TRAP_ROUNDS + 2`).
    pub dce_rounds: usize,
    /// Копий, которые некуда поставить (блок не напечатан деревом).
    pub unplaced: usize,
    /// Слияние пропущено: предел работы.
    pub coalescing_skipped: bool,
    /// Функция больше [`OutOfSsaLimits::liveness_bits`]: живость не
    /// считалась — ни слияния, ни удаления мёртвых, ни проверки чтений.
    pub liveness_skipped: bool,
    /// Достигающих определений больше [`OutOfSsaLimits::reaching_defs`]:
    /// модель «последняя запись слота» не применялась.
    pub slot_model_skipped: bool,
}

/// Инструкция программы для анализа: оператор High или вставленная копия.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ins {
    Stmt(u32),
    Copy { dst: VarId, src: VarId },
}

/// Определение слота для достигающих определений.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Def {
    /// Начало функции: переменная значения на входе (параметр или вход).
    Entry(VarId),
    /// Начало функции без переменной входа.
    Undef,
    /// Оператор `stmt` блока `block` пишет переменную `var`.
    Stmt { block: u32, stmt: u32, var: VarId },
    /// φ `var` на входе блока `block`.
    Phi { block: u32, var: VarId },
    /// Вызов `stmt` блока `block` портит слот.
    Clobber { block: u32, stmt: u32 },
}

/// Вход сливающего чтения, у которого нет значения: после вызова (слот
/// испорчен) или с начала функции. В программе это копия `m = bot`, где
/// `bot` — своя переменная без определения (вне слияния); `check` смотрит,
/// читает ли C её значение, `finish` отдаёт точку в [`OutOfSsa::undef_sites`].
#[derive(Clone, Copy, Debug)]
struct Poison {
    m: VarId,
    bot: VarId,
    slot: u64,
    who: VarId,
    clobber: bool,
    /// Называть ли чтение диагностикой: у возврата, не писанного с начала
    /// функции, C возвращает то, что оставил вызывающий, — как и машина.
    report: bool,
}

/// Сливающее чтение: вход φ или значение возврата.
#[derive(Clone, Copy, Debug)]
enum MergeUse {
    Phi { var: VarId, block: u32 },
    Return { block: u32 },
}

/// Пределы размера выхода из SSA. Выше предела проход не отказывает, а
/// упрощает: результат верен, но не оптимизирован, и это сказано
/// диагностикой [`DiagnosticKind::BudgetExhausted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfSsaLimits {
    /// Предел `блоки × переменные` для плотной живости (битсеты «блок →
    /// переменные»: живость, удаление мёртвых, интерференция, проверка
    /// чтений). Выше — ни слияния, ни удаления мёртвых, ни проверки чтений
    /// неопределённого: копии остаются как вставлены.
    pub liveness_bits: u64,
    /// Предел записей «блок → достигающее определение слота» модели
    /// «последняя запись слота» (все слоты вместе). Выше — φ этой модели
    /// остаются φ (их чтение названо `check`), возврат печатается
    /// выражением региона.
    pub reaching_defs: usize,
    /// Предел работы графа интерференции ([`INTERFERENCE_WORK`]). Выше —
    /// без слияния копий (удаление мёртвых и проверка чтений — как обычно).
    pub interference_work: u64,
}

/// Предел записей достигающих определений по умолчанию: 2^22 — 64 МиБ
/// (запись — 16 байт).
pub const REACHING_DEFS: usize = 1 << 22;

/// Предел `блоки × переменные` по умолчанию: 2^28 бит — 32 МиБ на массив
/// битсетов; живость держит их до четырёх сразу (gen, kill, in, out), т. е.
/// до ~128 МиБ на функцию.
pub const LIVENESS_BITS: u64 = 1 << 28;

impl Default for OutOfSsaLimits {
    fn default() -> Self {
        OutOfSsaLimits {
            liveness_bits: LIVENESS_BITS,
            reaching_defs: REACHING_DEFS,
            interference_work: INTERFERENCE_WORK,
        }
    }
}

/// Выход из SSA для печати: `ret` — слот возврата (`None` — `void`).
pub fn out_of_ssa(
    high: &HighFunc,
    st: &Structured,
    abi: &Abi,
    ret: Option<Varnode>,
    func_addr: u64,
) -> OutOfSsa {
    out_of_ssa_with(high, st, abi, ret, func_addr, OutOfSsaLimits::default())
}

/// [`out_of_ssa`] с явными пределами.
pub fn out_of_ssa_with(
    high: &HighFunc,
    st: &Structured,
    abi: &Abi,
    ret: Option<Varnode>,
    func_addr: u64,
    limits: OutOfSsaLimits,
) -> OutOfSsa {
    let mut cx = Cx::new(high, st, abi, func_addr);
    if high.blocks.is_empty() {
        return cx.finish_untouched();
    }
    cx.lower(ret, limits);
    let bits = (cx.nb as u64 + 1).saturating_mul(cx.vars.len() as u64);
    if bits > limits.liveness_bits {
        // Плотная живость не по карману: копии остаются как вставлены —
        // смысл тот же (слияние и удаление мёртвых только убирают лишнее).
        cx.stats.coalescing_skipped = true;
        cx.stats.liveness_skipped = true;
        cx.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: func_addr,
            message: format!(
                "выход из SSA: блоков × переменных {bits} > {}: слияние копий, удаление \
                 мёртвых и проверка чтений неопределённого не сделаны",
                limits.liveness_bits
            ),
        });
        cx.demote_reassigned_params(false);
        cx.check_placement();
        return cx.finish();
    }
    cx.dce();
    cx.coalesce(limits.interference_work);
    cx.drop_class_copies();
    cx.dce();
    cx.demote_reassigned_params(true);
    cx.check();
    cx.finish()
}

struct Cx<'a> {
    high: &'a HighFunc,
    abi: &'a Abi,
    func_addr: u64,
    /// Блоки High по индексу; пролог — индекс `nb`.
    nb: usize,
    idx: FxHashMap<BlockId, usize>,
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
    /// Листья дерева регионов (напечатанные блоки).
    leaves: FxHashSet<usize>,
    /// Блоки внутри `Opaque`: C их не исполняет, копии там не в счёт.
    opaque: FxHashSet<usize>,
    /// [`HighFunc::phi_blocks`] множеством: (φ, блок её φ).
    phi_at_block: FxHashSet<(VarId, BlockId)>,
    /// Все переменные: исходные и свежие.
    vars: Vec<Var>,
    /// Код блоков (и пролога) — операторы и копии.
    code: Vec<Vec<Ins>>,
    /// Использования каждого исходного оператора (кэш).
    uses: Vec<Vec<Vec<VarId>>>,
    /// Операторы, которые удалены (мёртвые, самоприсваивания, копии в классе).
    dead_stmt: FxHashSet<(u32, u32)>,
    /// Переменные, которые нельзя сливать и удалять.
    fixed: Vec<bool>,
    /// Переменные-параметры.
    param: Vec<bool>,
    /// Свежие переменные (`M`).
    fresh: Vec<bool>,
    /// Корни классов слияния.
    parent: Vec<u32>,
    returns: FxHashMap<BlockId, VarId>,
    lowered_phi: FxHashSet<VarId>,
    /// [`OutOfSsa::slot_phi_slots`].
    slot_phi_slots: Vec<u64>,
    /// Блоки с `Return`, где регистр возврата не пишется ни на одном пути.
    void_returns: FxHashSet<BlockId>,
    /// Входы сливающих чтений без значения: слот испорчен вызовом или не
    /// определён с начала функции — копии `m = bot` в коде.
    poison: Vec<Poison>,
    /// Переменная `bot` → номер в `poison`.
    bot_of: FxHashMap<VarId, usize>,
    /// Исходные переменные, у которых в High есть присваивание (оператор
    /// или результат вызова).
    assigned: Vec<bool>,
    /// Переменные значений регистров на входе ([`HighFunc::entry_values`]).
    entry_in: FxHashSet<VarId>,
    diagnostics: Vec<Diagnostic>,
    stats: OutOfSsaStats,
    /// x86: произведение `v = x * y`, чью старшую половину печать выводит
    /// как `__vect_umulh(x, y)` из присваивания `v` (см. [`mulh_products`]),
    /// → переменные `x`, `y`. `v` не сливается (одно определение), а `x`,
    /// `y` читаются в точке старшей половины.
    mulh: FxHashMap<VarId, Vec<VarId>>,
}

impl<'a> Cx<'a> {
    fn new(high: &'a HighFunc, st: &Structured, abi: &'a Abi, func_addr: u64) -> Self {
        let nb = high.blocks.len();
        let idx: FxHashMap<BlockId, usize> =
            high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let mut succ: Vec<Vec<usize>> = high
            .blocks
            .iter()
            .map(|b| b.succs.iter().filter_map(|s| idx.get(s).copied()).collect())
            .collect();
        let entry = high.entry.and_then(|e| idx.get(&e).copied()).unwrap_or(0);
        succ.push(vec![entry]);
        let mut pred = vec![Vec::new(); nb + 1];
        for (i, ss) in succ.iter().enumerate() {
            for &s in ss {
                // Повтор ребра `i → s` — только внутри `succ[i]`, а `i` идут
                // по порядку: хватает сравнить с последним (без обхода всех
                // предшественников — квадратично на слиянии `switch`).
                if pred[s].last() != Some(&i) {
                    pred[s].push(i);
                }
            }
        }
        let (leaves, opaque) = printed_blocks(st, &idx);
        let mulh = if abi.bits == 32 { mulh_products(high) } else { FxHashMap::default() };
        let uses: Vec<Vec<Vec<VarId>>> = high
            .blocks
            .iter()
            .map(|b| {
                b.stmts
                    .iter()
                    .map(|s| {
                        let mut u = stmt_uses(high, s);
                        // `__vect_umulh(x, y)` печать выводит в точке чтения
                        // старшей половины: `x`, `y` читаются здесь.
                        let extra: Vec<VarId> =
                            u.iter().filter_map(|v| mulh.get(v)).flatten().copied().collect();
                        for v in extra {
                            if !u.contains(&v) {
                                u.push(v);
                            }
                        }
                        u
                    })
                    .collect()
            })
            .collect();
        let n = high.vars.len();
        let mut cx = Cx {
            high,
            abi,
            func_addr,
            nb,
            idx,
            succ,
            pred,
            leaves,
            opaque,
            phi_at_block: high.phi_blocks.iter().copied().collect(),
            vars: high.vars.clone(),
            code: Vec::new(),
            uses,
            dead_stmt: FxHashSet::default(),
            fixed: vec![false; n],
            param: vec![false; n],
            fresh: vec![false; n],
            parent: (0..n as u32).collect(),
            returns: FxHashMap::default(),
            lowered_phi: FxHashSet::default(),
            slot_phi_slots: Vec::new(),
            void_returns: FxHashSet::default(),
            poison: Vec::new(),
            bot_of: FxHashMap::default(),
            assigned: Vec::new(),
            entry_in: high.entry_values.iter().map(|&(v, _)| v).collect(),
            diagnostics: Vec::new(),
            stats: OutOfSsaStats::default(),
            mulh,
        };
        cx.classify(st);
        cx
    }

    /// Какие переменные можно сливать: не SP/FP, не кадр, не вход машины,
    /// не встречающиеся только в выражениях дерева.
    fn classify(&mut self, st: &Structured) {
        let mut assigned = vec![false; self.vars.len()];
        for b in &self.high.blocks {
            for s in &b.stmts {
                if let Some(v) = stmt_def(self.high, s) {
                    assigned[v.index()] = true;
                }
            }
        }
        let mut used_in_stmts = vec![false; self.vars.len()];
        for bu in &self.uses {
            for su in bu {
                for v in su {
                    if let Some(u) = used_in_stmts.get_mut(v.index()) {
                        *u = true;
                    }
                }
            }
        }
        // Переменные выражений дерева — один обход с общим множеством
        // посещённых: выражения дерева делят поддеревья (условия `switch`,
        // `luaV_execute`), а нужно только объединение.
        let mut pinned = vec![false; self.vars.len()];
        let mut seen: FxHashSet<ExprId> = FxHashSet::default();
        let mut stack: Vec<ExprId> = region_exprs(st);
        while let Some(e) = stack.pop() {
            if !seen.insert(e) {
                continue;
            }
            match self.high.expr(e) {
                ExprKind::Const { .. } => {}
                ExprKind::Var(v) => {
                    if !used_in_stmts.get(v.index()).copied().unwrap_or(true) {
                        pinned[v.index()] = true;
                    }
                }
                ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
                ExprKind::Load { addr, .. } => stack.push(*addr),
            }
        }
        for (i, v) in self.high.vars.iter().enumerate() {
            let is_phi = self.high.phi.get(i).copied().unwrap_or(false);
            self.param[i] = matches!(v.origin, VarOrigin::Param { .. });
            self.fixed[i] = self.is_sp_fp(v)
                || matches!(v.origin, VarOrigin::Frame { .. })
                || pinned[i]
                || self.mulh.contains_key(&VarId(i as u32))
                || (!assigned[i] && !is_phi && !self.param[i]);
        }
        self.assigned = assigned;
    }

    /// Адрес стека ([`HighFunc::is_stack_var`]): печать не выводит его
    /// присваивания. Свежие переменные выхода из SSA — не адреса стека.
    fn is_sp_fp(&self, v: &Var) -> bool {
        v.id.index() < self.high.vars.len() && self.high.is_stack_var(v.id, self.abi)
    }

    fn slot_of(&self, v: VarId) -> Option<u64> {
        let var = self.vars.get(v.index())?;
        match var.origin {
            VarOrigin::LiveOut { slot } if !self.is_sp_fp(var) => Some(slot),
            VarOrigin::Param { index } => self.param_slot(index, var_size(var)),
            _ => None,
        }
    }

    /// Регистр параметра `index` на входе: по [`HighFunc::params`], иначе
    /// соглашение по умолчанию (как у `eval_high`).
    fn param_slot(&self, index: usize, size: u16) -> Option<u64> {
        if let Some(&(_, loc)) = self.high.params.iter().find(|(i, _)| *i == index) {
            return match loc {
                ParamLoc::Reg(vn) => Some(vn.offset),
                ParamLoc::Stack { .. } => None,
            };
        }
        if self.abi.bits != 64 {
            return None;
        }
        let regs = if size >= 16 { self.abi.float_args } else { self.abi.int_args };
        regs.get(index).map(|vn| vn.offset)
    }

    fn new_var(&mut self, name: String, hint: TypeHint) -> VarId {
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var { id, name, hint, origin: VarOrigin::Scratch });
        self.fixed.push(false);
        self.param.push(false);
        self.fresh.push(true);
        self.parent.push(id.0);
        id
    }

    /// Переменная `⊥` для входа без значения у `m` и запись о нём. Она
    /// вне слияния и без определения: копия `m = ⊥` лишь отмечает точку, где
    /// значение `m` у машины — мусор регистра `slot`.
    fn new_poison(
        &mut self,
        m: VarId,
        slot: u64,
        who: VarId,
        clobber: bool,
        report: bool,
    ) -> VarId {
        let hint = self.vars[m.index()].hint;
        let bot = self.new_var(format!("undef_{slot}"), hint);
        self.fixed[bot.index()] = true;
        self.bot_of.insert(bot, self.poison.len());
        self.poison.push(Poison { m, bot, slot, who, clobber, report });
        bot
    }

    fn is_bot(&self, v: VarId) -> bool {
        self.bot_of.contains_key(&v)
    }

    /// Регистр, испорченный вызовом: переменная слота, которую High не
    /// присваивает, не φ, не параметр и не значение на входе — значение,
    /// которое вызов оставил в волатильном регистре. У C его нет. Ответ —
    /// (слот, `true`: испорчен вызовом).
    ///
    /// Значение регистра на входе (не параметр) — не сюда: это неназванный
    /// вход функции, C читает его переменной (как и прямые чтения входа вне
    /// φ); без параметра в сигнатуре он неинициализирован, но это вопрос
    /// сигнатуры, а не выхода из SSA.
    fn machine_input(&self, v: VarId) -> Option<(u64, bool)> {
        let i = v.index();
        let var = self.high.vars.get(i)?;
        let VarOrigin::LiveOut { slot } = var.origin else { return None };
        if self.is_sp_fp(var)
            || self.assigned.get(i).copied().unwrap_or(true)
            || self.high.phi.get(i).copied().unwrap_or(false)
            || self.entry_in.contains(&v)
        {
            return None;
        }
        Some((slot, true))
    }

    /// Переменная, которая в C держит значение: параметр, φ, значение на
    /// входе или присвоенная (не SP/FP и не слот кадра — их печать выводит
    /// иначе).
    fn value_var(&self, v: VarId) -> bool {
        let i = v.index();
        let Some(var) = self.high.vars.get(i) else { return false };
        // Адрес стека с доказанным смещением печать выводит значением
        // (`&слот`, CS-0): копия φ из него — обычная копия, не модель слота
        // (lua-x64-Od `swapexps`: `rdi = rsp + 32` перед `rep movsb`).
        if self.high.stack_rel(v).is_some_and(|k| k.is_some()) {
            return true;
        }
        if self.is_sp_fp(var) || matches!(var.origin, VarOrigin::Frame { .. }) {
            return false;
        }
        self.param[i]
            || self.entry_in.contains(&v)
            || self.high.phi.get(i).copied().unwrap_or(false)
            || self.assigned.get(i).copied().unwrap_or(false)
    }

    /// Где поставить копии аргументов φ `v` блока `b` по рёбрам: (блок —
    /// конец его листа перед переходом, или пролог `nb`; переменная
    /// аргумента). `None` — по SSA не перевести (нет аргумента у ребра —
    /// CFG переписан; аргумент — слот кадра или SP; два разных аргумента
    /// сошлись в одну точку): тогда φ идёт по модели слота.
    fn edge_plan(&self, v: VarId, b: usize, by_phi: &ByPhi) -> Option<Vec<(usize, VarId)>> {
        let args = by_phi.get(&v)?;
        let mut plan: Vec<(usize, VarId)> = Vec::new();
        // Уже поднятые пары (блок, аргумент) этого плана: их точки копий
        // уже в `plan`. Без этого лестница пустых ромбов (свёрнутые
        // непрозрачные предикаты) обходится по всем 2^n путям.
        let mut lifted: FxHashSet<(usize, VarId)> = FxHashSet::default();
        for &p in &self.pred[b] {
            if p == self.nb {
                return None;
            }
            let pid = self.high.blocks[p].id;
            let &a = args.get(&pid)?;
            if !self.value_var(a) && self.machine_input(a).is_none() {
                return None;
            }
            let mut path = Vec::new();
            self.place(p, a, by_phi, &mut plan, &mut path, &mut lifted)?;
        }
        plan.sort_unstable_by_key(|&(s, a)| (s, a.0));
        plan.dedup();
        if plan.iter().any(|&(_, a)| !self.value_var(a) && self.machine_input(a).is_none()) {
            return None;
        }
        // Одна точка — одно значение: иначе копия одного ребра затрёт
        // копию другого (пустой блок, поднятый к общему предшественнику).
        if plan.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(plan)
    }

    /// Точка копии аргумента `a` на ребре из `p`. Лист, `Opaque` или блок с
    /// операторами — конец `p`. Пустой блок, которого нет в дереве (переход,
    /// схлопнутый построителем), операторов не исполняет — копия поднимается
    /// в концы его предшественников; аргумент-φ самого `p` заменяется её
    /// аргументом с того ребра.
    ///
    /// `lifted` — пары (пустой блок, аргумент), уже поднятые в этом плане:
    /// их точки уже в `plan`, и повторный подъём дал бы те же (`plan` потом
    /// сортируется и чистится от повторов) — ответ тот же, а работа линейна
    /// по парам, не по путям. Путь `path` (не глубже [`PLACE_DEPTH`])
    /// по-прежнему режет циклы из пустых блоков и держит глубину рекурсии.
    fn place(
        &self,
        p: usize,
        a: VarId,
        by_phi: &ByPhi,
        plan: &mut Vec<(usize, VarId)>,
        path: &mut Vec<usize>,
        lifted: &mut FxHashSet<(usize, VarId)>,
    ) -> Option<()> {
        let blk = &self.high.blocks[p];
        let empty = blk.stmts.iter().all(Stmt::is_terminator);
        let printed = self.leaves.contains(&p) || self.opaque.contains(&p);
        if printed
            || !empty
            || self.pred[p].is_empty()
            || path.contains(&p)
            || path.len() >= PLACE_DEPTH
        {
            plan.push((p, a));
            return Some(());
        }
        if !lifted.insert((p, a)) {
            return Some(());
        }
        let own_phi = self.phi_at_block.contains(&(a, blk.id));
        path.push(p);
        for &pp in &self.pred[p] {
            let a2 = if !own_phi {
                a
            } else if pp == self.nb {
                return None;
            } else {
                let ppid = self.high.blocks[pp].id;
                *by_phi.get(&a)?.get(&ppid)?
            };
            if pp == self.nb {
                plan.push((self.nb, a2));
            } else {
                self.place(pp, a2, by_phi, plan, path, lifted)?;
            }
        }
        path.pop();
        Some(())
    }
}

#[cfg(test)]
mod tests;
