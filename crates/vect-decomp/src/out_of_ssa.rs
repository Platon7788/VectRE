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
        cx.check_placement();
        return cx.finish();
    }
    cx.dce();
    cx.coalesce(limits.interference_work);
    cx.drop_class_copies();
    cx.dce();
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

    fn is_sp_fp(&self, v: &Var) -> bool {
        matches!(v.origin, VarOrigin::LiveOut { slot } if slot == self.abi.sp.offset || slot == self.abi.fp.offset)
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

    // ── Перевод φ и возврата в копии ────────────────────────────────────────

    fn lower(&mut self, ret: Option<Varnode>, limits: OutOfSsaLimits) {
        let high = self.high;
        // φ, которые переводим: слот не SP/FP и блок известен.
        let mut phis: Vec<(VarId, u32, u64)> = Vec::new();
        let mut phi_known: FxHashSet<VarId> = FxHashSet::default();
        for &(v, b) in &high.phi_blocks {
            let Some(&bi) = self.idx.get(&b) else { continue };
            if !high.phi.get(v.index()).copied().unwrap_or(false) {
                continue;
            }
            let Some(slot) = self.slot_of(v) else { continue };
            if !phi_known.insert(v) {
                continue;
            }
            phis.push((v, bi as u32, slot));
        }
        for (i, v) in high.vars.iter().enumerate() {
            let id = VarId(i as u32);
            if high.phi.get(i).copied().unwrap_or(false)
                && !phi_known.contains(&id)
                && !self.is_sp_fp(v)
            {
                self.fixed[i] = true;
            }
        }

        let mut entry_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut prop_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut edge_copies: Vec<Vec<(VarId, VarId)>> = vec![Vec::new(); self.nb + 1];
        let mut after: FxHashMap<(u32, u32), Vec<(VarId, VarId)>> = FxHashMap::default();

        // φ по аргументам SSA: копии на входящих рёбрах (конец листа
        // предшественника, перед переходом), `P = M` на входе блока φ.
        let by_phi = by_phi(high);
        let mut slot_phis: Vec<(VarId, u32, u64)> = Vec::new();
        for &(v, b, slot) in &phis {
            let Some(plan) = self.edge_plan(v, b as usize, &by_phi) else {
                slot_phis.push((v, b, slot));
                continue;
            };
            let v_var = &self.vars[v.index()];
            let m = self.new_var(format!("{}_in", v_var.name), v_var.hint);
            for (site, a) in plan {
                let src = match self.machine_input(a) {
                    // Вход φ по этому ребру — регистр, испорченный вызовом:
                    // у C значения нет, `m = ⊥`.
                    Some((a_slot, clobber)) => self.new_poison(m, a_slot, v, clobber, true),
                    None => a,
                };
                edge_copies[site].push((m, src));
            }
            entry_copies[b as usize].push((v, m));
            self.lowered_phi.insert(v);
            self.stats.phis += 1;
            self.stats.by_edges += 1;
        }

        // Значение `return` — значение регистра возврата на выходе блока по
        // SSA; без него (или если это регистр без значения) — модель слота.
        let mut ret_by: ImageHashMap<(BlockId, u64), VarId> = ImageHashMap::default();
        for &(b, s, x) in &high.ret_values {
            if x.index() < high.vars.len() {
                ret_by.insert((b, s), x);
            }
        }
        let mut slot_returns: Vec<usize> = Vec::new();
        if let Some(r) = ret {
            for (bi, blk) in high.blocks.iter().enumerate() {
                if !blk.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })) {
                    continue;
                }
                match ret_by.get(&(blk.id, r.offset)) {
                    Some(&x) if self.machine_input(x).is_none() && self.value_var(x) => {
                        self.returns.insert(blk.id, x);
                    }
                    _ => slot_returns.push(bi),
                }
            }
        }

        // Остальное — модель «последняя запись слота» (High без связи с SSA:
        // деобфускатор, ручной High; φ, чей аргумент не переменная).
        let mut slots: Vec<u64> = slot_phis.iter().map(|p| p.2).collect();
        if let Some(r) = ret.filter(|_| !slot_returns.is_empty()) {
            slots.push(r.offset);
        }
        slots.sort_unstable();
        slots.dedup();
        let mut phi_at: ImageHashMap<(u32, u64), Vec<VarId>> = ImageHashMap::default();
        for &(v, b, s) in &phis {
            phi_at.entry((b, s)).or_default().push(v);
        }
        // Сливающие чтения.
        let mut uses: Vec<(MergeUse, u64, Vec<Def>)> = Vec::new();
        match ReachingDefs::compute(self, &slots, &phi_at, limits.reaching_defs) {
            Some(rd) => {
                for &(v, b, s) in &slot_phis {
                    let defs = rd.at_entry(self, b as usize, s);
                    uses.push((MergeUse::Phi { var: v, block: b }, s, defs));
                }
                if let Some(r) = ret {
                    for &bi in &slot_returns {
                        let defs = rd.at_exit(bi, r.offset);
                        uses.push((MergeUse::Return { block: bi as u32 }, r.offset, defs));
                    }
                }
            }
            None => {
                // Достигающих определений больше предела: φ модели слота
                // остаются φ (без копий, вне слияния — их чтение `check`
                // назовёт), возврат печатается выражением региона.
                for &(v, _, _) in &slot_phis {
                    self.fixed[v.index()] = true;
                }
                self.stats.slot_model_skipped = true;
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: self.func_addr,
                    message: format!(
                        "выход из SSA: достигающих определений слотов больше {}: φ ({}) и \
                         возвраты ({}) по модели «последняя запись слота» не переведены",
                        limits.reaching_defs,
                        slot_phis.len(),
                        slot_returns.len()
                    ),
                });
            }
        }
        // Сливающие чтения одного слота с одним и тем же множеством
        // достигающих определений делят `M`: копии стоят в тех же точках из
        // тех же источников, значит значение `M` одно и то же в любой точке.
        // (Иначе две такие `M` интерферировали бы формально, при равных
        // значениях: φ цикла и φ выхода из него.)
        let mut shared: ImageHashMap<(u64, u16, Vec<Def>), VarId> = ImageHashMap::default();
        for (u, slot, mut defs) in uses {
            let (name, hint) = match u {
                MergeUse::Phi { var, .. } => {
                    let v = &self.vars[var.index()];
                    (format!("{}_in", v.name), v.hint)
                }
                MergeUse::Return { .. } => {
                    ("ret".to_owned(), TypeHint::Unknown { size: ret.map_or(8, |r| r.size) })
                }
            };
            defs.sort_unstable_by_key(def_key);
            if let MergeUse::Return { block } = u {
                // Регистр возврата не пишется ни на одном пути: функция
                // значения не вычисляет (сигнатура завысила возврат, DQ-10) —
                // `return;`, а не чтение неопределённой переменной.
                if defs.iter().all(|d| matches!(d, Def::Undef)) {
                    self.void_returns.insert(self.high.blocks[block as usize].id);
                    continue;
                }
            }
            let key = (slot, hint_size(hint), defs.clone());
            if let Some(&m) = shared.get(&key) {
                match u {
                    MergeUse::Phi { var, block } => {
                        entry_copies[block as usize].push((var, m));
                        self.lowered_phi.insert(var);
                        self.stats.phis += 1;
                    }
                    MergeUse::Return { block } => {
                        self.returns.insert(self.high.blocks[block as usize].id, m);
                    }
                }
                continue;
            }
            let m = self.new_var(name, hint);
            shared.insert(key, m);
            let who = match u {
                MergeUse::Phi { var, .. } => var,
                MergeUse::Return { .. } => m,
            };
            for d in defs {
                match d {
                    Def::Entry(v) => prop_copies[self.nb].push((m, v)),
                    Def::Stmt { block, stmt, var } => {
                        after.entry((block, stmt)).or_default().push((m, var));
                    }
                    Def::Phi { block, var } => prop_copies[block as usize].push((m, var)),
                    // Вход не определён (слот не писали с начала функции и
                    // переменной входа нет) или испорчен вызовом: копия
                    // `m = ⊥`. `check` проверит, доходит ли она до чтения C.
                    // Возврат, не писанный с начала функции, — не ошибка: C
                    // вернёт то, что оставил вызывающий, как и машина.
                    Def::Undef => {
                        let report = matches!(u, MergeUse::Phi { .. });
                        let bot = self.new_poison(m, slot, who, false, report);
                        prop_copies[self.nb].push((m, bot));
                    }
                    Def::Clobber { block, stmt } => {
                        let bot = self.new_poison(m, slot, who, true, true);
                        after.entry((block, stmt)).or_default().push((m, bot));
                    }
                }
            }
            match u {
                MergeUse::Phi { var, block } => {
                    entry_copies[block as usize].push((var, m));
                    self.lowered_phi.insert(var);
                    self.stats.phis += 1;
                }
                MergeUse::Return { block } => {
                    self.returns.insert(self.high.blocks[block as usize].id, m);
                }
            }
        }
        self.stats.copies_inserted = entry_copies
            .iter()
            .chain(&prop_copies)
            .chain(&edge_copies)
            .map(Vec::len)
            .sum::<usize>()
            + after.values().map(Vec::len).sum::<usize>()
            - self.poison.len();

        // Код блоков: копии φ на входе, копии модели слота, операторы (за
        // определением — копии модели слота), копии рёбер перед переходом.
        self.code = Vec::with_capacity(self.nb + 1);
        for bi in 0..self.nb {
            let mut code = Vec::new();
            for &(d, s) in &entry_copies[bi] {
                code.push(Ins::Copy { dst: d, src: s });
            }
            for &(d, s) in &prop_copies[bi] {
                code.push(Ins::Copy { dst: d, src: s });
            }
            let stmts = &high.blocks[bi].stmts;
            let term = terminator_start(stmts);
            for si in 0..stmts.len() {
                if si == term {
                    for &(d, s) in &edge_copies[bi] {
                        code.push(Ins::Copy { dst: d, src: s });
                    }
                }
                if is_self_assign(high, &stmts[si]) {
                    self.dead_stmt.insert((bi as u32, si as u32));
                    continue;
                }
                code.push(Ins::Stmt(si as u32));
                if let Some(list) = after.get(&(bi as u32, si as u32)) {
                    for &(d, s) in list {
                        code.push(Ins::Copy { dst: d, src: s });
                    }
                }
            }
            if term == stmts.len() {
                for &(d, s) in &edge_copies[bi] {
                    code.push(Ins::Copy { dst: d, src: s });
                }
            }
            self.code.push(code);
        }
        let mut pro = Vec::new();
        for &(d, s) in prop_copies[self.nb].iter().chain(&edge_copies[self.nb]) {
            pro.push(Ins::Copy { dst: d, src: s });
        }
        self.code.push(pro);
    }

    // ── Живость ─────────────────────────────────────────────────────────────

    fn ins_def(&self, b: usize, ins: Ins) -> Option<VarId> {
        match ins {
            Ins::Copy { dst, .. } => Some(dst),
            Ins::Stmt(si) => stmt_def(self.high, &self.high.blocks[b].stmts[si as usize]),
        }
    }

    fn ins_uses(&self, b: usize, ins: Ins, out: &mut Vec<VarId>) {
        match ins {
            Ins::Copy { src, .. } => out.push(src),
            Ins::Stmt(si) => {
                out.extend_from_slice(&self.uses[b][si as usize]);
                if let Stmt::Return { .. } = self.high.blocks[b].stmts[si as usize]
                    && let Some(&m) = self.returns.get(&self.high.blocks[b].id)
                {
                    out.push(m);
                }
            }
        }
    }

    fn find(&mut self, v: VarId) -> VarId {
        let mut x = v.0;
        while self.parent[x as usize] != x {
            let p = self.parent[x as usize];
            self.parent[x as usize] = self.parent[p as usize];
            x = self.parent[x as usize];
        }
        VarId(x)
    }

    fn find_ro(&self, v: VarId) -> VarId {
        let mut x = v.0;
        // Аналитические переменные `check` (⊥) — вне классов.
        if x as usize >= self.parent.len() {
            return v;
        }
        while self.parent[x as usize] != x {
            x = self.parent[x as usize];
        }
        VarId(x)
    }

    /// Живость на входе/выходе блоков по классам (корням) переменных.
    fn liveness(&self) -> (Vec<BitSet>, Vec<BitSet>) {
        self.liveness_by(|b, _, ins, out| self.ins_uses(b, ins, out))
    }

    /// Сильная живость по чтениям напечатанного C ([`Self::printed_uses_all`]):
    /// чистая копия/присваивание читает источник, только если её назначение
    /// само живо («faint variables»). Ответ — живость на входе блоков и
    /// чтения, которые C действительно делает: (переменная, аргумент вызова).
    fn strong_printed_liveness(
        &self,
        code: &[Vec<Ins>],
        printed: &[Vec<Vec<(VarId, bool)>>],
        n: usize,
    ) -> (Vec<BitSet>, Vec<(VarId, bool)>) {
        let nblk = self.nb + 1;
        let mut live_in = vec![BitSet::new(n); nblk];
        let order = self.postorder();
        let pure: Vec<Vec<bool>> = (0..nblk)
            .map(|b| code[b].iter().map(|&ins| self.removable_kind(b, ins)).collect())
            .collect();
        let scan = |b: usize, live_in: &[BitSet], reads: Option<&mut Vec<(VarId, bool)>>| {
            let mut live = BitSet::new(n);
            for &s in &self.succ[b] {
                live.union_with(&live_in[s]);
            }
            let mut reads = reads;
            for (k, &ins) in code[b].iter().enumerate().rev() {
                let def = self.ins_def(b, ins).map(|d| self.find_ro(d).index());
                let needed = !pure[b][k] || def.is_none_or(|d| live.contains(d));
                if let Some(d) = def {
                    live.remove(d);
                }
                if !needed {
                    continue;
                }
                for &(u, arg) in &printed[b][k] {
                    live.insert(self.find_ro(u).index());
                    if let Some(r) = reads.as_deref_mut() {
                        r.push((u, arg));
                    }
                }
            }
            live
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let inn = scan(b, &live_in, None);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
            }
        }
        let mut reads = Vec::new();
        for b in 0..nblk {
            let _ = scan(b, &live_in, Some(&mut reads));
        }
        (live_in, reads)
    }

    /// Чистая копия или присваивание (без памяти и интринсиков) — её можно
    /// не исполнять, если назначение мертво.
    fn removable_kind(&self, b: usize, ins: Ins) -> bool {
        match ins {
            Ins::Copy { .. } => true,
            Ins::Stmt(si) => matches!(
                &self.high.blocks[b].stmts[si as usize],
                Stmt::Assign { src, .. } if expr_pure(self.high, *src)
            ),
        }
    }

    /// Что читает напечатанный C в каждой инструкции: (переменная, это
    /// аргумент вызова). Правила печати: присваивания SP/FP не печатаются;
    /// адрес слота кадра печатается именем слота; `piece` — младшая
    /// половина; на 32 битах `subpiece` старше слова — только произведение
    /// (`__vect_umulh`) и знаковое расширение.
    fn printed_uses_all(&self) -> Vec<Vec<Vec<(VarId, bool)>>> {
        let bits32 = self.abi.bits == 32;
        let mut out = Vec::with_capacity(self.nb + 1);
        for b in 0..=self.nb {
            let mut per = Vec::with_capacity(self.code[b].len());
            for &ins in &self.code[b] {
                let mut u: Vec<(VarId, bool)> = Vec::new();
                match ins {
                    Ins::Copy { dst, src } => {
                        if !self.is_sp_fp(&self.vars[dst.index()]) {
                            u.push((src, false));
                        }
                    }
                    Ins::Stmt(si) => {
                        let s = &self.high.blocks[b].stmts[si as usize];
                        let add = |e: ExprId, arg: bool, u: &mut Vec<(VarId, bool)>| {
                            for v in printed_vars(self.high, e, bits32, &self.mulh) {
                                u.push((v, arg));
                            }
                        };
                        match s {
                            Stmt::Assign { dst, src, .. } => {
                                let sp = self.is_sp_fp(&self.vars[dst.index()])
                                    || expr_sp_fp(self, *src);
                                if !sp && !is_self_assign(self.high, s) {
                                    add(*src, false, &mut u);
                                }
                            }
                            Stmt::Store { addr, val, class, .. } => {
                                if !expr_sp_fp(self, *val) {
                                    if !matches!(class, crate::high::AliasClass::Frame { .. }) {
                                        add(*addr, false, &mut u);
                                    }
                                    add(*val, false, &mut u);
                                }
                            }
                            Stmt::Call { target, args, .. } => {
                                if let CallTarget::Indirect(e) = target {
                                    add(*e, false, &mut u);
                                }
                                for &a in args {
                                    add(a, true, &mut u);
                                }
                            }
                            Stmt::Branch { cond: Some(c), .. } => add(*c, false, &mut u),
                            Stmt::Return { .. } => {
                                if let Some(&m) = self.returns.get(&self.high.blocks[b].id) {
                                    u.push((m, false));
                                }
                            }
                            // `goto *(target)` читает цель; в блоке таблицы
                            // `switch` её не печатают — чтение лишь держит
                            // определения живыми.
                            Stmt::JumpInd { target, .. } => add(*target, false, &mut u),
                            Stmt::Branch { cond: None, .. } => {}
                        }
                    }
                }
                per.push(u);
            }
            out.push(per);
        }
        out
    }

    fn liveness_by(
        &self,
        uses: impl Fn(usize, usize, Ins, &mut Vec<VarId>),
    ) -> (Vec<BitSet>, Vec<BitSet>) {
        let n = self.vars.len();
        let nblk = self.nb + 1;
        let mut gen_ = vec![BitSet::new(n); nblk];
        let mut kill = vec![BitSet::new(n); nblk];
        let mut buf = Vec::new();
        for b in 0..nblk {
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                if let Some(d) = self.ins_def(b, ins) {
                    let d = self.find_ro(d);
                    kill[b].insert(d.index());
                    gen_[b].remove(d.index());
                }
                buf.clear();
                uses(b, k, ins, &mut buf);
                for &u in &buf {
                    gen_[b].insert(self.find_ro(u).index());
                }
            }
        }
        let mut live_in = gen_.clone();
        let mut live_out = vec![BitSet::new(n); nblk];
        let order = self.postorder();
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let mut out = BitSet::new(n);
                for &s in &self.succ[b] {
                    out.union_with(&live_in[s]);
                }
                let mut inn = out.clone();
                inn.subtract(&kill[b]);
                inn.union_with(&gen_[b]);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
                live_out[b] = out;
            }
        }
        (live_in, live_out)
    }

    /// Блоки в обратном порядке обхода в глубину от пролога (для живости —
    /// сначала преемники); недостижимые — в конце.
    fn postorder(&self) -> Vec<usize> {
        let nblk = self.nb + 1;
        let mut seen = vec![false; nblk];
        let mut out = Vec::with_capacity(nblk);
        let mut stack: Vec<(usize, usize)> = vec![(self.nb, 0)];
        seen[self.nb] = true;
        while let Some(&mut (b, ref mut i)) = stack.last_mut() {
            if *i < self.succ[b].len() {
                let s = self.succ[b][*i];
                *i += 1;
                if !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                out.push(b);
                stack.pop();
            }
        }
        for (b, s) in seen.iter().enumerate() {
            if !s {
                out.push(b);
            }
        }
        out
    }

    // ── Удаление мёртвых присваиваний ───────────────────────────────────────

    fn removable(&self, b: usize, ins: Ins) -> Option<VarId> {
        match ins {
            Ins::Copy { dst, .. } => Some(dst),
            Ins::Stmt(si) => match &self.high.blocks[b].stmts[si as usize] {
                Stmt::Assign { dst, src, .. } if expr_pure(self.high, *src) => Some(*dst),
                _ => None,
            },
        }
        .filter(|d| !self.fixed[d.index()])
    }

    /// Удаление мёртвых чистых присваиваний по **сильной** живости (faint
    /// variables): чистая инструкция читает свои операнды, только если её
    /// назначение живо. Неподвижная точка этой живости — ровно то, что дало бы
    /// повторение «убрать мёртвое, пересчитать живость» до конца, но за один
    /// анализ, а не за раунд на каждое звено цепочки мёртвых копий
    /// (`luaV_execute`: 16 раундов живости → один).
    fn dce(&mut self) {
        let n = self.vars.len();
        let nblk = self.nb + 1;
        let removable: Vec<Vec<bool>> = (0..nblk)
            .map(|b| self.code[b].iter().map(|&ins| self.removable(b, ins).is_some()).collect())
            .collect();
        // Обход блока назад от живости на выходе: живость на входе и, если
        // нужно, какие инструкции оставить.
        let scan = |b: usize, live_in: &[BitSet], keep: Option<&mut Vec<bool>>| {
            let mut live = BitSet::new(n);
            for &s in &self.succ[b] {
                live.union_with(&live_in[s]);
            }
            let mut keep = keep;
            let mut buf = Vec::new();
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                let def = self.ins_def(b, ins).map(|d| self.find_ro(d).index());
                if removable[b][k] && def.is_some_and(|d| !live.contains(d)) {
                    if let Some(kp) = keep.as_deref_mut() {
                        kp[k] = false;
                    }
                    continue;
                }
                if let Some(d) = def {
                    live.remove(d);
                }
                buf.clear();
                self.ins_uses(b, ins, &mut buf);
                for &u in &buf {
                    live.insert(self.find_ro(u).index());
                }
            }
            live
        };
        let order = self.postorder();
        let mut live_in = vec![BitSet::new(n); nblk];
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order {
                let inn = scan(b, &live_in, None);
                if inn != live_in[b] {
                    live_in[b] = inn;
                    changed = true;
                }
            }
        }
        let keeps: Vec<Vec<bool>> = (0..nblk)
            .map(|b| {
                let mut keep: Vec<bool> = vec![true; self.code[b].len()];
                let _ = scan(b, &live_in, Some(&mut keep));
                keep
            })
            .collect();
        let mut removed = 0usize;
        let mut marks = 0usize;
        for (b, keep) in keeps.into_iter().enumerate() {
            let code = std::mem::take(&mut self.code[b]);
            let mut kept = Vec::with_capacity(code.len());
            for (k, ins) in code.into_iter().enumerate() {
                if keep[k] {
                    kept.push(ins);
                    continue;
                }
                match ins {
                    Ins::Stmt(si) => {
                        self.dead_stmt.insert((b as u32, si));
                    }
                    // Отметка `m = ⊥` — не присваивание C, не в счёт.
                    Ins::Copy { src, .. } if self.is_bot(src) => marks += 1,
                    Ins::Copy { .. } => {}
                }
                removed += 1;
            }
            self.code[b] = kept;
        }
        self.stats.dead_removed += removed - marks;
    }

    // ── Слияние ─────────────────────────────────────────────────────────────

    /// Копия `dst = src` между переменными: вставленная или `Assign` High,
    /// чей источник — ровно переменная.
    fn as_copy(&self, b: usize, ins: Ins) -> Option<(VarId, VarId)> {
        match ins {
            Ins::Copy { dst, src } => Some((dst, src)),
            Ins::Stmt(si) => match &self.high.blocks[b].stmts[si as usize] {
                Stmt::Assign { dst, src, .. } => match self.high.expr(*src) {
                    ExprKind::Var(v) => Some((*dst, *v)),
                    _ => None,
                },
                _ => None,
            },
        }
    }

    fn coalesce(&mut self, work_limit: u64) {
        let n = self.vars.len();
        // Кандидаты — копии, оставшиеся в коде после удаления мёртвых:
        // сначала вставленные выходом из SSA, потом копии самого High.
        // Удалённая копия не связывает переменные (иначе мёртвая φ склеила бы
        // параметр с посторонним временным через свою `M`).
        let mut copies: Vec<(VarId, VarId)> = Vec::new();
        let mut high_copies: Vec<(VarId, VarId)> = Vec::new();
        let mut seen: FxHashSet<(VarId, VarId)> = FxHashSet::default();
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                let Some(c) = self.as_copy(b, ins) else { continue };
                if !seen.insert(c) {
                    continue;
                }
                match ins {
                    Ins::Copy { .. } => copies.push(c),
                    Ins::Stmt(_) => high_copies.push(c),
                }
            }
        }
        copies.extend(high_copies);
        let mergeable = |cx: &Self, v: VarId| !cx.fixed[v.index()];
        copies.retain(|&(d, s)| {
            d != s
                && mergeable(self, d)
                && mergeable(self, s)
                && var_size(&self.vars[d.index()]) == var_size(&self.vars[s.index()])
        });
        if copies.is_empty() {
            return;
        }
        let mut related = BitSet::new(n);
        for &(d, s) in &copies {
            related.insert(d.index());
            related.insert(s.index());
        }

        let values = self.values();
        let Some(adj) = self.interference(&related, &values, work_limit) else {
            // Прежде пропуск был молчаливым: текст верен, но не упрощён, и
            // об этом обязана сказать диагностика, как у остальных пределов.
            self.stats.coalescing_skipped = true;
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!(
                    "выход из SSA: работа графа интерференции больше {work_limit}: слияние                      копий не сделано ({} кандидатов), копии остаются как вставлены",
                    copies.len()
                ),
            });
            return;
        };
        let mut adj: Vec<FxHashSet<u32>> = adj;
        let mut has_param: Vec<bool> = self.param.clone();
        for (d, s) in copies {
            let a = self.find(d);
            let b = self.find(s);
            if a == b {
                continue;
            }
            if has_param[a.index()] && has_param[b.index()] {
                continue;
            }
            let (small, big) =
                if adj[a.index()].len() <= adj[b.index()].len() { (a, b) } else { (b, a) };
            let interferes = adj[small.index()].iter().any(|&x| self.find(VarId(x)) == big);
            if interferes {
                continue;
            }
            // Корень — `big`; соседи `small` переходят к нему.
            self.parent[small.index()] = big.0;
            let moved = std::mem::take(&mut adj[small.index()]);
            adj[big.index()].extend(moved);
            has_param[big.index()] |= has_param[small.index()];
        }
        // Корень выбран по числу соседей, не по высоте дерева: цепочка копий
        // `v0 = v1; v1 = v2; …` даёт дерево глубиной в длину цепочки, и
        // `find_ro` дальше (живость, проверка) шёл бы по ней на каждой
        // инструкции. Классы те же — только прямые ссылки на корень.
        let roots: Vec<u32> =
            (0..self.parent.len()).map(|i| self.find(VarId(i as u32)).0).collect();
        self.parent = roots;
    }

    /// Значение переменной для ценностной интерференции: единственное
    /// определение — копия переменной с единственным определением — значит
    /// то же значение, что источник.
    fn values(&self) -> Vec<u32> {
        let n = self.vars.len();
        let mut ndefs = vec![0u32; n];
        let mut copy_of: Vec<Option<VarId>> = vec![None; n];
        for (i, p) in self.param.iter().enumerate() {
            if *p {
                ndefs[i] += 1;
            }
        }
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                if let Some(d) = self.ins_def(b, ins) {
                    ndefs[d.index()] += 1;
                    copy_of[d.index()] = self.as_copy(b, ins).map(|(_, s)| s);
                }
            }
        }
        let mut val: Vec<u32> = (0..n as u32).collect();
        for i in 0..n {
            let mut x = i;
            let mut steps = 0;
            while ndefs[x] == 1
                && let Some(s) = copy_of[x]
                && ndefs[s.index()] == 1
                && steps < 64
            {
                x = s.index();
                steps += 1;
            }
            val[i] = x as u32;
        }
        val
    }

    /// Копии блока `b`, у чьего назначения в точке определения есть живые
    /// «двойники»: переменные, скопированные из того же источника раньше в
    /// этом же блоке, причём ни источник, ни двойник с тех пор не
    /// переопределены. В точке определения они держат то же значение, что
    /// и назначение, — не интерференция (Boissinot et al. 2009: пересечение
    /// **и** разные значения). Нужна копиям двух φ из одного
    /// предшественника (`M_loop = x; M_exit = x` в конце защёлки цикла):
    /// простая ценностная проверка ниже видит только переменные с одним
    /// определением. Ответ — [`Twins`]: вопрос «двойник ли `y` у
    /// инструкции `k`» без списков на каждую инструкцию.
    fn same_value_twins(&self, b: usize) -> Twins {
        Twins::build(self.code[b].iter().enumerate().filter_map(|(k, &ins)| {
            let d = self.ins_def(b, ins)?;
            Some((k, d, self.as_copy(b, ins).map(|(_, s)| s)))
        }))
    }

    /// Рёбра интерференции между связанными копиями переменными. `None` —
    /// предел работы.
    fn interference(
        &self,
        related: &BitSet,
        values: &[u32],
        work_limit: u64,
    ) -> Option<Vec<FxHashSet<u32>>> {
        let n = self.vars.len();
        let (_, live_out) = self.liveness();
        let mut adj: Vec<FxHashSet<u32>> = vec![FxHashSet::default(); n];
        let mut work: u64 = 0;
        let mut buf = Vec::new();
        let add_def = |adj: &mut Vec<FxHashSet<u32>>,
                       live: &BitSet,
                       d: VarId,
                       except: Option<VarId>,
                       twins: Option<(&Twins, usize)>,
                       work: &mut u64|
         -> bool {
            if !related.contains(d.index()) {
                return true;
            }
            for y in live.iter_and(related) {
                *work += 1;
                if y == d.index() || Some(y) == except.map(|e| e.index()) {
                    continue;
                }
                if values[y] == values[d.index()]
                    || twins.is_some_and(|(t, k)| t.is_twin(k, VarId(y as u32)))
                {
                    continue;
                }
                adj[d.index()].insert(y as u32);
                adj[y].insert(d.0);
            }
            *work < work_limit
        };
        for b in 0..=self.nb {
            let mut live = live_out[b].clone();
            let twins = self.same_value_twins(b);
            for (k, &ins) in self.code[b].iter().enumerate().rev() {
                if let Some(d) = self.ins_def(b, ins) {
                    let except = self.as_copy(b, ins).map(|(_, s)| s);
                    if !add_def(&mut adj, &live, d, except, Some((&twins, k)), &mut work) {
                        return None;
                    }
                    live.remove(d.index());
                }
                buf.clear();
                self.ins_uses(b, ins, &mut buf);
                for &u in &buf {
                    live.insert(u.index());
                }
            }
            if b == self.nb {
                // Параметры определены в начале функции.
                for (i, p) in self.param.iter().enumerate() {
                    if *p && !add_def(&mut adj, &live, VarId(i as u32), None, None, &mut work) {
                        return None;
                    }
                }
            }
        }
        Some(adj)
    }

    /// Копии внутри одного класса — не копии: убрать.
    fn drop_class_copies(&mut self) {
        for b in 0..=self.nb {
            let code = std::mem::take(&mut self.code[b]);
            let mut kept = Vec::with_capacity(code.len());
            for ins in code {
                if let Some((d, s)) = self.as_copy(b, ins)
                    && self.find(d) == self.find(s)
                {
                    if let Ins::Stmt(si) = ins {
                        self.dead_stmt.insert((b as u32, si));
                    }
                    continue;
                }
                kept.push(ins);
            }
            self.code[b] = kept;
        }
    }

    // ── Проверка ───────────────────────────────────────────────────────────

    /// Чтения и неопределённость судятся по тому, что читает **напечатанный**
    /// C: старшая половина 32-битного регистра (`piece(subpiece(old, 4),
    /// new)` на x86) в C не попадает, и «испорченный» старый регистр там —
    /// не чтение.
    fn check(&mut self) {
        let n = self.vars.len();
        // У входов без значения в коде стоит копия `m = ⊥` (после вызова или
        // в начале функции). `⊥` прочитан, если копия нужна (сильная
        // живость по чтениям C): тогда устаревшее значение класса `m`
        // доходит до чтения в C.
        let printed = self.printed_uses_all();
        let (live_in, reads) = self.strong_printed_liveness(&self.code, &printed, n);
        // Класс с параметром определён в начале функции.
        let mut class_param = vec![false; n];
        for i in 0..n {
            if self.param[i] {
                class_param[self.find_ro(VarId(i as u32)).index()] = true;
            }
        }
        // Чтения классов напечатанным C: всего и как аргумент вызова.
        let mut read = vec![0u32; n];
        let mut read_as_arg = vec![0u32; n];
        for &(u, arg) in &reads {
            let r = self.find_ro(u).index();
            read[r] += 1;
            read_as_arg[r] += u32::from(arg);
        }
        let ret_vars: FxHashSet<usize> =
            self.returns.values().map(|&m| self.find_ro(m).index()).collect();
        let kind_of = |r: usize| {
            if ret_vars.contains(&r) {
                "значение возврата; функция void или вызываемый вернул значение — сигнатура?"
            } else if read[r] > 0 && read_as_arg[r] == read[r] {
                "аргумент вызова; сигнатура вызываемого шире?"
            } else {
                "значение"
            }
        };

        // Вход испорчен вызовом или не определён: важно, только если C его
        // читает.
        // Имена — упорядоченным множеством: входов без значения бывает
        // много, поиск повтора по списку квадратичен.
        let mut by_class: FxHashMap<(bool, &'static str), BTreeSet<&str>> = FxHashMap::default();
        let mut reported: FxHashSet<usize> = FxHashSet::default();
        for p in &self.poison {
            if read[p.bot.index()] == 0 || !p.report {
                continue;
            }
            let r = self.find_ro(p.m).index();
            let name = self.vars[p.who.index()].name.as_str();
            by_class.entry((p.clobber, kind_of(r))).or_default().insert(name);
            reported.insert(r);
        }
        let mut classes: Vec<((bool, &'static str), Vec<String>)> = by_class
            .into_iter()
            .map(|(k, names)| (k, names.into_iter().take(8).map(str::to_owned).collect()))
            .collect();
        classes.sort();
        for ((clobber, why), names) in classes {
            let what = if clobber {
                "вход — регистр, испорченный вызовом"
            } else {
                "вход не определён с начала функции"
            };
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: self.func_addr,
                message: format!("выход из SSA: {what} ({why}): {}", names.join(", ")),
            });
        }

        // Классы, живые в начале функции, читаются неопределёнными на
        // каком-то пути. Обычно это аргумент вызова, который High взял из
        // сигнатуры вызываемого (регистр на этом пути не писали).
        let mut undefined: FxHashMap<&'static str, Vec<String>> = FxHashMap::default();
        for i in live_in[self.nb].iter() {
            if i >= n
                || self.find_ro(VarId(i as u32)).index() != i
                || class_param[i]
                || reported.contains(&i)
            {
                continue;
            }
            let v = &self.vars[i];
            if self.is_sp_fp(v) || matches!(v.origin, VarOrigin::Frame { .. }) {
                continue;
            }
            let phi = self.high.phi.get(i).copied().unwrap_or(false);
            if self.fixed[i] && !phi && self.machine_input(VarId(i as u32)).is_none() {
                // Начальный вход машины; прямое чтение clobber не исключается.
                continue;
            }
            undefined.entry(kind_of(i)).or_default().push(v.name.clone());
        }
        let mut undefined: Vec<_> = undefined.into_iter().collect();
        undefined.sort();
        for (why, mut names) in undefined {
            names.sort();
            names.truncate(8);
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: self.func_addr,
                message: format!(
                    "выход из SSA: чтение неопределённого значения на каком-то пути ({why}): {}",
                    names.join(", ")
                ),
            });
        }
        self.check_placement();
    }

    /// Копии вне дерева регионов и счёт оставшихся копий — без живости.
    fn check_placement(&mut self) {
        // Копии в блоках, которых нет среди листьев дерева (`m = ⊥` не
        // печатается и не в счёт).
        let mut unplaced = 0usize;
        let mut where_: Option<u64> = None;
        for b in 0..self.nb {
            if self.leaves.contains(&b) || self.opaque.contains(&b) {
                continue;
            }
            let n = self.code[b]
                .iter()
                .filter(|i| matches!(i, Ins::Copy { src, .. } if !self.is_bot(*src)))
                .count();
            if n > 0 {
                unplaced += n;
                where_.get_or_insert(self.high.blocks[b].start);
            }
        }
        self.stats.unplaced = unplaced;
        if unplaced > 0 {
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::OutOfSsa,
                addr: where_.unwrap_or(self.func_addr),
                message: format!("выход из SSA: копии в блоках вне дерева регионов: {unplaced}"),
            });
        }
        let mut copies = 0usize;
        for b in 0..=self.nb {
            for &ins in &self.code[b] {
                if self.as_copy(b, ins).is_some_and(|(_, s)| !self.is_bot(s)) {
                    copies += 1;
                }
            }
        }
        self.stats.copies_left = copies;
    }

    // ── Сборка результата ───────────────────────────────────────────────────

    fn finish_untouched(self) -> OutOfSsa {
        OutOfSsa {
            high: self.high.clone(),
            prologue: Vec::new(),
            returns: FxHashMap::default(),
            call_rets: ImageHashMap::default(),
            void_returns: FxHashSet::default(),
            undef_sites: Vec::new(),
            diagnostics: Vec::new(),
            stats: OutOfSsaStats::default(),
        }
    }

    fn finish(mut self) -> OutOfSsa {
        let n = self.vars.len();
        // Представитель класса: параметр > исходная переменная с меньшим
        // номером > свежая.
        let mut members: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for i in 0..n {
            let r = self.find(VarId(i as u32));
            members.entry(r.0).or_default().push(i as u32);
        }
        let mut rep: Vec<u32> = (0..n as u32).collect();
        for ms in members.values() {
            let best = ms
                .iter()
                .copied()
                .min_by_key(|&m| {
                    let m = m as usize;
                    (!self.param[m], self.fresh[m], m)
                })
                .expect("класс не пуст");
            for &m in ms {
                rep[m as usize] = best;
            }
        }
        let map = |v: VarId| VarId(rep[v.index()]);

        let mut high = self.high.clone();
        high.vars = self.vars.clone();
        high.phi.resize(n, false);
        for &v in &self.lowered_phi {
            high.phi[v.index()] = false;
        }
        for i in 0..n {
            if rep[i] as usize != i {
                high.phi[i] = false;
            }
        }
        // Уникальные имена представителей.
        let mut taken: ImageHashSet<String> = ImageHashSet::default();
        for (i, var) in high.vars.iter().enumerate() {
            if rep[i] as usize != i && !self.fixed[i] {
                continue;
            }
            taken.insert(var.name.clone());
        }
        let mut names: ImageHashMap<String, u32> = ImageHashMap::default();
        for i in 0..n {
            if rep[i] as usize != i {
                continue;
            }
            let name = high.vars[i].name.clone();
            let k = names.entry(name.clone()).or_insert(0);
            *k += 1;
            if *k > 1 && !self.fixed[i] && !self.param[i] {
                let mut j = *k;
                let mut cand = format!("{name}_{j}");
                while taken.contains(&cand) {
                    j += 1;
                    cand = format!("{name}_{j}");
                }
                taken.insert(cand.clone());
                high.vars[i].name = cand;
            }
        }
        // Переменные выражений. В арене бывают узлы, которых не достигает ни
        // один оператор (после `keep_reachable_vars` деобфускатора их номера
        // переменных устарели) — их не трогаем.
        for e in high.exprs.iter_mut() {
            if let ExprKind::Var(v) = e
                && v.index() < n
            {
                *v = map(*v);
            }
        }
        // Операторы и копии. `m = ⊥` в операторы не идёт — только точкой.
        let mut undef_sites = Vec::new();
        for bi in 0..self.nb {
            let old = std::mem::take(&mut high.blocks[bi].stmts);
            let mut out = Vec::with_capacity(old.len());
            let mut last_addr = high.blocks[bi].start;
            for &ins in &self.code[bi] {
                match ins {
                    Ins::Copy { dst, src } if self.is_bot(src) => {
                        let slot = self.poison[self.bot_of[&src]].slot;
                        undef_sites.push(UndefSite {
                            block: Some(high.blocks[bi].id),
                            at: out.len(),
                            var: map(dst),
                            slot,
                        });
                    }
                    Ins::Stmt(si) => {
                        let mut s = old[si as usize].clone();
                        last_addr = stmt_addr(&s).unwrap_or(last_addr);
                        match &mut s {
                            Stmt::Assign { dst, .. } => *dst = map(*dst),
                            Stmt::Call { ret: Some(r), .. } => *r = map(*r),
                            _ => {}
                        }
                        out.push(s);
                    }
                    Ins::Copy { dst, src } => {
                        let e = high.intern(ExprKind::Var(map(src)));
                        out.push(Stmt::Assign { dst: map(dst), src: e, addr: last_addr });
                    }
                }
            }
            high.blocks[bi].stmts = out;
        }
        let mut prologue = Vec::new();
        for &ins in &self.code[self.nb] {
            if let Ins::Copy { dst, src } = ins {
                if self.is_bot(src) {
                    let slot = self.poison[self.bot_of[&src]].slot;
                    undef_sites.push(UndefSite {
                        block: None,
                        at: prologue.len(),
                        var: map(dst),
                        slot,
                    });
                    continue;
                }
                let e = high.intern(ExprKind::Var(map(src)));
                prologue.push(Stmt::Assign { dst: map(dst), src: e, addr: self.func_addr });
            }
        }
        high.phi_blocks.retain(|(v, _)| high.phi.get(v.index()).copied().unwrap_or(false));
        let returns = self.returns.iter().map(|(&b, &m)| (b, map(m))).collect();
        let mut call_rets = ImageHashMap::default();
        for b in &self.high.blocks {
            for s in &b.stmts {
                if let Stmt::Call { ret: Some(r), addr, .. } = s
                    && let Some(v) = self.high.vars.get(r.index())
                    && let VarOrigin::LiveOut { slot } = v.origin
                {
                    call_rets.insert(*addr, (slot, var_size(v)));
                }
            }
        }
        OutOfSsa {
            high,
            prologue,
            returns,
            call_rets,
            void_returns: self.void_returns,
            undef_sites,
            diagnostics: self.diagnostics,
            stats: self.stats,
        }
    }
}

// ── Достигающие определения по слотам ──────────────────────────────────────

struct ReachingDefs {
    /// По слоту: определения на выходе каждого блока (и пролога).
    out: ImageHashMap<u64, Vec<Vec<Def>>>,
}

impl ReachingDefs {
    /// `None` — записей «блок → определение» больше `limit` (по всем
    /// слотам): у каждого прозрачного блока после слияния многих
    /// определений — все они, и память растёт как блоки × определения.
    fn compute(
        cx: &Cx<'_>,
        slots: &[u64],
        phi_at: &ImageHashMap<(u32, u64), Vec<VarId>>,
        limit: usize,
    ) -> Option<Self> {
        let volatile: ImageHashSet<u64> =
            clobber::volatile_slots(cx.abi.bits).iter().map(|v| v.offset).collect();
        let mut entry_var: ImageHashMap<u64, VarId> = ImageHashMap::default();
        for &(v, slot) in &cx.high.entry_values {
            entry_var.entry(slot).or_insert(v);
        }
        for (i, var) in cx.high.vars.iter().enumerate() {
            if let VarOrigin::Param { index } = var.origin
                && let Some(slot) = cx.param_slot(index, var_size(var))
            {
                entry_var.insert(slot, VarId(i as u32));
            }
        }
        let order = {
            let mut o = cx.postorder();
            o.reverse();
            o
        };
        let mut out = ImageHashMap::default();
        let mut total = 0usize;
        let mut seen: FxHashSet<Def> = FxHashSet::default();
        for &slot in slots {
            // Последнее определение в блоке (или None — прозрачен).
            let mut last: Vec<Option<Def>> = vec![None; cx.nb + 1];
            for (bi, b) in cx.high.blocks.iter().enumerate() {
                if let Some(ps) = phi_at.get(&(bi as u32, slot)) {
                    last[bi] = Some(Def::Phi { block: bi as u32, var: ps[0] });
                }
                for (si, s) in b.stmts.iter().enumerate() {
                    if matches!(s, Stmt::Call { .. }) && volatile.contains(&slot) {
                        last[bi] = Some(Def::Clobber { block: bi as u32, stmt: si as u32 });
                    }
                    if is_self_assign(cx.high, s) {
                        continue;
                    }
                    if let Some(v) = stmt_def(cx.high, s)
                        && cx.slot_of_def(v) == Some(slot)
                    {
                        last[bi] = Some(Def::Stmt { block: bi as u32, stmt: si as u32, var: v });
                    }
                }
            }
            last[cx.nb] = Some(entry_var.get(&slot).map_or(Def::Undef, |&v| Def::Entry(v)));
            let mut outs: Vec<Vec<Def>> = vec![Vec::new(); cx.nb + 1];
            let mut changed = true;
            while changed {
                changed = false;
                for &b in &order {
                    let new = match last[b] {
                        Some(d) => vec![d],
                        None => union_of_preds(&cx.pred[b], &outs, &mut seen),
                    };
                    if new != outs[b] {
                        total = total - outs[b].len() + new.len();
                        if total > limit {
                            return None;
                        }
                        outs[b] = new;
                        changed = true;
                    }
                }
            }
            out.insert(slot, outs);
        }
        Some(ReachingDefs { out })
    }

    fn at_entry(&self, cx: &Cx<'_>, b: usize, slot: u64) -> Vec<Def> {
        let Some(outs) = self.out.get(&slot) else { return Vec::new() };
        union_of_preds(&cx.pred[b], outs, &mut FxHashSet::default())
    }

    fn at_exit(&self, b: usize, slot: u64) -> Vec<Def> {
        self.out.get(&slot).map(|o| o[b].clone()).unwrap_or_default()
    }
}

/// Объединение определений на выходе предшественников в порядке первого
/// появления (как прежний поиск повтора по списку, но без квадрата).
fn union_of_preds(preds: &[usize], outs: &[Vec<Def>], seen: &mut FxHashSet<Def>) -> Vec<Def> {
    seen.clear();
    let mut acc: Vec<Def> = Vec::new();
    for &p in preds {
        for d in &outs[p] {
            if seen.insert(*d) {
                acc.push(*d);
            }
        }
    }
    acc
}

impl Cx<'_> {
    /// Слот, который пишет определение переменной `v` (только `LiveOut`).
    fn slot_of_def(&self, v: VarId) -> Option<u64> {
        let var = self.vars.get(v.index())?;
        match var.origin {
            VarOrigin::LiveOut { slot } if !self.is_sp_fp(var) => Some(slot),
            _ => None,
        }
    }
}

// ── Модель C для оракула ───────────────────────────────────────────────────

/// Исполнимая модель напечатанного C для `eval_structure`: переменные с
/// присваиваниями — локальные C (`Scratch`, без записи в регистры), SP/FP —
/// как были, пролог — в начале блока входа, значение возврата пишется в
/// регистр возврата перед каждым `Return`. `None` — пролог некуда поставить
/// (у блока входа есть предшественники).
pub fn c_semantics(o: &OutOfSsa, abi: &Abi, ret: Option<Varnode>) -> Option<HighFunc> {
    let mut h = o.high.clone();
    let n = h.vars.len();
    let mut prologue = o.prologue.clone();
    // Точки `m = ⊥`: у машины здесь в `m` — регистр (испорченный вызовом
    // или не писанный с начала функции). Источник — переменная регистра без
    // присваиваний: `eval_*` снимает её на входе и перечитывает после
    // каждого вызова, т. е. это ровно значение регистра в этой точке.
    // Напечатанный C здесь хранит устаревшее — прочитанное названо
    // диагностикой. Вставка — до прочих правок (позиции по `o.high`).
    let mut regs: ImageHashMap<(u64, u16), VarId> = ImageHashMap::default();
    // Номер блока по id (первый, как у поиска по списку): блоки ниже не
    // добавляются и не переставляются.
    let mut block_at: FxHashMap<BlockId, usize> = FxHashMap::default();
    for (i, b) in h.blocks.iter().enumerate() {
        block_at.entry(b.id).or_insert(i);
    }
    let mut sites = o.undef_sites.clone();
    sites.sort_by_key(|s| std::cmp::Reverse(s.at));
    for s in sites {
        let size = var_size(&h.vars[s.var.index()]);
        let src = *regs.entry((s.slot, size)).or_insert_with(|| {
            h.intern_var(
                format!("undef_{:x}_{size}", s.slot),
                TypeHint::Unknown { size },
                VarOrigin::LiveOut { slot: s.slot },
            )
        });
        let e = h.intern(ExprKind::Var(src));
        let stmt = Stmt::Assign { dst: s.var, src: e, addr: 0 };
        match s.block {
            None => prologue.insert(s.at.min(prologue.len()), stmt),
            Some(b) => {
                let &bi = block_at.get(&b)?;
                let at = s.at.min(h.blocks[bi].stmts.len());
                h.blocks[bi].stmts.insert(at, stmt);
            }
        }
    }
    let mut assigned = vec![false; n];
    for b in &h.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, .. } if dst.index() < n => assigned[dst.index()] = true,
                Stmt::Call { ret: Some(r), .. } => assigned[r.index()] = true,
                _ => {}
            }
        }
    }
    for s in &prologue {
        if let Stmt::Assign { dst, .. } = s {
            assigned[dst.index()] = true;
        }
    }
    let sp_fp = |v: &Var| matches!(v.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset || slot == abi.fp.offset);
    for i in 0..n {
        if !assigned[i] || sp_fp(&h.vars[i]) {
            continue;
        }
        match h.vars[i].origin {
            VarOrigin::LiveOut { .. } => h.vars[i].origin = VarOrigin::Scratch,
            VarOrigin::Param { index } => {
                // Параметр, которому присваивают: вход — отдельная переменная.
                let hint = h.vars[i].hint;
                let name = format!("{}_arg", h.vars[i].name);
                let input = h.intern_var(name, hint, VarOrigin::Param { index });
                h.vars[i].origin = VarOrigin::Scratch;
                let e = h.intern(ExprKind::Var(input));
                prologue.insert(0, Stmt::Assign { dst: VarId(i as u32), src: e, addr: 0 });
            }
            _ => {}
        }
    }
    // Результат вызова: синтетика `eval_call` зависит от слота переменной
    // результата. После слияния это может быть локальная C другого слота —
    // принимаем результат во временную исходного слота и копируем.
    for bi in 0..h.blocks.len() {
        let mut si = 0;
        while si < h.blocks[bi].stmts.len() {
            let (ret, addr) = match &h.blocks[bi].stmts[si] {
                Stmt::Call { ret: Some(r), addr, .. } => (*r, *addr),
                _ => {
                    si += 1;
                    continue;
                }
            };
            let Some(&(slot, size)) = o.call_rets.get(&addr) else {
                si += 1;
                continue;
            };
            let t = h.intern_var(
                format!("call_{addr:x}"),
                TypeHint::Unknown { size },
                VarOrigin::LiveOut { slot },
            );
            if let Stmt::Call { ret: r, .. } = &mut h.blocks[bi].stmts[si] {
                *r = Some(t);
            }
            let e = h.intern(ExprKind::Var(t));
            h.blocks[bi].stmts.insert(si + 1, Stmt::Assign { dst: ret, src: e, addr });
            si += 2;
        }
    }
    if !prologue.is_empty() {
        let entry = h.entry?;
        let first = follow_empty(&h, entry);
        let blk = h.blocks.iter().position(|b| b.id == first)?;
        let has_preds = h.blocks.iter().any(|b| b.id != entry && b.succs.contains(&first));
        if has_preds {
            return None;
        }
        let stmts = std::mem::take(&mut h.blocks[blk].stmts);
        h.blocks[blk].stmts = prologue.into_iter().chain(stmts).collect();
    }
    if let Some(r) = ret {
        let out = h.intern_var(
            "ret_out".to_owned(),
            TypeHint::Unknown { size: r.size },
            VarOrigin::LiveOut { slot: r.offset },
        );
        for (&b, &m) in &o.returns {
            let Some(&bi) = block_at.get(&b) else { continue };
            let Some(at) = h.blocks[bi].stmts.iter().position(|s| matches!(s, Stmt::Return { .. }))
            else {
                continue;
            };
            let e = h.intern(ExprKind::Var(m));
            h.blocks[bi].stmts.insert(at, Stmt::Assign { dst: out, src: e, addr: 0 });
        }
    }
    Some(h)
}

/// Пустые блоки с безусловным переходом (синтетический вход) пропускаются,
/// как у построителя дерева.
fn follow_empty(h: &HighFunc, mut id: BlockId) -> BlockId {
    for _ in 0..64 {
        let Some(b) = h.block(id) else { return id };
        if b.stmts.iter().any(|s| !s.is_terminator()) {
            return id;
        }
        match b.stmts.last() {
            Some(Stmt::Branch { cond: None, taken, leave: None, .. }) if *taken != id => {
                id = *taken;
            }
            None if b.succs.len() == 1 => id = b.succs[0],
            _ => return id,
        }
    }
    id
}

// ── Вспомогательное ─────────────────────────────────────────────────────────

/// Порядок определений для ключа общей `M`.
fn def_key(d: &Def) -> (u8, u32, u32, u32) {
    match *d {
        Def::Entry(v) => (0, 0, 0, v.0),
        Def::Undef => (1, 0, 0, 0),
        Def::Stmt { block, stmt, var } => (2, block, stmt, var.0),
        Def::Phi { block, var } => (3, block, 0, var.0),
        Def::Clobber { block, stmt } => (4, block, stmt, 0),
    }
}

fn hint_size(h: TypeHint) -> u16 {
    match h {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

fn var_size(v: &Var) -> u16 {
    match v.hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

/// Начало хвоста переходов блока (`Branch`/`Return`/`JumpInd`); без
/// перехода — длина.
/// Копии рёбер встают перед ним: условие перехода печать выводит в дереве,
/// после операторов листа.
fn terminator_start(stmts: &[Stmt]) -> usize {
    let mut k = stmts.len();
    while k > 0 && stmts[k - 1].is_terminator() {
        k -= 1;
    }
    k
}

fn is_self_assign(high: &HighFunc, s: &Stmt) -> bool {
    matches!(s, Stmt::Assign { dst, src, .. } if matches!(high.expr(*src), ExprKind::Var(v) if v == dst))
}

fn stmt_def(high: &HighFunc, s: &Stmt) -> Option<VarId> {
    match s {
        Stmt::Assign { dst, .. } if !is_self_assign(high, s) => Some(*dst),
        Stmt::Call { ret, .. } => *ret,
        _ => None,
    }
}

fn stmt_addr(s: &Stmt) -> Option<u64> {
    match s {
        Stmt::Assign { addr, .. }
        | Stmt::Call { addr, .. }
        | Stmt::Branch { addr, .. }
        | Stmt::Return { addr, .. }
        | Stmt::JumpInd { addr, .. } => Some(*addr),
        Stmt::Store { addr_insn, .. } => Some(*addr_insn),
    }
}

/// x86: переменные-произведения `v = x * y`, у которых где-то читается
/// старшая половина `subpiece(v, k ≥ 4)`, → переменные операндов. Печать
/// выводит такую половину как `__vect_umulh(x, y)` по присваиванию `v`
/// (у C нет 64-битного произведения без `__allmul`), т. е. читает `x`, `y` в
/// точке чтения половины, а не в точке умножения.
fn mulh_products(high: &HighFunc) -> FxHashMap<VarId, Vec<VarId>> {
    let mut mult: FxHashMap<VarId, ExprId> = FxHashMap::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = s
                && matches!(high.expr(*src), ExprKind::Op { code: OpCode::IntMult, .. })
            {
                mult.insert(*dst, *src);
            }
        }
    }
    let mut out = FxHashMap::default();
    if mult.is_empty() {
        return out;
    }
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    let mut stack: Vec<ExprId> = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { src, .. } => stack.push(*src),
                Stmt::Store { addr, val, .. } => stack.extend([*addr, *val]),
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        stack.push(*e);
                    }
                    stack.extend(args.iter().copied());
                }
                Stmt::Branch { cond: Some(c), .. } => stack.push(*c),
                Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
                    stack.push(*v)
                }
                Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
            }
        }
    }
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                let high_half = args.get(1).is_some_and(
                    |&k| matches!(high.expr(k), ExprKind::Const { value, .. } if *value >= 4),
                );
                if high_half
                    && let Some(&a) = args.first()
                    && let ExprKind::Var(v) = high.expr(a)
                    && let Some(&m) = mult.get(v)
                {
                    out.entry(*v).or_insert_with(|| expr_vars(high, m));
                }
                stack.extend(args.iter().copied());
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
    out
}

fn stmt_uses(high: &HighFunc, s: &Stmt) -> Vec<VarId> {
    let mut roots: Vec<ExprId> = Vec::new();
    match s {
        Stmt::Assign { src, .. } => {
            if is_self_assign(high, s) {
                return Vec::new();
            }
            roots.push(*src);
        }
        Stmt::Store { addr, val, .. } => roots.extend([*addr, *val]),
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                roots.push(*e);
            }
            roots.extend(args.iter().copied());
        }
        Stmt::Branch { cond: Some(c), .. } => roots.push(*c),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => roots.push(*v),
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
    let mut out = Vec::new();
    for r in roots {
        for v in expr_vars(high, r) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

fn expr_vars(high: &HighFunc, id: ExprId) -> Vec<VarId> {
    let mut out = Vec::new();
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                if !out.contains(v) {
                    out.push(*v);
                }
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
        }
    }
    out
}

/// Переменные, которые печать C выводит в тексте выражения (см.
/// [`Cx::printed_uses_all`]).
fn printed_vars(
    high: &HighFunc,
    id: ExprId,
    bits32: bool,
    mulh: &FxHashMap<VarId, Vec<VarId>>,
) -> Vec<VarId> {
    let mut out = Vec::new();
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                if !out.contains(v) {
                    out.push(*v);
                }
            }
            ExprKind::Load { addr, class, .. } => {
                if !matches!(class, crate::high::AliasClass::Frame { .. }) {
                    stack.push(*addr);
                }
            }
            ExprKind::Op { code: OpCode::Piece, args, .. } => {
                if let Some(&lo) = args.get(1).or(args.first()) {
                    stack.push(lo);
                }
            }
            ExprKind::Op { code: OpCode::SubPiece, args, .. } if bits32 => {
                let high_half = args.get(1).is_some_and(
                    |&k| matches!(high.expr(k), ExprKind::Const { value, .. } if *value >= 4),
                );
                match args.first() {
                    Some(&a) if !high_half => stack.push(a),
                    Some(&a) => match high.expr(a) {
                        ExprKind::Op { code: OpCode::IntMult, args: m, .. } => {
                            stack.extend(m.iter().copied());
                        }
                        ExprKind::Op { code: OpCode::IntSExt, args: m, .. } => {
                            stack.extend(m.first().copied());
                        }
                        // `__vect_umulh` по операндам присваивания
                        // произведения; иначе печать выводит `0`.
                        ExprKind::Var(v) => {
                            for &x in mulh.get(v).into_iter().flatten() {
                                if !out.contains(&x) {
                                    out.push(x);
                                }
                            }
                        }
                        _ => {}
                    },
                    None => {}
                }
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
        }
    }
    out
}

/// Значение выведено из SP/FP копиями, расширениями и `±` — печать такое
/// присваивание не выводит.
fn expr_sp_fp(cx: &Cx<'_>, id: ExprId) -> bool {
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match cx.high.expr(e) {
            ExprKind::Var(v) => {
                if cx.vars.get(v.index()).is_some_and(|x| cx.is_sp_fp(x)) {
                    return true;
                }
            }
            ExprKind::Op {
                code:
                    OpCode::Copy
                    | OpCode::IntZExt
                    | OpCode::IntSExt
                    | OpCode::SubPiece
                    | OpCode::Piece
                    | OpCode::IntAdd
                    | OpCode::IntSub,
                args,
                ..
            } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}

/// Выражение без чтений памяти и интринсиков: его можно не вычислять.
fn expr_pure(high: &HighFunc, id: ExprId) -> bool {
    let mut stack = vec![id];
    let mut seen: FxHashSet<ExprId> = FxHashSet::default();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code: OpCode::Intrinsic(_), .. } => return false,
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
        }
    }
    true
}

/// Выражения дерева регионов: условия, значения `switch`, возвраты, цели
/// косвенных переходов.
fn region_exprs(st: &Structured) -> Vec<ExprId> {
    let mut out = Vec::new();
    for r in &st.regions {
        match r {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                out.push(*cond);
            }
            Region::For { init, cond, step, .. } => {
                out.extend(*init);
                out.push(*cond);
                out.extend(*step);
            }
            Region::Switch { val, .. } => out.push(*val),
            Region::Return { val: Some(v) } | Region::JumpInd { target: v } => out.push(*v),
            _ => {}
        }
    }
    out
}

/// Листья дерева (напечатанные блоки) и блоки внутри `Opaque`.
fn printed_blocks(
    st: &Structured,
    idx: &FxHashMap<BlockId, usize>,
) -> (FxHashSet<usize>, FxHashSet<usize>) {
    let mut leaves = FxHashSet::default();
    let mut opaque = FxHashSet::default();
    let Some(root) = st.root else {
        return (leaves, opaque);
    };
    let mut stack: Vec<RegionId> = vec![root];
    let mut seen: FxHashSet<RegionId> = FxHashSet::default();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match st.region(id) {
            Region::Seq(ids) => stack.extend(ids.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => {
                stack.push(*body);
            }
            Region::Switch { cases, default, dispatch, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                stack.extend(*default);
                // Блок таблицы исполняется перед рукой; печать ставит его
                // копии (и нужные им определения) перед `switch`.
                if let Some(&i) = dispatch.as_ref().and_then(|d| idx.get(d)) {
                    leaves.insert(i);
                }
            }
            Region::Leaf(b) => {
                if let Some(&i) = idx.get(b) {
                    leaves.insert(i);
                }
            }
            Region::Opaque { blocks, .. } => {
                for b in blocks {
                    if let Some(&i) = idx.get(b) {
                        opaque.insert(i);
                    }
                }
            }
            Region::Break
            | Region::Continue
            | Region::Return { .. }
            | Region::JumpInd { .. }
            | Region::Goto(_) => {}
        }
    }
    (leaves, opaque)
}

/// Блок `Return`/`JumpInd`-региона — лист прямо перед ним в `Seq` (как
/// строит `structure_build`: `seq([leaf, ret])`).
pub(crate) fn return_blocks(st: &Structured) -> FxHashMap<RegionId, BlockId> {
    let mut out = FxHashMap::default();
    for r in &st.regions {
        let Region::Seq(ids) = r else { continue };
        for w in ids.windows(2) {
            if !matches!(st.region(w[1]), Region::Return { .. } | Region::JumpInd { .. }) {
                continue;
            }
            if let Some(b) = last_leaf(st, w[0]) {
                out.insert(w[1], b);
            }
        }
    }
    out
}

fn last_leaf(st: &Structured, mut id: RegionId) -> Option<BlockId> {
    for _ in 0..4096 {
        match st.region(id) {
            Region::Leaf(b) => return Some(*b),
            Region::Seq(ids) => id = *ids.last()?,
            _ => return None,
        }
    }
    None
}

// ── Битовое множество ──────────────────────────────────────────────────────

/// Двойники одного блока ([`Cx::same_value_twins`]): кто в точке
/// определения держит то же значение, что и назначение копии.
///
/// Прежде ответ был списком на каждую копию — клоном списка держателей
/// источника, O(k²) при k копиях из одного источника в блоке. Теперь
/// держатели одного значения — «группа» (источник до его переопределения),
/// у переменной — её членства по времени, и вопрос решается двоичным
/// поиском по членствам этой переменной. Ответы те же.
#[derive(Default)]
struct Twins {
    /// Инструкция-копия → группа значения её источника в этот момент.
    at: FxHashMap<usize, u32>,
    /// Переменная → членства по возрастанию входа: (вход, выход, группа).
    /// Членства одной переменной во времени не пересекаются.
    member: FxHashMap<VarId, Vec<(usize, usize, u32)>>,
}

impl Twins {
    /// По определениям блока по порядку: (номер инструкции, назначение,
    /// источник копии).
    fn build(defs: impl Iterator<Item = (usize, VarId, Option<VarId>)>) -> Twins {
        let mut t = Twins::default();
        // Источник → текущая группа; группа → её члены (в порядке входа).
        let mut group_of: FxHashMap<VarId, u32> = FxHashMap::default();
        let mut members: Vec<Vec<VarId>> = Vec::new();
        for (k, d, src) in defs {
            // Старое значение `d` ушло: `d` больше не двойник…
            if let Some(last) = t.member.get_mut(&d).and_then(|m| m.last_mut())
                && last.1 == usize::MAX
            {
                last.1 = k;
            }
            // …а копии из `d` больше не держат значение `d`.
            if let Some(g) = group_of.remove(&d) {
                for &x in &members[g as usize] {
                    if let Some(last) = t.member.get_mut(&x).and_then(|m| m.last_mut())
                        && last.2 == g
                        && last.1 == usize::MAX
                    {
                        last.1 = k;
                    }
                }
            }
            if let Some(s) = src.filter(|&s| s != d) {
                let g = *group_of.entry(s).or_insert_with(|| {
                    members.push(Vec::new());
                    (members.len() - 1) as u32
                });
                t.at.insert(k, g);
                members[g as usize].push(d);
                t.member.entry(d).or_default().push((k, usize::MAX, g));
            }
        }
        t
    }

    /// Держит ли `y` в точке инструкции `k` то же значение, что назначение
    /// копии `k` (и не само назначение).
    fn is_twin(&self, k: usize, y: VarId) -> bool {
        let (Some(&g), Some(m)) = (self.at.get(&k), self.member.get(&y)) else {
            return false;
        };
        let i = m.partition_point(|&(join, _, _)| join < k);
        i > 0 && {
            let (_, leave, gy) = m[i - 1];
            gy == g && leave > k
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(n: usize) -> Self {
        BitSet { words: vec![0; n.div_ceil(64)] }
    }

    fn insert(&mut self, i: usize) {
        if let Some(w) = self.words.get_mut(i / 64) {
            *w |= 1 << (i % 64);
        }
    }

    fn remove(&mut self, i: usize) {
        if let Some(w) = self.words.get_mut(i / 64) {
            *w &= !(1 << (i % 64));
        }
    }

    fn contains(&self, i: usize) -> bool {
        self.words.get(i / 64).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }

    fn union_with(&mut self, o: &BitSet) {
        for (a, b) in self.words.iter_mut().zip(&o.words) {
            *a |= *b;
        }
    }

    fn subtract(&mut self, o: &BitSet) {
        for (a, b) in self.words.iter_mut().zip(&o.words) {
            *a &= !*b;
        }
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &w)| bits(wi, w))
    }

    fn iter_and<'b>(&'b self, o: &'b BitSet) -> impl Iterator<Item = usize> + 'b {
        self.words.iter().zip(&o.words).enumerate().flat_map(|(wi, (&a, &b))| bits(wi, a & b))
    }
}

fn bits(wi: usize, mut w: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if w == 0 {
            return None;
        }
        let t = w.trailing_zeros() as usize;
        w &= w - 1;
        Some(wi * 64 + t)
    })
}

#[cfg(test)]
mod tests;
