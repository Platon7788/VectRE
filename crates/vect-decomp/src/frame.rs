//! Кадр стека как отношение к SP на входе: символьный SP, слоты кадра,
//! точки вызова и выход из функции (B1, задача 2).
//!
//! Ядро чистое: на входе SSA после проходов (`run_passes`), `Abi` и бюджет;
//! базу не видит. Всё, что оно знает о стеке, — это [`Rel`]: каждое значение
//! либо ещё не посчитано (`Bottom`), либо равно «SP на входе + k»
//! (`Known(k)`), либо «SP + k + неизвестный индекс» (`Indexed(k)` —
//! `[rsp + rcx*4 + 8]`), либо получено из такого, но смещение потеряно
//! (`Lost`), либо к SP не относится вовсе (`Top`). Слоты, аргументы вызовов
//! и баланс выхода — следствия этого отношения.
//!
//! # Алгоритм `analyze_frame`
//!
//! 1. **Начало.** `rel[v] = Bottom` для всех значений; `Origin::Entry` со
//!    `Location::Slot(abi.sp)` — `Known(0)`; остальные `Entry` и все
//!    `Origin::Call` — `Top` (что вызываемый оставил в регистре, к SP не
//!    относится). Порядок решётки: `Bottom < Known(k), Indexed(k), Top <
//!    Lost` — `Lost` сверху, потому что «было SP, стало неизвестно что» —
//!    самое сильное из того, что можно сказать; средние три друг с другом
//!    не сравнимы, значение проходит их не больше одного раза.
//! 2. **Неподвижная точка.** Итерации по блокам в порядке `ssa.blocks` — RPO
//!    не нужен, итерации идут до неподвижной точки; `meter.tick()` на
//!    итерацию, `meter.spend_ops(1)` на операцию, исчерпание — остановка с
//!    `BudgetExhausted`. φ — `join` по аргументам: `Bottom` нейтрален,
//!    `Known(a) ⊔ Known(a)` — `Known`, `Indexed(a) ⊔ Indexed(a)` — `Indexed`,
//!    `Known(a) ⊔ Indexed(a)` — `Indexed(a)` (указатель на слот, двигающийся
//!    в цикле — `rep movs` в локальный буфер, `inc rdi` по φ: до цикла он
//!    `Known(a)`, в теле — `Indexed(a)`, и на входе витка это по-прежнему
//!    «база `a`, протяжённость неизвестна», не потеря), `Top ⊔ Top` — `Top`,
//!    всё остальное — `Lost` (расходящиеся смещения, SP на одном пути и
//!    не-SP на другом). Операция — аффинные правила по коду,
//!    сдвигающие `Known` и `Indexed` и пропускающие `Lost`/`Top` как есть:
//!    `Copy` → `rel(in0)`; `IntAdd(v, Const c)`/
//!    `IntAdd(Const c, v)` → `Known(k + sext(c))`, `IntSub(v, Const c)` →
//!    `Known(k − sext(c))`, где `sext` — по `size` константы
//!    (`0xFFFF_FFF8:4` — это −8); `SubPiece(v, Const 0)` при `out.size ==
//!    ptr` → `rel(v)` (x86 читает `esp` как младшие четыре байта
//!    восьмибайтового слота); `Piece(hi, lo)` при `lo.size == ptr` →
//!    `rel(lo)` (x86 пишет `esp` обратно в слот); `IntZExt`/`IntSExt` при
//!    `in.size == ptr` → `rel(v)`. `IntAdd(Known(k) | Indexed(k), Top)` и
//!    `IntAdd(Top, Known(k) | Indexed(k))` → `Indexed(k)`: так лифтер
//!    раскладывает `[rsp + rcx*4 + 8]` — `IntMult(rcx, 4)` даёт `Top`,
//!    сложение с ним — базу с неизвестным индексом, следующее `IntAdd(_, 8)`
//!    сдвигает базу. База уже `Indexed` — второе неизвестное слагаемое
//!    (`m[i][j]`: строка через `Indexed`, столбец добавляет вторую
//!    неизвестную вторым `IntAdd`) не меняет `k` — реальный адрес и так
//!    неизвестной протяжённости, второе неизвестное её не сужает и не
//!    расширяет. `Load` → `Top`: что лежит в памяти, к SP не относится, даже
//!    если адрес — слот. Всё остальное с выходом (неаффинное: `and`, `xor`,
//!    `sub rsp, rax`, сложение двух `Known` или `Known` с `Indexed`,
//!    умножение, сравнение…) — `Lost`, если хоть один вход
//!    `Known`/`Indexed`/`Lost`, иначе `Top`; а если какой-то вход ещё
//!    `Bottom` — `Bottom`: решить рано, и решение «`Lost`» назад не
//!    отыграть — оно сверху решётки.
//!    Константа — не кадр: у неё нет `ValueId`.
//!
//!    **Потеря SP** сама по себе не диагностируется — только там, где она
//!    мешает: `Load`/`Store` по адресу `Lost` (шаг 3), SP на выходе `Lost`,
//!    `Indexed` или `Top` (шаг 4), SP в точке вызова не `Known` (шаг 5 —
//!    `sp = None`). Индексированный доступ — обычный код, не потеря.
//!    Так `xor rax, rsp` (канарейка) и `and rax, 0xF` над копией SP,
//!    записанные как *значения*, ничего не ломают, а `and rsp, −16` с
//!    последующим `mov [rsp], rcx` ломает ровно тот доступ, чей адрес
//!    потерян. Почему не «запись в слот SP, ставшая `Lost`»: после
//!    протяжки копий и DCE на x64 промежуточных версий `rsp` *нет* —
//!    лифтер считает `sub rsp, 32` во временную (`t = rsp − 32; rsp = Copy
//!    t`), протяжка направляет читателей на `t`, DCE снимает мёртвую копию,
//!    и слот SP получают только φ и последняя версия перед `Return`.
//!    `sub rsp, rax`, `mov rsp, rcx`, `and rsp, −16` по слоту невидимы;
//!    `Lost` же течёт по значениям и доходит до каждого их использования.
//! 3. **Доступы.** Один проход: `Load`/`Store` с адресом `Operand::Value(a)`
//!    и `rel[a] == Known(k)` — доступ `(k, size, чтение|запись, что
//!    записано)`. Исключение — `Store` с тем же `addr`, что у идущего следом
//!    `Call`/`CallInd`: адрес возврата кладёт сам вызов, это не слот
//!    функции. Адрес `Indexed(k)` — доступ к кадру с базой `k` и неизвестной
//!    протяжённостью: записывается как доступ ширины операции по `k`, и
//!    слот, куда он попал, получает `indexed = true`. Адрес `Top` — «не
//!    кадр», доступ не записывается; адрес `Lost` — доступ к кадру с
//!    потерянным смещением: `FrameUnbalanced` по адресу операции, по одной
//!    на операцию, и доступ тоже не записывается. Каждой **записи** тот же
//!    проход приписывает точку вызова, которой она принадлежит: первый
//!    `Call`/`CallInd` после неё в том же блоке (то есть запись сделана до
//!    этого вызова и после предыдущего, если он был). Записи, за которой
//!    вызова в блоке нет, не принадлежит ни одна.
//! 4. **`Return`.** SP *до* `ret` — `rel` адреса того `Load`, что определяет
//!    операнд `Return` (после протяжки копий это либо сама версия SP, либо
//!    её `SubPiece`); SP *после* — `rel` последней операции блока перед
//!    `Return` с выходом в слот SP и тем же `addr` (на x86 — `Piece`; на x64
//!    эта версия живёт, потому что SP жив на выходе). `step = after −
//!    before`, `purge = step − ptr`; `purge` — от первого `Return` с
//!    известным шагом, `None`, если такого нет. Разные `purge` —
//!    `FrameUnbalanced` («разные `ret imm`»); всё, кроме `Known`, на
//!    выходе — `FrameUnbalanced` по адресу `Return`; SP до `ret`, известный,
//!    но не равный SP входа (`sub rsp, 8; ret`, `push rbx; ret`), — тоже:
//!    `balanced` ниже станет `false`, и причина должна быть названа.
//!    **Хвостовой выход** — `Branch`/`CBranch` на константу, не
//!    являющуюся началом блока: `jmp f` вместо `call f; ret`, у `CBranch` —
//!    тоже выход (по взятой ветке). Именно «не начало блока», а не «вне
//!    `[entry_addr, end)`»: `recover_cfg` идёт за прямым `jmp` в чужое
//!    тело, и его блоки могут лежать *ниже* входа — переходы между ними
//!    внутренние (то же правило, что у DCE для точек выхода). SP в точке
//!    перехода — версия, доходящая до
//!    операции: последняя запись слота SP в блоке до неё, иначе φ блока по
//!    SP, иначе объединение версий SP на выходах предшественников
//!    (`live_out_candidates` — те же корни, по которым DCE эту версию и
//!    оставил живой) плюс `Known(0)` у входного блока. `tails` — `(адрес,
//!    Rel)`; всё, кроме `Known(0)`, — `FrameUnbalanced` по адресу перехода.
//!    `balanced` — все `returns` равны `Known(ptr + purge)` (при `purge ==
//!    None` — только если `returns` пуст) **и** все `tails` — `Known(0)`,
//!    и хоть один выход есть. Функция без `Return` и без хвостов —
//!    `purge = None`, `balanced = false`, и об этом сказано диагностикой:
//!    `done = false` без причины нарушил бы контракт крейта. Исключение —
//!    функция, которая не возвращается ([`analyze_frame_with`]): нет
//!    `BranchInd`, и каждый блок без преемников кончается вызовом, который
//!    не возвращается (или таких блоков нет — вечный цикл). Выхода нет, и
//!    балансировать нечего: `balanced = true` без диагностики. Функция только
//!    с хвостами — `purge = None`, но `balanced` может быть `true`.
//! 5. **`Call`/`CallInd`.** `Store` с `addr == op.addr` перед вызовом —
//!    адрес возврата: `rel(адрес) = Known(x)` → `sp = Some(x + ptr)` (SP до
//!    сдвига на адрес возврата; не `Known` → `None`). `pop` — первая после
//!    вызова операция с выходом в слот SP и `addr == op.addr` (построитель:
//!    `sp += ptr + purge`); `purge` точки вызова — константа этой операции
//!    минус `ptr` (на x86 константа лежит на четырёхбайтовом `IntAdd`, из
//!    которого `Piece` собирает слот); `pop` нет (версия SP после вызова
//!    мертва — `mov esp, ebp` следом) — `purge = 0`. Это запись факта для
//!    `signature`: сам кадр ничего с ним не делает, константа построителя
//!    уже сдвинула SP. `cleanup` — только
//!    x86: `next` — первая после `pop` операция того же блока с выходом
//!    в слот SP и `addr != op.addr`; `cleanup = rel(next) − rel(pop)`, если
//!    оба `Known`, разность `> 0`, `next` считает своё значение из `pop`
//!    (через `SubPiece`/`Piece`/сложение с константой — то есть это `add
//!    esp, N` или `pop reg`, а не `mov esp, ebp`) и `next` — не шаг самого
//!    `ret`. На Win64 вызывающий ничего не чистит — область исходящих
//!    аргументов часть кадра, и первая запись SP после вызова там — снятие
//!    кадра; `cleanup = 0` без поиска.
//! 6. **Слоты.** Пересекающиеся интервалы доступов, отсортированные по
//!    началу, объединяются в `Slot { offset, size, reads, writes, indexed }`;
//!    соседние (без общих байт) — разные слоты. `kind` — первое подошедшее
//!    правило: `offset == 0 && size == ptr` → `ReturnAddress`; `offset ≥
//!    ptr` → `Abi::stack_arg_index` (Win64 при 64 битах, `Cdecl` при 32): на
//!    Win64 `offset ∈ [8, 40)` → `Home { index }`, иначе `Arg { index }`
//!    (x86 — `Arg` по `Cdecl`; для `Fastcall` индексы пересчитает
//!    `signature` — кадр соглашения не знает); все записи — `Store` значения
//!    `Origin::Entry` слота `r` (на x86 — его четырёхбайтового `SubPiece`)
//!    при `abi.is_nonvolatile(r)` → `Saved { reg: r }`; хотя бы одна запись
//!    — `IntXor(a, b)`, где один операнд — `Load` по константному адресу
//!    (глобал, в том числе через `Copy Const`), другой — `Known` → `Cookie`;
//!    `reads == 0` и слот лежит в области исходящих какой-то точки вызова —
//!    `[x + shadow, x + shadow + 8·ptr)` (не больше восьми позиций и не выше
//!    нуля: по неотрицательному смещению лежит кадр вызывающего) →
//!    `Outgoing`;
//!    иначе `Local`.
//!
//!    **`stack_args` точки вызова** (R13, задача 5b) — слоты любого рода,
//!    кроме `ReturnAddress`, у которых сошлись все три: слот в области
//!    исходящих **этой** точки; хотя бы одна запись в него **принадлежит**
//!    ей (шаг 3); и функция слот не читает (`reads == 0`). `index = (offset
//!    − x − shadow) / ptr` (+4 на Win64), `size` слота. Одного окна мало:
//!    у -Od окна соседних вызовов совпадают, локальные вызывающего лежат в
//!    них наравне с аргументами, и `Signature::count()` у каждой функции
//!    `calls-x64-Od` выходил 12 при настоящей арности 0–6.
//! 7. `Partial::complete`, если `balanced` и диагностик нет; иначе `done =
//!    false` с накопленными диагностиками. Исчерпанный бюджет в шаге 2 —
//!    ответ с посчитанным к тому моменту `rel` и пустым остальным: слоты по
//!    несошедшемуся `rel` были бы не частичны, а неверны.

use vect_ir::{
    ImageHashMap, ImageHashSet, Location, OpCode, Operand, Origin, SsaBlock, SsaFunc, SsaOp,
    ValueId, Varnode,
};

use crate::abi::{Abi, Convention};
use crate::{Budget, Diagnostic, DiagnosticKind, Exhausted, Meter, Partial};

/// Отношение значения к SP на входе.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rel {
    /// Ещё не посчитано.
    Bottom,
    /// `SP на входе + k`.
    Known(i64),
    /// `SP на входе + k + неизвестный индекс`: `[rsp + rcx*4 + k]`. База
    /// известна, протяжённость — нет.
    Indexed(i64),
    /// Получено из `Known`/`Indexed`, но смещение потеряно: маска, `sub rsp,
    /// rax`, расходящаяся φ. Доступ по такому адресу — доступ к кадру,
    /// который ядро не может назвать.
    Lost,
    /// К SP не относится: регистр на входе, результат вызова, значение из
    /// памяти, арифметика над ними и константами.
    Top,
}

impl Rel {
    /// Точная верхняя грань: `Bottom` нейтрален, равные `Known`/`Indexed` и
    /// `Top ⊔ Top` — сами себя, `Known(k) ⊔ Indexed(k)` — `Indexed(k)`
    /// (указатель на слот в цикле: та же база, неизвестная протяжённость),
    /// всё остальное — `Lost`.
    pub fn join(self, other: Rel) -> Rel {
        match (self, other) {
            (Rel::Bottom, r) | (r, Rel::Bottom) => r,
            (a, b) if a == b => a,
            (Rel::Known(k), Rel::Indexed(j)) | (Rel::Indexed(k), Rel::Known(j)) if k == j => {
                Rel::Indexed(k)
            }
            _ => Rel::Lost,
        }
    }

    /// Ведёт ли значение род от SP — `Known`, `Indexed` или `Lost`.
    fn descends_from_sp(self) -> bool {
        matches!(self, Rel::Known(_) | Rel::Indexed(_) | Rel::Lost)
    }

    /// Сдвиг на константу: `Known(k)` → `Known(k + d)`, `Indexed(k)` →
    /// `Indexed(k + d)`, остальное как было.
    fn shift(self, d: i64) -> Rel {
        match self {
            Rel::Known(k) => Rel::Known(k.wrapping_add(d)),
            Rel::Indexed(k) => Rel::Indexed(k.wrapping_add(d)),
            r => r,
        }
    }

    fn known(self) -> Option<i64> {
        match self {
            Rel::Known(k) => Some(k),
            _ => None,
        }
    }
}

/// Кадр функции относительно SP на входе.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// По индексу `ValueId`: значение == SP на входе + k.
    pub rel: Vec<Rel>,
    /// По возрастанию `offset`, не пересекаются.
    pub slots: Vec<Slot>,
    /// По адресу `Call`/`CallInd`.
    pub calls: Vec<CallSite>,
    /// SP после каждого `Return` (адрес операции, `Rel` версии SP после
    /// снятия адреса возврата).
    pub returns: Vec<(u64, Rel)>,
    /// Хвостовые выходы — `Branch`/`CBranch` на константу, не являющуюся
    /// началом блока: адрес операции и SP в этой точке.
    pub tails: Vec<(u64, Rel)>,
    /// `ret imm` — `imm`; `ret` — 0; `None` — в функции нет `Return` (или ни
    /// у одного шаг SP не известен). Хвосты `purge` не дают.
    pub purge: Option<u32>,
    /// Все `returns` — `Known(ptr + purge)`, все `tails` — `Known(0)`, и
    /// хоть один выход есть. Адреса `Load`/`Store`, ставшие
    /// `Lost`, баланс не снимают: после `and rsp, -16` с возвратом через
    /// `rbp` выход известен, а доступы под выравниванием просто не слоты —
    /// об этом говорит диагностика, не этот флаг.
    pub balanced: bool,
}

impl Frame {
    /// Кадр, о котором ничего не известно: ни значений, ни слотов, `purge`
    /// нет, не сбалансирован. Ответ для функций, которые стадия отказалась
    /// разбирать.
    pub fn empty() -> Frame {
        Frame {
            rel: Vec::new(),
            slots: Vec::new(),
            calls: Vec::new(),
            returns: Vec::new(),
            tails: Vec::new(),
            purge: None,
            balanced: false,
        }
    }
}

/// Слот кадра: объединение пересекающихся доступов по одному смещению.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub offset: i64,
    pub size: u32,
    pub kind: SlotKind,
    pub reads: u32,
    pub writes: u32,
    /// Хотя бы один доступ с неизвестным индексом начинается здесь
    /// (`[rsp + rcx*4 + offset]`): `size` — ширина одного элемента, не
    /// массива.
    pub indexed: bool,
}

/// Род слота — по первому подошедшему правилу шага 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    ReturnAddress,
    /// Позиционный аргумент (индекс по всей сигнатуре: на Win64 стековые
    /// начинаются с 4).
    Arg {
        index: usize,
    },
    /// Домашний слот регистрового параметра Win64 (`[rsp+8+8i]` при входе).
    Home {
        index: usize,
    },
    /// Все записи — `Origin::Entry` неволатильного регистра `reg`.
    Saved {
        reg: Varnode,
    },
    /// Запись `IntXor(Load(Const), SP+k)` — `__security_cookie ^ rsp`.
    Cookie,
    /// Только пишется, и лежит в области исходящих аргументов какой-то точки
    /// вызова.
    Outgoing,
    Local,
}

/// Точка вызова: где стоял SP, куда звали и что лежало в исходящих.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSite {
    pub at: u64,
    /// SP **до** сдвига на адрес возврата, относительно входа (`Known` →
    /// значение; иначе `None`).
    pub sp: Option<i64>,
    /// `Call` — константа; `CallInd` — `None`.
    pub target: Option<u64>,
    /// Стековые аргументы, записанные в `[sp + shadow + ptr*i]` где-либо в
    /// функции (`index` — позиционный).
    pub stack_args: Vec<StackArg>,
    /// x86: `add esp, N` — первая запись SP после вызова (не считая `esp +=
    /// 4` построителя, у него `addr == at`); иначе 0. На Win64 всегда 0.
    pub cleanup: u32,
    /// Сколько байт аргументов снял вызываемый (`ret N`) — из константы
    /// операции построителя за вызовом, минус ширина указателя; 0, если
    /// таблицы снятий у построителя не было или версия SP после вызова
    /// мертва. Факт для `signature`; кадр по нему ничего не считает.
    pub purge: u32,
}

/// Стековый аргумент точки вызова: позиция и ширина записи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackArg {
    pub index: usize,
    pub size: u16,
}

/// Расхождение `rel` с исполнением: значение номер `value` должно было быть
/// `expected`, а машина показала `actual`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameMismatch {
    /// Индекс значения — `ValueId::index()`, он же индекс в `Frame::rel` и
    /// в `values`. Сам `ValueId` снаружи `vect-ir` не строится, а ссылку на
    /// SSA `check_frame` не берёт.
    pub value: usize,
    pub expected: u64,
    pub actual: u64,
}

/// Кадр функции по её SSA. Всегда отвечает: бюджет, потеря SP и
/// несбалансированный выход — диагностики, не отказ.
pub fn analyze_frame(ssa: &SsaFunc, abi: &Abi, budget: Budget) -> Partial<Frame> {
    analyze_frame_with(ssa, abi, &[], budget)
}

/// [`analyze_frame`], которому известны вызовы, что не возвращаются:
/// `noreturn_calls` — адреса инструкций `call`, на которых CFG кончил блок
/// без преемника (по возрастанию; `vect-analysis::noreturn`). Функция, у
/// которой нет ни `Return`, ни хвоста, ни косвенного перехода, а каждый
/// блок без преемников кончается таким вызовом (или блоков без преемников
/// нет вовсе — вечный цикл, `die` из `conv.c`), не возвращается: выхода,
/// который надо сбалансировать, у неё нет, и кадр сбалансирован по
/// пустоте — без диагностики «нет выхода», `purge = None`. Блок, кончившийся
/// вызовом, которого в списке нет (граница `.pdata` посреди функции), —
/// по-прежнему «нет выхода».
pub fn analyze_frame_with(
    ssa: &SsaFunc,
    abi: &Abi,
    noreturn_calls: &[u64],
    budget: Budget,
) -> Partial<Frame> {
    let mut meter = Meter::new(budget);
    let mut diagnostics = Vec::new();
    let mut rel = initial(ssa, abi);
    if let Err(e) = fixpoint(ssa, abi, &mut rel, &mut meter) {
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: ssa.entry_addr,
            message: e.to_string(),
        });
        return Partial { value: Frame { rel, ..Frame::empty() }, done: false, diagnostics };
    }
    let defs = definitions(ssa);
    let mut calls = call_sites(ssa, abi, &rel, &defs);
    let Exits { returns, tails, purge, balanced } =
        exits(ssa, abi, &rel, &defs, noreturn_calls, &mut diagnostics);
    let Slots { slots, owners } = slots(ssa, abi, &rel, &defs, &calls, &mut diagnostics);
    for (i, c) in calls.iter_mut().enumerate() {
        c.stack_args = stack_args(&slots, &owners, i, c, abi);
    }
    let frame = Frame { rel, slots, calls, returns, tails, purge, balanced };
    if balanced && diagnostics.is_empty() {
        Partial::complete(frame)
    } else {
        Partial { value: frame, done: false, diagnostics }
    }
}

/// Значения `ValueId` из `run_ssa_values` против `rel`: несовпадения
/// «SP + k». Сравнение по ширине `bits`: на x86 значение — младшие четыре
/// байта восьмибайтового слота.
pub fn check_frame(
    frame: &Frame,
    values: &[Option<u128>],
    entry_sp: u64,
    bits: u32,
) -> Vec<FrameMismatch> {
    let mask: u64 = if bits == 32 { 0xFFFF_FFFF } else { !0 };
    frame
        .rel
        .iter()
        .enumerate()
        .filter_map(|(i, r)| {
            let k = r.known()?;
            let x = (*values.get(i)?)?;
            let expected = entry_sp.wrapping_add(k as u64) & mask;
            let actual = (x as u64) & mask;
            (expected != actual).then_some(FrameMismatch { value: i, expected, actual })
        })
        .collect()
}

// ── Шаги 1–2: отношение к SP ─────────────────────────────────────────────

fn initial(ssa: &SsaFunc, abi: &Abi) -> Vec<Rel> {
    ssa.values
        .iter()
        .map(|d| match d.origin {
            Origin::Entry if d.location == Location::Slot(abi.sp) => Rel::Known(0),
            Origin::Entry | Origin::Call { .. } => Rel::Top,
            Origin::Op | Origin::Phi => Rel::Bottom,
        })
        .collect()
}

fn rel_of(rel: &[Rel], v: ValueId) -> Rel {
    // Индекс из чужой функции — не паника, а «не знаем».
    rel.get(v.index()).copied().unwrap_or(Rel::Top)
}

/// Записать новое отношение; `true`, если оно изменилось.
fn update(rel: &mut [Rel], v: ValueId, new: Rel) -> bool {
    match rel.get_mut(v.index()) {
        Some(slot) if *slot != new => {
            *slot = new;
            true
        }
        _ => false,
    }
}

/// Пишет ли операция слот SP.
fn writes_sp(ssa: &SsaFunc, abi: &Abi, op: &SsaOp) -> bool {
    op.output
        .and_then(|o| ssa.values.get(o.index()))
        .is_some_and(|d| d.location == Location::Slot(abi.sp))
}

fn size_of(ssa: &SsaFunc, v: ValueId) -> Option<u16> {
    ssa.values.get(v.index()).map(|d| d.size)
}

fn value_in(op: &SsaOp, i: usize) -> Option<ValueId> {
    match op.inputs.get(i) {
        Some(Operand::Value(v)) => Some(*v),
        _ => None,
    }
}

/// Константа-операнд, знаково расширенная по своей ширине.
fn const_in(op: &SsaOp, i: usize) -> Option<i64> {
    match op.inputs.get(i) {
        Some(Operand::Const { value, size }) => Some(sext(*value, *size)),
        _ => None,
    }
}

fn sext(value: u64, size: u16) -> i64 {
    match size {
        1 => i64::from(value as u8 as i8),
        2 => i64::from(value as u16 as i16),
        4 => i64::from(value as u32 as i32),
        _ => value as i64,
    }
}

/// Правило шага 2 для операции с выходом: аффинное — если подошло, иначе
/// [`derived`].
fn transfer(ssa: &SsaFunc, abi: &Abi, rel: &[Rel], op: &SsaOp, out: ValueId) -> Rel {
    let ptr = abi.ptr;
    let affine = match op.code {
        OpCode::Copy => value_in(op, 0).map(|v| rel_of(rel, v)),
        OpCode::IntAdd => {
            match (value_in(op, 0), const_in(op, 1), const_in(op, 0), value_in(op, 1)) {
                (Some(v), Some(c), _, _) | (_, _, Some(c), Some(v)) => {
                    Some(rel_of(rel, v).shift(c))
                }
                // База плюс индекс: `[rsp + rcx*4]` после `IntMult(rcx, 4)`.
                // База уже `Indexed` — второе неизвестное слагаемое
                // (`m[i][j]`: строка уже `Indexed`, столбец добавляет вторую
                // неизвестную) базу не меняет, только подтверждает, что
                // охват от неё неизвестен — тот же `k`.
                (Some(v), None, None, Some(w)) => match (rel_of(rel, v), rel_of(rel, w)) {
                    (Rel::Known(k) | Rel::Indexed(k), Rel::Top)
                    | (Rel::Top, Rel::Known(k) | Rel::Indexed(k)) => Some(Rel::Indexed(k)),
                    _ => None,
                },
                _ => None,
            }
        }
        OpCode::IntSub => match (value_in(op, 0), const_in(op, 1)) {
            (Some(v), Some(c)) => Some(rel_of(rel, v).shift(c.wrapping_neg())),
            _ => None,
        },
        OpCode::SubPiece => match (value_in(op, 0), const_in(op, 1)) {
            (Some(v), Some(0)) if size_of(ssa, out) == Some(ptr) => Some(rel_of(rel, v)),
            _ => None,
        },
        OpCode::Piece => match value_in(op, 1) {
            Some(lo) if size_of(ssa, lo) == Some(ptr) => Some(rel_of(rel, lo)),
            _ => None,
        },
        OpCode::IntZExt | OpCode::IntSExt => match value_in(op, 0) {
            Some(v) if size_of(ssa, v) == Some(ptr) => Some(rel_of(rel, v)),
            _ => None,
        },
        // Что лежит в памяти, к SP не относится — даже если адрес был слотом.
        OpCode::Load => Some(Rel::Top),
        _ => None,
    };
    affine.unwrap_or_else(|| derived(rel, op))
}

/// Неаффинная операция: `Bottom`, пока хоть один вход не посчитан (`Lost`
/// назад не отыграть); `Lost`, если хоть один вход ведёт род от SP; иначе
/// `Top`.
fn derived(rel: &[Rel], op: &SsaOp) -> Rel {
    let inputs = op.inputs.iter().filter_map(|i| match i {
        Operand::Value(v) => Some(rel_of(rel, *v)),
        Operand::Const { .. } => None,
    });
    let mut from_sp = false;
    for r in inputs {
        if r == Rel::Bottom {
            return Rel::Bottom;
        }
        from_sp |= r.descends_from_sp();
    }
    if from_sp { Rel::Lost } else { Rel::Top }
}

/// Шаг 2: `rel` до неподвижной точки. Диагностик здесь нет — потеря SP
/// названа там, где она мешает (шаги 3–5).
///
/// Гаусс–Зейдель по «грязным» узлам (DEC-10): раунд обходит в порядке
/// блоков и операций только узлы, чей вход изменился; изменение будит
/// читателей — позже по порядку в этом же раунде, раньше — в следующем.
/// Порядок и значения — те же, что у полного прохода (чистый узел пересчитал
/// бы то же самое), но раунд не пересчитывает всю функцию ради одного
/// изменившегося значения, и последний «проверочный» проход не нужен.
/// Правило `Bottom` не тронуто: пересчёт — тот же [`transfer`].
fn fixpoint(ssa: &SsaFunc, abi: &Abi, rel: &mut [Rel], meter: &mut Meter) -> Result<(), Exhausted> {
    // Узлы в порядке полного прохода: φ блока, затем его операции с выходом.
    enum Node {
        Phi(usize, usize),
        Op(usize, usize),
    }
    let mut nodes: Vec<Node> = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for pi in 0..b.phis.len() {
            nodes.push(Node::Phi(bi, pi));
        }
        for (oi, op) in b.ops.iter().enumerate() {
            if op.output.is_some() {
                nodes.push(Node::Op(bi, oi));
            }
        }
    }
    // Читатели каждого значения — номера узлов.
    let mut users: Vec<Vec<u32>> = vec![Vec::new(); ssa.values.len()];
    for (n, node) in nodes.iter().enumerate() {
        let mut add = |v: ValueId| {
            if let Some(u) = users.get_mut(v.index())
                && u.last() != Some(&(n as u32))
            {
                u.push(n as u32);
            }
        };
        match *node {
            Node::Phi(bi, pi) => {
                for &(_, a) in &ssa.blocks[bi].phis[pi].args {
                    add(a);
                }
            }
            Node::Op(bi, oi) => {
                for inp in &ssa.blocks[bi].ops[oi].inputs {
                    if let Operand::Value(v) = inp {
                        add(*v);
                    }
                }
            }
        }
    }
    let mut round: std::collections::BTreeSet<u32> = (0..nodes.len() as u32).collect();
    let mut next: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    while !round.is_empty() {
        meter.tick()?;
        while let Some(n) = round.pop_first() {
            meter.spend_ops(1)?;
            let (out, new) = match nodes[n as usize] {
                Node::Phi(bi, pi) => {
                    let phi = &ssa.blocks[bi].phis[pi];
                    let new =
                        phi.args.iter().fold(Rel::Bottom, |acc, (_, a)| acc.join(rel_of(rel, *a)));
                    (phi.output, new)
                }
                Node::Op(bi, oi) => {
                    let op = &ssa.blocks[bi].ops[oi];
                    let Some(out) = op.output else { continue };
                    (out, transfer(ssa, abi, rel, op, out))
                }
            };
            if update(rel, out, new) {
                for &u in users.get(out.index()).map_or(&[][..], Vec::as_slice) {
                    if u > n {
                        round.insert(u);
                    } else {
                        next.insert(u);
                    }
                }
            }
        }
        std::mem::swap(&mut round, &mut next);
    }
    Ok(())
}

// ── Определения значений ─────────────────────────────────────────────────

/// Определяющая операция каждого значения — `(блок, операция)`; `None` у φ,
/// `Entry` и результатов вызова.
fn definitions(ssa: &SsaFunc) -> Vec<Option<(usize, usize)>> {
    let mut defs = vec![None; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some(slot) = op.output.and_then(|o| defs.get_mut(o.index())) {
                *slot = Some((bi, oi));
            }
        }
    }
    defs
}

fn def_op<'a>(ssa: &'a SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> Option<&'a SsaOp> {
    let (bi, oi) = (*defs.get(v.index())?)?;
    ssa.blocks.get(bi)?.ops.get(oi)
}

// ── Шаг 5: точки вызова ──────────────────────────────────────────────────

fn call_sites(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
) -> Vec<CallSite> {
    let ptr = i64::from(abi.ptr);
    let mut calls = Vec::new();
    for b in &ssa.blocks {
        for (i, op) in b.ops.iter().enumerate() {
            let target = match op.code {
                OpCode::Call => match op.inputs.first() {
                    Some(Operand::Const { value, .. }) => Some(*value),
                    _ => None,
                },
                OpCode::CallInd => None,
                _ => continue,
            };
            // Адрес возврата кладёт сам вызов: ближайший `Store` с его адресом.
            let sp = b.ops[..i]
                .iter()
                .rev()
                .find(|o| o.code == OpCode::Store && o.addr == op.addr)
                .and_then(|o| value_in(o, 0))
                .and_then(|a| rel_of(rel, a).known())
                .and_then(|x| x.checked_add(ptr));
            let pop = pop_after(ssa, abi, &b.ops, i);
            let purge = pop
                .and_then(|p| pop_constant(ssa, defs, &b.ops[p]))
                .map_or(0, |c| c.checked_sub(ptr).and_then(|d| u32::try_from(d).ok()).unwrap_or(0));
            let cleanup = match (abi.bits, pop) {
                (32, Some(p)) => cleanup_after(ssa, abi, rel, defs, &b.ops, p),
                _ => 0,
            };
            calls.push(CallSite {
                at: op.addr,
                sp,
                target,
                stack_args: Vec::new(),
                cleanup,
                purge,
            });
        }
    }
    calls
}

/// Операция построителя за вызовом `ops[call]`: первая после него с выходом
/// в слот SP и адресом вызова (`sp += ptr + purge`); `None`, если версия SP
/// после вызова мертва и DCE её снял.
fn pop_after(ssa: &SsaFunc, abi: &Abi, ops: &[SsaOp], call: usize) -> Option<usize> {
    let at = ops[call].addr;
    ops.iter()
        .enumerate()
        .skip(call + 1)
        .find_map(|(i, o)| (o.addr == at && writes_sp(ssa, abi, o)).then_some(i))
}

/// Константа операции построителя за вызовом: у `IntAdd(sp, c)` — `c`; на
/// x86 слот собирает `Piece(hi, lo)`, и константа — у `IntAdd`, что
/// определяет `lo`.
fn pop_constant(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], pop: &SsaOp) -> Option<i64> {
    let add = match pop.code {
        OpCode::IntAdd => pop,
        OpCode::Piece => value_in(pop, 1).and_then(|lo| def_op(ssa, defs, lo))?,
        _ => return None,
    };
    if add.code != OpCode::IntAdd {
        return None;
    }
    const_in(add, 1)
}

/// x86: `add esp, N` за операцией построителя `ops[pop_at]` — см. шаг 5.
fn cleanup_after(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    ops: &[SsaOp],
    pop_at: usize,
) -> u32 {
    let at = ops[pop_at].addr;
    let Some(next) = ops[pop_at + 1..].iter().find(|o| o.addr != at && writes_sp(ssa, abi, o))
    else {
        return 0;
    };
    let ret_addr = ops.iter().find(|o| o.code == OpCode::Return).map(|o| o.addr);
    let (Some(pop_v), Some(next_v)) = (ops[pop_at].output, next.output) else { return 0 };
    if Some(next.addr) == ret_addr || !derives_from(ssa, defs, next_v, pop_v) {
        return 0;
    }
    match (rel_of(rel, next_v), rel_of(rel, pop_v)) {
        (Rel::Known(n), Rel::Known(p)) if n > p => u32::try_from(n - p).unwrap_or(0),
        _ => 0,
    }
}

/// Считается ли `v` из `root` одной лишь арифметикой SP: `Copy`, расширения,
/// `SubPiece`/`Piece` и сложение с константой. `mov esp, ebp` — нет: его
/// корень `ebp`.
fn derives_from(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    mut v: ValueId,
    root: ValueId,
) -> bool {
    loop {
        if v == root {
            return true;
        }
        let Some(op) = def_op(ssa, defs, v) else { return false };
        let next = match op.code {
            OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece => value_in(op, 0),
            OpCode::Piece => value_in(op, 1),
            OpCode::IntAdd | OpCode::IntSub => match (value_in(op, 0), value_in(op, 1)) {
                (Some(a), None) => Some(a),
                (None, Some(b)) if op.code == OpCode::IntAdd => Some(b),
                _ => None,
            },
            _ => None,
        };
        match next {
            Some(n) => v = n,
            None => return false,
        }
    }
}

// ── Шаг 4: выходы ────────────────────────────────────────────────────────

struct Exits {
    returns: Vec<(u64, Rel)>,
    tails: Vec<(u64, Rel)>,
    purge: Option<u32>,
    balanced: bool,
}

fn exits(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    noreturn_calls: &[u64],
    diagnostics: &mut Vec<Diagnostic>,
) -> Exits {
    let ptr = i64::from(abi.ptr);
    let mut returns = Vec::new();
    let mut tails = Vec::new();
    let mut purge: Option<u32> = None;
    let mut diag = |addr: u64, message: String| {
        diagnostics.push(Diagnostic { kind: DiagnosticKind::FrameUnbalanced, addr, message });
    };
    let starts: ImageHashSet<u64> = ssa.blocks.iter().map(|b| b.start).collect();
    for b in &ssa.blocks {
        for (i, op) in b.ops.iter().enumerate() {
            match op.code {
                OpCode::Return => {}
                OpCode::Branch | OpCode::CBranch => {
                    if !leaves(&starts, op) {
                        continue;
                    }
                    let sp = sp_before(ssa, abi, rel, b, i);
                    tails.push((op.addr, sp));
                    match sp {
                        Rel::Known(0) => {}
                        Rel::Known(k) => diag(
                            op.addr,
                            format!("SP у хвостового перехода смещён на {k} относительно входа"),
                        ),
                        _ => diag(op.addr, "SP у хвостового перехода неизвестен".into()),
                    }
                    continue;
                }
                _ => continue,
            }
            // До `ret`: адрес того `Load`, что достал адрес возврата.
            let before = value_in(op, 0)
                .and_then(|t| def_op(ssa, defs, t))
                .filter(|d| d.code == OpCode::Load)
                .and_then(|d| value_in(d, 0))
                .map_or(Rel::Bottom, |a| rel_of(rel, a));
            // После: последняя запись SP этой же инструкции.
            let after = b.ops[..i]
                .iter()
                .rev()
                .find(|o| o.addr == op.addr && writes_sp(ssa, abi, o))
                .and_then(|o| o.output)
                .map_or(Rel::Bottom, |v| rel_of(rel, v));
            returns.push((op.addr, after));
            match (before, after) {
                // Смещения SP — входные данные (`add rsp, K` с любым K): разность
                // без переполнения, иначе шаг не известен (DEC-18).
                (Rel::Known(bef), Rel::Known(aft)) => match aft
                    .checked_sub(bef)
                    .and_then(|d| d.checked_sub(ptr))
                    .ok_or(())
                    .and_then(|d| u32::try_from(d).map_err(|_| ()))
                {
                    Ok(p) => {
                        // `sub rsp, 8; ret` / `push rbx; ret`: шаг известен,
                        // но выход не сойдётся — причина нужна здесь, иначе
                        // `balanced == false` останется без диагностики.
                        if bef != 0 {
                            diag(
                                op.addr,
                                format!("SP перед ret смещён на {bef} относительно входа"),
                            );
                        }
                        match purge {
                            None => purge = Some(p),
                            Some(q) if q != p => {
                                diag(op.addr, format!("разные ret imm: {q} и {p}"));
                            }
                            Some(_) => {}
                        }
                    }
                    Err(_) => diag(
                        op.addr,
                        format!("шаг SP у ret ({}) меньше ширины адреса возврата", aft - bef),
                    ),
                },
                (_, Rel::Known(_)) => diag(op.addr, "SP перед ret неизвестен".into()),
                _ => diag(op.addr, "SP на выходе неизвестен".into()),
            }
        }
    }
    let exitless = returns.is_empty() && tails.is_empty();
    let never_returns = exitless && never_leaves(ssa, noreturn_calls);
    if exitless && !never_returns {
        diag(ssa.entry_addr, "в функции нет выхода: ни Return, ни хвостового перехода".into());
    }
    // `purge == None` при непустых `returns` — ни у одного шаг не известен,
    // и выход не сбалансирован; при пустых — балансируют одни хвосты.
    let returns_ok = match purge {
        Some(p) => returns.iter().all(|&(_, a)| a == Rel::Known(ptr + i64::from(p))),
        None => returns.is_empty(),
    };
    let tails_ok = tails.iter().all(|&(_, sp)| sp == Rel::Known(0));
    let balanced = never_returns || (!exitless && returns_ok && tails_ok);
    Exits { returns, tails, purge, balanced }
}

/// Управление из функции не уходит: нет `BranchInd` (его цель не видна —
/// может быть и выходом), и каждый блок без преемников кончается вызовом из
/// `noreturn_calls` (последняя **инструкция** блока: за `Call` построитель
/// кладёт ещё сдвиг SP того же адреса).
fn never_leaves(ssa: &SsaFunc, noreturn_calls: &[u64]) -> bool {
    ssa.blocks.iter().all(|b| {
        !b.ops.iter().any(|op| op.code == OpCode::BranchInd)
            && (!b.succs.is_empty()
                || b.ops.last().is_some_and(|last| {
                    noreturn_calls.binary_search(&last.addr).is_ok()
                        && b.ops
                            .iter()
                            .rev()
                            .take_while(|op| op.addr == last.addr)
                            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd))
                }))
    })
}

/// Уводит ли `Branch`/`CBranch` из функции: цель — константа не из начал
/// блоков. Константа на начало блока — обычное ребро CFG; вычисленная цель
/// — не хвост (это `BranchInd`, у него цели нет).
fn leaves(starts: &ImageHashSet<u64>, op: &SsaOp) -> bool {
    match op.inputs.first() {
        Some(Operand::Const { value, .. }) => !starts.contains(value),
        _ => false,
    }
}

/// SP, доходящий до операции `b.ops[before]`: последняя запись слота SP в
/// блоке до неё; иначе φ блока по SP; иначе объединение версий SP на выходах
/// предшественников (`live_out_candidates` — DCE укореняет по ним ровно ту
/// версию, что доходит до точки выхода) — и `Known(0)` у входного блока,
/// чей `Entry` предшественником не назван (у синтетического входа список
/// пуст). Блок без предшественников и без записей — `Bottom`.
fn sp_before(ssa: &SsaFunc, abi: &Abi, rel: &[Rel], b: &SsaBlock, before: usize) -> Rel {
    if let Some(v) =
        b.ops[..before].iter().rev().find(|o| writes_sp(ssa, abi, o)).and_then(|o| o.output)
    {
        return rel_of(rel, v);
    }
    let is_sp = |v: ValueId| {
        ssa.values.get(v.index()).is_some_and(|d| d.location == Location::Slot(abi.sp))
    };
    if let Some(phi) = b.phis.iter().find(|p| is_sp(p.output)) {
        return rel_of(rel, phi.output);
    }
    let real_entry = if ssa.synthetic_entry {
        ssa.block(ssa.entry).succs.first().copied()
    } else {
        Some(ssa.entry)
    };
    let mut sp = if Some(b.id) == real_entry { Rel::Known(0) } else { Rel::Bottom };
    for &pred in &b.preds {
        for &(slot, v) in &ssa.block(pred).live_out_candidates {
            if slot == abi.sp {
                sp = sp.join(rel_of(rel, v));
            }
        }
    }
    sp
}

// ── Шаги 3 и 6: доступы и слоты ──────────────────────────────────────────

/// Один доступ к кадру: `[SP_entry + offset]`, ширина, запись ли, и что
/// записано (`None` — константа или чтение).
struct Access {
    offset: i64,
    size: u32,
    write: bool,
    stored: Option<ValueId>,
    /// Адрес был `Indexed`: база `offset`, протяжённость неизвестна.
    indexed: bool,
    /// Индекс в `Frame::calls` той точки вызова, которой **принадлежит**
    /// эта запись: первый `Call`/`CallInd` того же блока после неё. `None`
    /// — чтение или запись, за которой в блоке вызова нет.
    owner: Option<usize>,
}

/// Точка вызова, которой принадлежит каждая операция блока: первый
/// `Call`/`CallInd` после неё в том же блоке (R13, задача 5b).
///
/// Так и формулируется «запись сделана для этого вызова»: она стоит перед
/// ним в порядке исполнения и после предыдущей точки вызова того же блока
/// (или от начала блока, если предыдущей нет) — первый вызов **после**
/// записи и есть тот единственный, между которым и записью другого вызова
/// нет. Обход назад по блоку, по операции на операцию.
fn call_owners(b: &SsaBlock, index_of: &ImageHashMap<u64, usize>) -> Vec<Option<usize>> {
    let mut owners = vec![None; b.ops.len()];
    let mut next: Option<usize> = None;
    for (i, op) in b.ops.iter().enumerate().rev() {
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            next = index_of.get(&op.addr).copied();
        }
        owners[i] = next;
    }
    owners
}

fn accesses(
    ssa: &SsaFunc,
    rel: &[Rel],
    calls: &[CallSite],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Access> {
    let index_of: ImageHashMap<u64, usize> =
        calls.iter().enumerate().map(|(i, c)| (c.at, i)).collect();
    let mut out = Vec::new();
    for b in &ssa.blocks {
        let owners = call_owners(b, &index_of);
        for (i, op) in b.ops.iter().enumerate() {
            let write = match op.code {
                OpCode::Load => false,
                OpCode::Store => true,
                _ => continue,
            };
            // Адрес возврата кладёт сам вызов — это не слот функции.
            if write
                && b.ops.get(i + 1).is_some_and(|n| {
                    matches!(n.code, OpCode::Call | OpCode::CallInd) && n.addr == op.addr
                })
            {
                continue;
            }
            let (offset, indexed) = match value_in(op, 0).map(|a| rel_of(rel, a)) {
                Some(Rel::Known(k)) => (k, false),
                Some(Rel::Indexed(k)) => (k, true),
                // Кадр, который ядро не может назвать, — это и есть потеря SP.
                Some(Rel::Lost) => {
                    diagnostics.push(Diagnostic {
                        kind: DiagnosticKind::FrameUnbalanced,
                        addr: op.addr,
                        message: "адрес получен из SP, но смещение потеряно".into(),
                    });
                    continue;
                }
                _ => continue,
            };
            let (size, stored) = if write {
                match op.inputs.get(1) {
                    Some(Operand::Value(v)) => (size_of(ssa, *v), Some(*v)),
                    Some(Operand::Const { size, .. }) => (Some(*size), None),
                    None => (None, None),
                }
            } else {
                (op.output.and_then(|o| size_of(ssa, o)), None)
            };
            let Some(size) = size else { continue };
            let owner = if write { owners[i] } else { None };
            out.push(Access { offset, size: u32::from(size), write, stored, indexed, owner });
        }
    }
    out
}

/// Слот в сборке: интервал, счётчики, что в него писали (по записи) и каким
/// точкам вызова эти записи принадлежат.
struct Building {
    slot: Slot,
    stored: Vec<Option<ValueId>>,
    owners: Vec<usize>,
}

impl Building {
    fn own(&mut self, owner: Option<usize>) {
        if let Some(o) = owner
            && !self.owners.contains(&o)
        {
            self.owners.push(o);
        }
    }
}

/// Слоты кадра и, по тому же индексу, точки вызова, которым принадлежат
/// записи в каждый слот (R13). Отдельной парой, а не полем [`Slot`]: это
/// внутренняя связь доступа с вызовом, а не свойство слота, о котором
/// рассказывают наружу.
struct Slots {
    slots: Vec<Slot>,
    owners: Vec<Vec<usize>>,
}

fn slots(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    calls: &[CallSite],
    diagnostics: &mut Vec<Diagnostic>,
) -> Slots {
    let mut accesses = accesses(ssa, rel, calls, diagnostics);
    accesses.sort_by_key(|a| (a.offset, a.size));
    let mut building: Vec<Building> = Vec::new();
    for a in accesses {
        let end = a.offset.saturating_add(i64::from(a.size));
        match building.last_mut() {
            // Пересечение по байтам — тот же слот; соседство — нет.
            Some(last) if a.offset < last.slot.offset.saturating_add(i64::from(last.slot.size)) => {
                let last_end = last.slot.offset.saturating_add(i64::from(last.slot.size));
                last.slot.size = (end.max(last_end) - last.slot.offset) as u32;
                last.slot.indexed |= a.indexed;
                if a.write {
                    last.slot.writes += 1;
                    last.stored.push(a.stored);
                    last.own(a.owner);
                } else {
                    last.slot.reads += 1;
                }
            }
            _ => {
                let mut b = Building {
                    slot: Slot {
                        offset: a.offset,
                        size: a.size,
                        kind: SlotKind::Local,
                        reads: u32::from(!a.write),
                        writes: u32::from(a.write),
                        indexed: a.indexed,
                    },
                    stored: if a.write { vec![a.stored] } else { Vec::new() },
                    owners: Vec::new(),
                };
                if a.write {
                    b.own(a.owner);
                }
                building.push(b);
            }
        }
    }
    let mut out = Slots { slots: Vec::with_capacity(building.len()), owners: Vec::new() };
    for mut b in building {
        b.slot.kind = classify(ssa, abi, rel, defs, calls, &b.slot, &b.stored);
        out.slots.push(b.slot);
        out.owners.push(b.owners);
    }
    out
}

fn classify(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    calls: &[CallSite],
    slot: &Slot,
    stored: &[Option<ValueId>],
) -> SlotKind {
    let ptr = i64::from(abi.ptr);
    if slot.offset == 0 && i64::from(slot.size) == ptr {
        return SlotKind::ReturnAddress;
    }
    if slot.offset >= ptr {
        // Кадр соглашения не знает: Win64 при 64 битах, `Cdecl` при 32 — для
        // `Fastcall` индексы пересчитает `signature`.
        let conv = if abi.bits == 64 { Convention::Win64 } else { Convention::Cdecl };
        if let Some(index) = abi.stack_arg_index(conv, slot.offset) {
            return if conv == Convention::Win64 && slot.offset < 40 {
                SlotKind::Home { index }
            } else {
                SlotKind::Arg { index }
            };
        }
    }
    let mut saved = stored.iter().map(|s| s.and_then(|v| entry_register(ssa, abi, defs, v)));
    if let Some(Some(reg)) = saved.next()
        && saved.all(|r| r == Some(reg))
        && abi.is_nonvolatile(reg)
    {
        return SlotKind::Saved { reg };
    }
    if stored.iter().flatten().any(|&v| is_cookie(ssa, rel, defs, v)) {
        return SlotKind::Cookie;
    }
    if slot.reads == 0 && calls.iter().any(|c| outgoing_area(c, abi).contains(&slot.offset)) {
        return SlotKind::Outgoing;
    }
    SlotKind::Local
}

/// Регистр, чьё входное значение — `v`: сам `Entry`-слот или (x86) его
/// младшие `ptr` байт через `SubPiece(_, 0)`.
fn entry_register(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
) -> Option<Varnode> {
    let d = ssa.values.get(v.index())?;
    if let (Origin::Entry, Location::Slot(r)) = (d.origin, d.location) {
        return Some(r);
    }
    let op = def_op(ssa, defs, v)?;
    if op.code == OpCode::SubPiece && const_in(op, 1) == Some(0) && d.size == abi.ptr {
        let inner = value_in(op, 0)?;
        let inner_def = ssa.values.get(inner.index())?;
        if let (Origin::Entry, Location::Slot(r)) = (inner_def.origin, inner_def.location) {
            return Some(r);
        }
    }
    None
}

/// `IntXor(a, b)`: один операнд — `Load` по константному адресу, другой —
/// `SP + k`.
fn is_cookie(ssa: &SsaFunc, rel: &[Rel], defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    if op.code != OpCode::IntXor {
        return false;
    }
    let (Some(a), Some(b)) = (value_in(op, 0), value_in(op, 1)) else { return false };
    let global = |v: ValueId| is_global_load(ssa, defs, v);
    let known = |v: ValueId| rel_of(rel, v).known().is_some();
    (global(a) && known(b)) || (global(b) && known(a))
}

/// `Load` по адресу-константе — прямо или через `Copy Const` (протяжка копий
/// складывает только копии значений, константа остаётся за `Copy`).
fn is_global_load(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let Some(op) = def_op(ssa, defs, v) else { return false };
    if op.code != OpCode::Load {
        return false;
    }
    match op.inputs.first() {
        Some(Operand::Const { .. }) => true,
        Some(Operand::Value(a)) => def_op(ssa, defs, *a).is_some_and(|d| {
            d.code == OpCode::Copy && matches!(d.inputs.first(), Some(Operand::Const { .. }))
        }),
        None => false,
    }
}

/// Область исходящих аргументов точки вызова: `[x + shadow, x + shadow +
/// 8·ptr)`, но не выше нуля; пустая, если SP в точке вызова неизвестен.
///
/// Восемь позиций — потолок на глаз, и у мелкого кадра он достаёт до чужого:
/// всё, что лежит по неотрицательному смещению, принадлежит **вызывающему**
/// — адрес возврата и аргументы, которые он нам передал (на Win64 ещё и их
/// домашние слоты). Исходящий аргумент всегда ниже нуля, потому что лежит в
/// собственном кадре функции. Без этой обрезки `main` из `calls-x64-Od`
/// объявлял домашний слот своего `argv` одиннадцатым аргументом первого же
/// вызова (R13, задача 5b).
fn outgoing_area(c: &CallSite, abi: &Abi) -> std::ops::Range<i64> {
    match c.sp {
        Some(x) => {
            let lo = x.saturating_add(abi.shadow);
            lo..lo.saturating_add(8 * i64::from(abi.ptr)).min(0)
        }
        None => 0..0,
    }
}

/// Исходящие аргументы точки вызова `call` (индекс в `Frame::calls`) — по
/// трём условиям сразу (R13, задача 5b).
///
/// 1. Слот лежит в окне исходящих **этой** точки вызова.
/// 2. Запись в него принадлежит этой точке: сделана до неё и после
///    предыдущей точки вызова того же блока ([`call_owners`]). Одного окна
///    мало: у -Od окна соседних вызовов совпадают, а локальные вызывающего
///    попадают в них наравне с аргументами, и `count()` сигнатуры у всех
///    функций `calls-x64-Od` выходил 12 при настоящей арности 0–6.
/// 3. Функция слот не читает (`reads == 0`): исходящий аргумент вызывающему
///    больше не нужен, а локальная, которую он читает обратно, — нужна.
fn stack_args(
    slots: &[Slot],
    owners: &[Vec<usize>],
    call: usize,
    c: &CallSite,
    abi: &Abi,
) -> Vec<StackArg> {
    let area = outgoing_area(c, abi);
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    slots
        .iter()
        .zip(owners)
        .filter(|(s, o)| {
            s.kind != SlotKind::ReturnAddress
                && s.writes > 0
                && s.reads == 0
                && area.contains(&s.offset)
                && o.contains(&call)
        })
        .map(|(s, _)| StackArg {
            index: ((s.offset - area.start) / ptr) as usize + base,
            size: u16::try_from(s.size).unwrap_or(u16::MAX),
        })
        .collect()
}
