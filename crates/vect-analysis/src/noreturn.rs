//! Вызовы, которые не возвращаются (`noreturn`), — модель для CFG.
//!
//! **Зачем.** `call` в функцию, которая не возвращается (`exit`, `longjmp`,
//! `luaD_throw` и всё, что в неё сводится), не проваливается на следующую
//! инструкцию. Если спуск по CFG этого не знает, байты за вызовом читаются
//! как продолжение блока: это набивка `int3`, таблица переходов, соседняя
//! функция или — у MSVC /O2 x86, который пакует выходы с ошибкой один за
//! другим (`lua-x86-O2` `body`: `0x4180c5`, `cd`, `d8`, `e0`), — *другой*
//! выход с ошибкой той же функции. Четыре независимых выхода сливаются в
//! одну выдуманную цепочку, и структурирование строит общий хвост трижды.
//!
//! **Граница с rdex.** rdex отвечает, что такое байты и как это доказано;
//! факта «не возвращается» у него нет, а вывести его — дело всего образа:
//! функция не возвращается, если каждый её путь кончается вызовом того, что
//! не возвращается, ловушкой или вечным циклом. Это здесь.
//!
//! **Три части.**
//!
//! 1. Известные импорты ([`is_noreturn_import`]): короткий список того, что
//!    по объявлению SDK/CRT (`DECLSPEC_NORETURN`, `_Noreturn`,
//!    `[[noreturn]]`) или по документированной семантике не возвращается
//!    никогда. Вызов через ячейку IAT (`call [__imp_exit]`, `jmp` переходника)
//!    сводится к ячейке.
//! 2. Сводка функции ([`exit_summary`]): её CFG, сжатый до того, что нужно
//!    для вопроса «есть ли путь до выхода»: вызовы локальных функций по
//!    порядку, выход, преемники.
//! 3. Неподвижная точка ([`solve_noreturn`]) по сводкам всех функций образа —
//!    рабочим списком, без рекурсии: глубина цепочки вызовов стека не
//!    тратит (дамп в 10^5–10^6 функций). `vect-db` зовёт её одним запросом
//!    на образ (`noreturn_functions`), а CFG функции читает готовый ответ.
//!
//! **Какая неподвижная точка и почему.** Наименьшая для «возвращается»:
//! сначала не возвращается никто, функция становится возвращающейся, когда у
//! неё находится путь до выхода, на котором каждый вызов — в уже
//! возвращающуюся. Это точная семантика («есть конечное исполнение, которое
//! возвращает»): взаимно рекурсивные функции, чей единственный выход идёт
//! через вызов друг друга, не возвращаются и на деле. Цена ошибки
//! несимметрична — ложный `noreturn` выбрасывает настоящий код у всех
//! вызывающих, пропущенный лишь оставляет мусор за вызовом, как было, —
//! поэтому неполнота графа везде считается выходом, а не его отсутствием:
//!
//! - косвенный переход (`jmp rax`, таблица `switch` — даже разрешённая: её
//!   конец мог не найтись) — выход, кроме `jmp [ячейка noreturn-импорта]`;
//! - поток, упёршийся в конец функции, недекодируемые байты или неисполняемую
//!   память, — выход;
//! - ловушка — выход, кроме `ud2`/`ud0`/`ud1` и `int 29h` (`__fastfail`):
//!   `int3` бывает `__debugbreak()` с `ret` следом (`DbgBreakPoint`), и
//!   отладчик продолжает с него;
//! - хвостовой переход наружу — выход, если цель не функция, доказанно не
//!   возвращающаяся;
//! - функция с обработчиком исключений (x64: `UNW_FLAG_EHANDLER`/`UHANDLER`,
//!   кроме голой проверки `/GS`; x86: запись в `fs:[0]` — своя или
//!   вызванного помощника-пролога `__SEH_prolog4`) не выводится
//!   `noreturn` никогда: `catch`/`__except` возвращает управление в точку
//!   продолжения, до которой в CFG нет дуги (`try { fail(); } catch (...) {}
//!   return;`). Сам вызов при этом режется: за `throw` поток не идёт.
//!
//! **Не видно (пропуск, не ошибка):** вызов импорта через регистр
//! (`mov esi, [__imp_exit]; call esi`), импорт по ординалу, функция,
//! которая не возвращается только при некоторых аргументах.

use vect_disasm::{Flow, Insn, Op0};
use vect_ir::{Cfg, ImageHashMap};

use crate::CodeSource;
use crate::cfg_recovery::recover_cfg_and_insns;
use crate::discovery::for_each_block_insn;
use crate::extent::Extent;
use crate::noreturn_self::SelfTerminate;
use vect_disasm::Disassembler;

/// Импорты, которые не возвращаются никогда, — по имени, без учёта DLL
/// (`exit` из `msvcrt`, `ucrtbase` и `api-ms-win-crt-runtime-*` — одно).
/// По возрастанию: поиск двоичный. Сознательно **нет**: `RaiseException` и
/// `RtlRaiseException` (продолжаемое исключение возвращается),
/// `TerminateProcess`/`NtTerminateProcess` (чужой процесс — возвращается),
/// `_assert`/`_wassert` (кнопка «Пропустить»), `_purecall` (обработчик
/// ставит пользователь), `FatalAppExitA/W` (в SDK без `DECLSPEC_NORETURN`).
const NORETURN_IMPORTS: &[&str] = &[
    "?terminate@@YAXXZ",
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "FreeLibraryAndExitThread",
    "RaiseFailFastException",
    // `rpcdce.h`: `DECLSPEC_NORETURN` (combase: `push E_NOTIMPL; call
    // [RpcRaiseException]` проваливался в соседний блок — оракул снятий).
    "RpcRaiseException",
    "RtlExitUserProcess",
    "RtlExitUserThread",
    "RtlRaiseStatus",
    "_CxxThrowException",
    "_Exit",
    "__crtExitProcess",
    "__report_rangecheckfailure",
    "__std_terminate",
    "_amsg_exit",
    "_endthread",
    "_endthreadex",
    "_exit",
    "_invalid_parameter_noinfo_noreturn",
    "_invoke_watson",
    "_longjmpex",
    "abort",
    "exit",
    "longjmp",
    "quick_exit",
    "terminate",
];

/// Импорт `name` не возвращается: он в `NORETURN_IMPORTS` или это
/// `std::_X…` из `msvcp` (`?_Xlength_error@std@@YAXPEBD@Z`,
/// `?_Xbad_alloc@std@@YAXXZ`, …) — все объявлены `[[noreturn]]` и только
/// бросают.
pub fn is_noreturn_import(name: &str) -> bool {
    NORETURN_IMPORTS.binary_search(&name).is_ok()
        || (name.starts_with("?_X") && name.contains("@std@@YAX"))
}

/// Что спуск по CFG знает о вызовах: не возвращается ли управление, ушедшее
/// инструкцией `insn` (`call`, косвенный `call`, `jmp [ячейка]`).
pub trait CallExits {
    fn never_returns(&self, insn: &Insn) -> bool;

    /// [`never_returns`](Self::never_returns) с окном: `before` —
    /// инструкции того же блока перед `insn`, ближайшая первой. Окно нужно
    /// фактам, которые зависят от аргументов вызова
    /// ([`crate::SelfTerminate`]); без них ответ тот же.
    fn never_returns_after(&self, insn: &Insn, before: &mut dyn Iterator<Item = Insn>) -> bool {
        let _ = before;
        self.never_returns(insn)
    }
}

/// Все вызовы возвращаются — CFG, каким он был без модели `noreturn`.
pub struct AllReturn;

impl CallExits for AllReturn {
    fn never_returns(&self, _: &Insn) -> bool {
        false
    }
}

/// Цели, которые не возвращаются: начала функций (прямой `call`) и ячейки
/// IAT (`call [slot]`, `jmp [slot]`). Оба среза — по возрастанию. И
/// `TerminateProcess` своего процесса ([`SelfTerminate`]), если задан.
#[derive(Debug, Clone, Copy)]
pub struct NoReturnTargets<'a> {
    pub functions: &'a [u64],
    pub slots: &'a [u64],
    pub self_exit: Option<SelfTerminate<'a>>,
}

impl CallExits for NoReturnTargets<'_> {
    fn never_returns(&self, insn: &Insn) -> bool {
        match insn.flow {
            Flow::Call => {
                direct_callee(insn).is_some_and(|t| self.functions.binary_search(&t).is_ok())
            }
            Flow::IndirectCall | Flow::IndirectJump => {
                slot_of(insn).is_some_and(|s| self.slots.binary_search(&s).is_ok())
            }
            _ => false,
        }
    }

    fn never_returns_after(&self, insn: &Insn, before: &mut dyn Iterator<Item = Insn>) -> bool {
        self.never_returns(insn) || self.self_exit.is_some_and(|x| x.ends_process(insn, before))
    }
}

/// Цель прямого `call`, кроме `call $+5` (свой адрес на стек, не вызов).
pub fn direct_callee(insn: &Insn) -> Option<u64> {
    (insn.flow == Flow::Call).then_some(insn.target).flatten().filter(|&t| t != insn.next_addr())
}

/// Ячейка косвенного перехода или вызова через память без индекса:
/// `call [abs]` (x86), `call [rip+x]` (x64). `call [table+eax*4]` — не
/// ячейка: `mem_ref` там начало таблицы, а не то, что зовётся.
pub fn slot_of(insn: &Insn) -> Option<u64> {
    match insn.op0 {
        Some(Op0::Mem { index: 0, .. }) => insn.mem_ref,
        _ => None,
    }
}

/// Сводка функции для [`solve_noreturn`]: блоки её CFG с вызовами
/// локальных целей по порядку, выходом и преемниками. Функция без
/// локальных вызовов сжата до одного узла: возвращается она или нет, от
/// других не зависит.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExitSummary {
    nodes: Vec<Node>,
    /// Узел входа; у пустой сводки (нет кода) узлов нет.
    entry: u32,
    succs: Vec<u32>,
    calls: Vec<u64>,
    /// x86: функция пишет в `fs:[0]` — ставит кадр SEH (свой или, будучи
    /// помощником-прологом, вызывающему).
    pub seh_frame: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    calls: (u32, u32),
    succs: (u32, u32),
    /// Из конца узла управление может уйти из функции обычным путём.
    exits: bool,
}

impl ExitSummary {
    /// Вызываемые (и цели хвостовых переходов) — с повторами.
    pub fn callees(&self) -> &[u64] {
        &self.calls
    }

    /// Есть ли путь от входа до выхода, на котором ни один вызов не в
    /// `noreturn(цель)`. Сводка без узлов — неизвестно, значит «да».
    pub fn returns(&self, noreturn: &dyn Fn(u64) -> bool) -> bool {
        if self.nodes.is_empty() {
            return true;
        }
        let mut seen = vec![false; self.nodes.len()];
        let mut stack = vec![self.entry];
        seen[self.entry as usize] = true;
        while let Some(n) = stack.pop() {
            let node = self.nodes[n as usize];
            let (a, b) = node.calls;
            if self.calls[a as usize..b as usize].iter().any(|&t| noreturn(t)) {
                continue;
            }
            if node.exits {
                return true;
            }
            let (a, b) = node.succs;
            for &s in &self.succs[a as usize..b as usize] {
                if !std::mem::replace(&mut seen[s as usize], true) {
                    stack.push(s);
                }
            }
        }
        false
    }
}

/// Сводка по CFG функции, построенному с `exits` (обычно — только
/// импорты: вызов в них уже режет блок). Прямые вызовы локальных целей и
/// хвостовые переходы наружу — переменные неподвижной точки.
pub fn exit_summary(
    code: &dyn CodeSource,
    dis: &Disassembler,
    cfg: &Cfg,
    exits: &dyn CallExits,
) -> ExitSummary {
    summary_of(code, cfg, exits, &mut |block, visit| for_each_block_insn(code, dis, block, visit))
}

/// CFG функции с `entry` (предел `limit`, вызовы по `exits`) и сразу его
/// сводка — одним спуском: инструкции блоков берутся из того же
/// декодирования, по которому нарезан граф, а не декодируются второй раз
/// (на дампе в сотни тысяч функций это половина цены сводок). Ответ — тот
/// же, что у [`exit_summary`] над [`crate::recover_cfg_with`].
pub fn summarize(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
    exits: &dyn CallExits,
) -> ExitSummary {
    summarize_until(code, dis, entry, limit, exits, &|| false)
        .expect("a stop that never fires cannot stop the descent")
}

/// [`summarize`], которое можно прервать (RV-C 7): `stop` опрашивается
/// спуском по CFG (раз в тысячи инструкций, как у
/// [`crate::recover_cfg_until`]); `true` — `None`, сводки нет. Частичной
/// сводки не бывает: остановленный спуск не даёт графа вовсе, а «пустая»
/// сводка значила бы «возвращается».
pub fn summarize_until(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
    exits: &dyn CallExits,
    stop: &dyn Fn() -> bool,
) -> Option<ExitSummary> {
    summarize_in(code, dis, entry, Extent::up_to(limit), exits, stop)
}

/// [`summarize_until`] в пределах [`Extent`] — с кусками функции
/// (`UNW_FLAG_CHAININFO`), как [`crate::recover_cfg_in`].
pub fn summarize_in(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    extent: Extent<'_>,
    exits: &dyn CallExits,
    stop: &dyn Fn() -> bool,
) -> Option<ExitSummary> {
    let (cfg, insns) = recover_cfg_and_insns(code, dis, entry, extent, exits, stop)?;
    Some(summary_of(code, &cfg, exits, &mut |block, visit| {
        let mut addr = block.start;
        while addr < block.end {
            let Some(d) = insns.get(&addr) else { break };
            visit(d);
            addr = d.next_addr();
        }
    }))
}

/// Обход инструкций одного блока: `(блок, посетитель)`.
type BlockInsns<'a> = dyn FnMut(&vect_ir::BasicBlock, &mut dyn FnMut(&Insn)) + 'a;

fn summary_of(
    code: &dyn CodeSource,
    cfg: &Cfg,
    exits: &dyn CallExits,
    each_insn: &mut BlockInsns<'_>,
) -> ExitSummary {
    let mut out = ExitSummary::default();
    let Some(entry) = cfg.entry() else { return out };
    out.entry = entry.index() as u32;
    let starts_block = |a: u64| cfg.block_at(a).is_some_and(|id| cfg.block(id).start == a);
    // Синтетические узлы хвостов условных переходов идут после блоков.
    let mut tails: Vec<(u32, u64)> = Vec::new();
    let mut succ_lists: Vec<Vec<u32>> = Vec::with_capacity(cfg.len());
    // Инструкции блока до текущей — окно `never_returns_after`; буфер один
    // на функцию (сводки всех функций пересчитываются на каждом патче).
    let mut window: Vec<Insn> = Vec::new();
    for (id, block) in cfg.blocks() {
        let calls_from = out.calls.len() as u32;
        let mut last: Option<Insn> = None;
        let mut cut = false;
        window.clear();
        // Последняя инструкция — `jmp` в то, что не возвращается.
        let mut jump_ends = false;
        each_insn(block, &mut |d| {
            if cut {
                return;
            }
            if matches!(d.op0, Some(op) if op.is_fs_zero()) {
                out.seh_frame = true;
            }
            let ends = matches!(d.flow, Flow::Call | Flow::IndirectCall | Flow::IndirectJump)
                && exits.never_returns_after(d, &mut window.iter().rev().copied());
            if ends && d.flow != Flow::IndirectJump {
                cut = true;
            } else if let Some(t) = direct_callee(d) {
                out.calls.push(t);
            }
            jump_ends = ends && d.flow == Flow::IndirectJump;
            window.push(*d);
            last = Some(*d);
        });
        let mut succs: Vec<u32> = block.succs.iter().map(|s| s.index() as u32).collect();
        let falls_to_block = block.succs.iter().any(|&s| cfg.block(s).start == block.end);
        let leaves = match last {
            None => true,
            Some(_) if cut => false,
            Some(d) => match d.flow {
                Flow::Return | Flow::Invalid => true,
                Flow::Jump => match d.target {
                    Some(t) if starts_block(t) => false,
                    Some(t) => {
                        // Хвостовой вызов: `call t; ret`.
                        out.calls.push(t);
                        true
                    }
                    None => true,
                },
                Flow::CondJump => {
                    if let Some(t) = d.target
                        && !starts_block(t)
                    {
                        tails.push((id.index() as u32, t));
                    }
                    if !falls_to_block {
                        tails.push((id.index() as u32, block.end));
                    }
                    false
                }
                Flow::IndirectJump => !jump_ends,
                Flow::Trap => !hard_trap(code, d.addr),
                // Поток упёрся в предел функции: дальше — фрагмент
                // `.pdata` той же функции (горячее/холодное разделение) или
                // следующая функция, и исполнение продолжается там, как
                // хвостовым переходом. Цель, которая не функция и не
                // фрагмент, — выход.
                Flow::Next | Flow::Call | Flow::IndirectCall if !falls_to_block => {
                    out.calls.push(block.end);
                    true
                }
                Flow::Next | Flow::Call | Flow::IndirectCall => false,
            },
        };
        let calls_to = out.calls.len() as u32;
        out.nodes.push(Node { calls: (calls_from, calls_to), succs: (0, 0), exits: leaves });
        succs.dedup();
        succ_lists.push(succs);
    }
    for (from, t) in tails {
        let node = out.nodes.len() as u32;
        let at = out.calls.len() as u32;
        out.calls.push(t);
        out.nodes.push(Node { calls: (at, at + 1), succs: (0, 0), exits: true });
        succ_lists[from as usize].push(node);
        succ_lists.push(Vec::new());
    }
    for (node, list) in out.nodes.iter_mut().zip(&succ_lists) {
        let a = out.succs.len() as u32;
        out.succs.extend(list);
        node.succs = (a, out.succs.len() as u32);
    }
    if out.calls.is_empty() {
        // Ни одного локального вызова: ответ от других функций не зависит.
        let returns = out.returns(&|_| false);
        out.nodes = vec![Node { calls: (0, 0), succs: (0, 0), exits: returns }];
        out.succs = Vec::new();
        out.entry = 0;
    }
    out
}

/// Ловушка, после которой поток не продолжается никогда: `ud2`, `ud0`,
/// `ud1` (#UD) и `int 29h` (`__fastfail`). `int3`, `int1`, `into`, прочие
/// `int n` — нет: отладчик или обработчик возвращают управление.
fn hard_trap(code: &dyn CodeSource, addr: u64) -> bool {
    matches!(code.bytes_at(addr, 2).as_deref(), Some([0x0F, 0x0B | 0xB9 | 0xFF] | [0xCD, 0x29]))
}

/// Функция на вход неподвижной точки: начало, сводка, есть ли у неё
/// обработчик исключений по таблицам образа (x64 `.pdata`) и известен ли
/// её невозврат извне.
pub struct SummaryOf<'a> {
    pub entry: u64,
    pub summary: &'a ExitSummary,
    pub handler: bool,
    /// Невозврат — внешний факт (rdex наблюдал его на прогонах: отчёт о
    /// сбое /GS, F30c), а не вывод из сводки: функция остаётся
    /// невозвратной, что бы сводка ни видела, и её вызывающие решаются уже
    /// с ним. Обработчик исключений его не отменяет — факт сильнее.
    pub known_noreturn: bool,
}

/// Начала функций, которые не возвращаются, по возрастанию — наименьшая
/// неподвижная точка «возвращается» (см. модуль). Цель, которой среди
/// `functions` нет, считается возвращающейся.
///
/// Рабочий список: функция пересматривается, когда возвращающейся
/// становится одна из её вызываемых; каждая становится возвращающейся не
/// больше раза, так что обход конечен и линеен по сумме сводок, умноженной
/// на число смен у вызываемых.
pub fn solve_noreturn(functions: &[SummaryOf<'_>]) -> Vec<u64> {
    solve_noreturn_until(functions, &|| false).expect("a stop that never fires cannot stop")
}

/// Сколько шагов неподвижной точки (узлов при сборке графа, снятий с
/// рабочего списка) между опросами `stop` в [`solve_noreturn_until`].
const SOLVE_STOP_EVERY: usize = 4096;

/// [`solve_noreturn`], которое можно прервать (RV-C 7): `stop`
/// опрашивается раз в `SOLVE_STOP_EVERY` шагов; `true` — `None`, ответа
/// нет. Недосчитанная точка — не ответ: у наименьшей точки «возвращается»
/// все, до кого волна не дошла, числились бы `noreturn`.
pub fn solve_noreturn_until(
    functions: &[SummaryOf<'_>],
    stop: &dyn Fn() -> bool,
) -> Option<Vec<u64>> {
    let mut steps = 0usize;
    let mut stopped = || {
        steps += 1;
        steps.is_multiple_of(SOLVE_STOP_EVERY) && stop()
    };
    let index: ImageHashMap<u64, u32> =
        functions.iter().enumerate().map(|(i, f)| (f.entry, i as u32)).collect();
    let n = functions.len();
    let mut returns = vec![false; n];
    let mut callers: Vec<Vec<u32>> = vec![Vec::new(); n];
    for (i, f) in functions.iter().enumerate() {
        if stopped() {
            return None;
        }
        let mut eh = f.handler || f.summary.seh_frame;
        let mut callees: Vec<u32> =
            f.summary.callees().iter().filter_map(|t| index.get(t).copied()).collect();
        callees.sort_unstable();
        callees.dedup();
        for &c in &callees {
            // Помощник-пролог (`__SEH_prolog4`, `__EH_prolog3`) ставит кадр
            // SEH вызывающему и возвращается.
            eh |= functions[c as usize].summary.seh_frame;
            callers[c as usize].push(i as u32);
        }
        returns[i] = eh && !f.known_noreturn;
    }
    let mut work: Vec<u32> = (0..n as u32).rev().collect();
    let mut queued = vec![true; n];
    while let Some(i) = work.pop() {
        if stopped() {
            return None;
        }
        queued[i as usize] = false;
        if returns[i as usize] || functions[i as usize].known_noreturn {
            continue;
        }
        let noreturn = |t: u64| index.get(&t).is_some_and(|&j| !returns[j as usize]);
        if functions[i as usize].summary.returns(&noreturn) {
            returns[i as usize] = true;
            for &c in &callers[i as usize] {
                if !returns[c as usize] && !std::mem::replace(&mut queued[c as usize], true) {
                    work.push(c);
                }
            }
        }
    }
    let mut out: Vec<u64> =
        functions.iter().zip(&returns).filter(|(_, r)| !**r).map(|(f, _)| f.entry).collect();
    out.sort_unstable();
    out.dedup();
    Some(out)
}
