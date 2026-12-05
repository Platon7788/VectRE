//! Невозврат: какие вызовы не возвращаются (импорты, свои функции по
//! неподвижной точке сводок выходов, завершение своего процесса) — запросы
//! из [`super`] (там же реэкспорт: пути `queries::noreturn_functions`,
//! `queries::is_noreturn` прежние).

use vect_analysis::{
    CallExits, ExitSummary, NoReturnTargets, SelfTerminate, SummaryOf, direct_callee,
    is_current_process_import, is_noreturn_import, is_terminate_import, slot_of,
    solve_noreturn_until, summarize_in,
};
use vect_disasm::{Flow, Insn};
use vect_ir::ImageHashMap;

use super::{Function, cfg, disassembler, extent_of, functions};
use crate::cache::products::NoReturn;
use crate::{Db, ImageInput, PageSource};

/// Адреса вызовов, на которых [`cfg`] функции `f` кончил блок, потому что
/// они не возвращаются, — по возрастанию. Кадр (`analyze_frame_with`) по
/// ним отличает функцию, которая не возвращается, от обрыва CFG.
#[salsa::tracked(returns(ref))]
pub fn noreturn_calls<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<u64> {
    use vect_analysis::CodeSource as _;
    let g = cfg(db, img, f);
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    let exits = DbExits::new(db, img, &code);
    let mut out = Vec::new();
    for (_, b) in g.blocks().filter(|(_, b)| b.succs.is_empty()) {
        let mut addr = b.start;
        let mut last: Option<Insn> = None;
        // Инструкции блока до последней — окно `never_returns_after`.
        let mut window: Vec<Insn> = Vec::new();
        while addr < b.end {
            let want = dis.max_insn_len().min(usize::try_from(b.end - addr).unwrap_or(usize::MAX));
            let Some(bytes) = (1..=want).rev().find_map(|n| code.bytes_at(addr, n)) else {
                break;
            };
            let d = dis.decode_insn(&bytes, addr);
            addr = d.next_addr();
            window.extend(last.replace(d));
        }
        if let Some(d) = last
            && matches!(d.flow, Flow::Call | Flow::IndirectCall)
            && exits.never_returns_after(&d, &mut window.iter().rev().copied())
        {
            out.push(d.addr);
        }
    }
    out.sort_unstable();
    out
}

/// [`CallExits`] над базой: прямой вызов — [`is_noreturn`] цели, вызов или
/// переход через ячейку — [`noreturn_slots`].
pub(super) struct DbExits<'a> {
    db: &'a dyn Db,
    img: ImageInput,
    slots: &'a [u64],
    self_exit: Option<SelfTerminate<'a>>,
}

impl<'a> DbExits<'a> {
    pub(super) fn new(db: &'a dyn Db, img: ImageInput, code: &'a PageSource<'a>) -> Self {
        Self { db, img, slots: noreturn_slots(db, img), self_exit: self_terminate(db, img, code) }
    }
}

impl CallExits for DbExits<'_> {
    fn never_returns(&self, insn: &Insn) -> bool {
        match insn.flow {
            Flow::Call => direct_callee(insn).is_some_and(|t| {
                crate::outside_noreturn(self.db, self.img).binary_search(&t).is_ok()
                    || is_noreturn(self.db, self.img, Function::new(self.db, t))
            }),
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

/// Цели завершения своего процесса ([`vect_analysis::SelfTerminate`]):
/// ячейки IAT `TerminateProcess` и `GetCurrentProcess`, затем начала
/// экспортов образа с этими именами — каждый список по возрастанию.
#[salsa::tracked(returns(ref))]
pub fn self_terminate_targets(db: &dyn Db, img: ImageInput) -> [Vec<u64>; 4] {
    let image = img.parsed(db);
    let sorted = |mut v: Vec<u64>| {
        v.sort_unstable();
        v.dedup();
        v
    };
    let slots = |keep: fn(&str) -> bool| {
        sorted(
            image
                .imports_slice()
                .iter()
                .filter(|i| i.name.as_deref().is_some_and(keep))
                .map(|i| i.iat_addr)
                .collect(),
        )
    };
    let entries = |keep: fn(&str) -> bool| {
        sorted(
            image
                .exports_slice()
                .iter()
                .filter(|e| keep(&e.name) || e.aliases.iter().any(|a| keep(a)))
                .map(|e| e.addr)
                .collect(),
        )
    };
    [
        slots(is_terminate_import),
        slots(is_current_process_import),
        entries(is_terminate_import),
        entries(is_current_process_import),
    ]
}

/// [`SelfTerminate`] образа над `code`; `None` — завершать процесс нечем
/// (распознавать нечего).
pub(super) fn self_terminate<'a>(
    db: &'a dyn Db,
    img: ImageInput,
    code: &'a dyn vect_analysis::CodeSource,
) -> Option<SelfTerminate<'a>> {
    let [terminate, current_process, terminate_entries, current_entries] =
        self_terminate_targets(db, img);
    (!terminate.is_empty() || !terminate_entries.is_empty()).then_some(SelfTerminate {
        terminate,
        current_process,
        terminate_entries,
        current_entries,
        code,
        bits: img.parsed(db).bits(),
    })
}

/// Ячейки IAT импортов, которые не возвращаются
/// ([`vect_analysis::is_noreturn_import`]), по возрастанию.
#[salsa::tracked(returns(ref))]
pub fn noreturn_slots(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let mut slots: Vec<u64> = img
        .parsed(db)
        .imports_slice()
        .iter()
        .filter(|i| i.name.as_deref().is_some_and(is_noreturn_import))
        .map(|i| i.iat_addr)
        .collect();
    slots.sort_unstable();
    slots.dedup();
    slots
}

/// Сводка выходов функции с началом `entry` для [`noreturn_functions`]:
/// CFG, где режутся только вызовы noreturn-импортов (локальные вызовы —
/// переменные неподвижной точки, здесь они «возвращаются»), сжатый
/// [`vect_analysis::summarize`]. Не запрос: сводки живут только внутри
/// [`noreturn_functions`] — на дампе в сотни тысяч функций мемо каждой
/// стоило бы памяти, а пересчёт их всех на патче — того же прохода, что уже
/// делает обнаружение.
///
/// `stop` сработал посреди спуска — отмена запроса ([`crate::cancel::unwind`]).
fn exit_summary_of(
    db: &dyn Db,
    img: ImageInput,
    entry: u64,
    slots: &[u64],
    stop: &dyn Fn() -> bool,
) -> ExitSummary {
    let extent = extent_of(db, img, entry);
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    let exits =
        NoReturnTargets { functions: &[], slots, self_exit: self_terminate(db, img, &code) };
    summarize_in(&code, &dis, entry, extent, &exits, stop)
        .unwrap_or_else(|| crate::cancel::unwind(db))
}

/// Диапазоны `.pdata` функций с обработчиком исключений
/// (`FunctionBounds::handler`), по возрастанию: первичные записи и
/// фрагменты (`UNW_FLAG_CHAININFO`) родителя с обработчиком — фрагмент
/// исполняется под его кадром.
#[salsa::tracked(returns(ref))]
pub fn handler_ranges(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)> {
    let bounds = img.parsed(db).function_bounds_slice();
    let with_handler: ImageHashMap<u64, bool> =
        bounds.iter().filter(|b| b.parent.is_none()).map(|b| (b.start, b.handler)).collect();
    let mut out: Vec<(u64, u64)> = bounds
        .iter()
        .filter(|b| match b.parent {
            None => b.handler,
            // Родитель без записи — не знаем: как с обработчиком.
            Some(p) => with_handler.get(&p).copied().unwrap_or(true),
        })
        .map(|b| (b.start, b.end))
        .collect();
    out.sort_unstable();
    out
}

/// Начала найденных функций ([`functions`]), которые не возвращаются, по
/// возрастанию — **один** запрос на образ: сводки выходов всех функций и
/// фрагментов `.pdata` ([`exit_summary_of`]) и наименьшая неподвижная
/// точка «возвращается» по графу вызовов ([`vect_analysis::solve_noreturn`]:
/// рабочий список, без рекурсии — глубина цепочки вызовов стека не
/// тратит; дамп в 10^5–10^6 функций не переполняет его, как переполняла
/// рекурсия запросов по функции).
///
/// Двухфазно, без курицы и яйца: сводка строится на CFG, где локальные
/// вызовы проваливаются (фаза 1), точка решается над сводками (фаза 2), и
/// только потом [`cfg`] режет блоки по ответу ([`is_noreturn`], фаза 3).
///
/// Функция с обработчиком исключений ([`handler_ranges`], x64) и функция,
/// ставящая кадр SEH x86 (`fs:[0]` своё или помощника-пролога, которого
/// зовёт), возвращается всегда: `catch`/`__except` возвращают управление
/// мимо дуг CFG.
///
/// **Отмена (RV-C 7).** Сводки всех функций и точка на дампе в 3·10^5
/// функций — минута. Проба базы ([`Db::rdex_cancel`]: флаг задания потока,
/// локальная отмена salsa, ожидающая запись) опрашивается между сводками,
/// спуском внутри сводки и шагами точки; сработала — раскрутка с
/// `salsa::Cancelled`, memo нет. Вернуть недосчитанное нельзя: пустой ответ
/// значит «все возвращаются» и запомнился бы как окончательный.
#[salsa::tracked(returns(ref))]
pub fn noreturn_functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    crate::cache::serve::<NoReturn>(db, img, 0, || noreturn_compute(db, img))
}

/// Тело [`noreturn_functions`] — без кэша.
pub(crate) fn noreturn_compute(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let _prof = prof_core::profile_scope!("db::noreturn_functions", category = "db");
    let found = functions(db, img);
    let cancel = db.rdex_cancel();
    let stop = || cancel.is_cancelled();
    let slots = noreturn_slots(db, img);
    let ranges = handler_ranges(db, img);
    let has_handler = |entry: u64| {
        let i = ranges.partition_point(|&(s, _)| s <= entry);
        i.checked_sub(1).is_some_and(|i| entry < ranges[i].1)
    };
    // Фрагменты `.pdata` — тоже узлы: функция уходит в них переходом или
    // проваливанием за свой предел, и возвращается ли она, решает фрагмент.
    // В ответ фрагменты не попадают.
    let fragments = img
        .parsed(db)
        .function_bounds_slice()
        .iter()
        .filter(|b| b.parent.is_some() && found.binary_search(&b.start).is_err())
        .map(|b| b.start);
    let nodes: Vec<u64> = found.iter().copied().chain(fragments).collect();
    let summaries: Vec<ExitSummary> = nodes
        .iter()
        .map(|&e| {
            if stop() {
                crate::cancel::unwind(db);
            }
            exit_summary_of(db, img, e, slots, &stop)
        })
        .collect();
    // F30c: отчёт о сбое /GS, чей невозврат rdex наблюдал (`crt_noreturn`),
    // — затравка точки: невозвратный, даже если наша сводка видит у него
    // обычный выход, и его вызывающие решаются уже с этим фактом.
    let known = crate::crt_noreturn(db, img);
    let mut items: Vec<SummaryOf<'_>> = nodes
        .iter()
        .zip(&summaries)
        .map(|(&entry, summary)| SummaryOf {
            entry,
            summary,
            handler: has_handler(entry),
            known_noreturn: known.binary_search(&entry).is_ok(),
        })
        .collect();
    // Outside the image: what a neighbour module's export never returns
    // ([`crate::outside_noreturn`]) — calls and tail jumps there end their
    // paths. Not part of the answer.
    let empty = ExitSummary::default();
    items.extend(crate::outside_noreturn(db, img).iter().map(|&entry| SummaryOf {
        entry,
        summary: &empty,
        handler: false,
        known_noreturn: true,
    }));
    let mut out = solve_noreturn_until(&items, &stop).unwrap_or_else(|| crate::cancel::unwind(db));
    out.retain(|e| found.binary_search(e).is_ok());
    out
}

/// Не возвращается ли `f` — ответ [`noreturn_functions`] для одной
/// функции. Отдельный запрос ради узкой зависимости [`cfg`]: когда набор
/// меняется, пересчитываются только CFG тех, чей вызываемый сменил ответ.
#[salsa::tracked(returns(copy))]
pub fn is_noreturn<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> bool {
    noreturn_functions(db, img).binary_search(&f.entry(db)).is_ok()
}
