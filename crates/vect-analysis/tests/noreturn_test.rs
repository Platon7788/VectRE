//! `noreturn`: вызов, который не возвращается, кончает блок; неподвижная
//! точка по сводкам функций.

use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use vect_analysis::{
    AllReturn, CallExits, CodeSource, ExitSummary, NoReturnTargets, SummaryOf, exit_summary,
    is_noreturn_import, recover_cfg, recover_cfg_with, solve_noreturn, solve_noreturn_until,
    summarize, summarize_until,
};
use vect_disasm::Disassembler;

const CODE: u64 = 0x40_1000;
/// Ячейка IAT: вне кода, читаемая.
const SLOT: u64 = 0x40_8000;

struct Image {
    code: Vec<u8>,
    data: Vec<u8>,
}

impl CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let slice = |base: u64, bytes: &[u8]| -> Option<std::ops::Range<usize>> {
            let off = usize::try_from(addr.checked_sub(base)?).ok()?;
            let end = off.checked_add(len)?;
            (end <= bytes.len()).then_some(off..end)
        };
        if let Some(r) = slice(CODE, &self.code) {
            return Some(std::borrow::Cow::Borrowed(&self.code[r]));
        }
        slice(SLOT, &self.data).map(|r| std::borrow::Cow::Borrowed(&self.data[r]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (CODE..CODE + self.code.len() as u64).contains(&addr)
    }
}

/// Собрать x86-код; `labels` — адреса меток в том порядке, в каком их
/// вернул `build`.
fn assemble(
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Image, Vec<u64>) {
    let mut a = CodeAssembler::new(32).expect("assembler");
    let labels = build(&mut a).expect("assembles");
    let r = a
        .assemble_options(CODE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .expect("encodes");
    let addrs = labels.iter().map(|l| r.label_ip(l).expect("label")).collect();
    (Image { code: r.inner.code_buffer, data: vec![0; 8] }, addrs)
}

fn dis() -> Disassembler {
    Disassembler::new(32).expect("x86")
}

/// Блок, начинающийся ровно в `addr`, и начала его преемников.
fn succs_of(cfg: &vect_ir::Cfg, addr: u64) -> Vec<u64> {
    let id = cfg.block_at(addr).expect("block");
    assert_eq!(cfg.block(id).start, addr, "a block starts at {addr:#x}");
    cfg.block(id).succs.iter().map(|&s| cfg.block(s).start).collect()
}

/// Форма `body` из `lua-x86-O2`: выходы с ошибкой упакованы подряд, и без
/// модели первый проваливается во второй.
#[test]
fn a_call_that_never_returns_ends_the_block_without_a_fall_through_edge() {
    let (img, at) = assemble(|a| {
        let mut e1 = a.create_label();
        let mut e2 = a.create_label();
        let mut die = a.create_label();
        a.test(eax, eax)?;
        a.jz(e1)?;
        a.test(ecx, ecx)?;
        a.jz(e2)?;
        a.ret()?;
        a.set_label(&mut e1)?;
        a.push(1)?;
        a.call(die)?;
        a.set_label(&mut e2)?;
        a.push(2)?;
        a.call(die)?;
        a.int3()?;
        a.set_label(&mut die)?;
        a.jmp(die)?;
        Ok(vec![e1, e2, die])
    });
    let (e1, e2, die) = (at[0], at[1], at[2]);

    let plain = recover_cfg(&img, &dis(), CODE, None);
    assert_eq!(succs_of(&plain, e1), vec![e2], "without the model e1 falls into e2");

    let cut = recover_cfg_with(
        &img,
        &dis(),
        CODE,
        None,
        &NoReturnTargets { functions: &[die], slots: &[], self_exit: None },
    );
    assert!(succs_of(&cut, e1).is_empty(), "e1 ends at its call");
    assert!(succs_of(&cut, e2).is_empty());
    // `int3` за вторым вызовом из этого вызова не читается.
    let e2_block = cut.block(cut.block_at(e2).unwrap());
    assert!(cut.block_at(e2_block.end).is_none(), "the int3 after the call is not decoded");
}

#[test]
fn a_call_through_a_noreturn_import_slot_ends_the_block() {
    let (img, at) = assemble(|a| {
        let mut after = a.create_label();
        a.call(dword_ptr(SLOT as u32))?;
        a.set_label(&mut after)?;
        a.mov(eax, 1)?;
        a.ret()?;
        Ok(vec![after])
    });
    let exits = NoReturnTargets { functions: &[], slots: &[SLOT], self_exit: None };
    let cfg = recover_cfg_with(&img, &dis(), CODE, None, &exits);
    assert_eq!(cfg.len(), 1);
    assert!(cfg.block_at(at[0]).is_none(), "the code after the call is not this path");
    let s = exit_summary(&img, &dis(), &cfg, &exits);
    assert!(!s.returns(&|_| false), "the only path ends in the import");
    // Другая ячейка — обычный вызов.
    let other = NoReturnTargets { functions: &[], slots: &[SLOT + 4], self_exit: None };
    assert_eq!(recover_cfg_with(&img, &dis(), CODE, None, &other).len(), 1);
    assert!(recover_cfg_with(&img, &dis(), CODE, None, &other).block_at(at[0]).is_some());
}

/// Сводки и неподвижная точка на наборе маленьких функций.
struct Program {
    img: Image,
    entries: Vec<u64>,
    summaries: Vec<ExitSummary>,
}

impl Program {
    fn new(build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>) -> Self {
        let (img, entries) = assemble(build);
        let summaries = entries
            .iter()
            .enumerate()
            .map(|(i, &e)| {
                // Предел — начало следующей функции, как у `.pdata`.
                let limit = entries.get(i + 1).copied();
                let cfg = recover_cfg_with(&img, &dis(), e, limit, &AllReturn);
                let s = exit_summary(&img, &dis(), &cfg, &AllReturn);
                // Один спуск (`summarize`) — та же сводка, что два прохода.
                assert_eq!(summarize(&img, &dis(), e, limit, &AllReturn), s, "{e:#x}");
                s
            })
            .collect();
        Self { img, entries, summaries }
    }

    fn solve(&self, handlers: &[u64]) -> Vec<u64> {
        let items: Vec<SummaryOf<'_>> = self
            .entries
            .iter()
            .zip(&self.summaries)
            .map(|(&entry, summary)| SummaryOf {
                entry,
                summary,
                handler: handlers.contains(&entry),
                known_noreturn: false,
            })
            .collect();
        solve_noreturn(&items)
    }
}

#[test]
fn noreturn_propagates_through_callers_and_stops_at_a_returning_path() {
    let p = Program::new(|a| {
        let mut die = a.create_label();
        let mut wrap = a.create_label();
        let mut maybe = a.create_label();
        let mut rec = a.create_label();
        let mut user = a.create_label();
        let mut out = a.create_label();
        let mut rec_base = a.create_label();

        a.set_label(&mut die)?; // вечный цикл
        a.jmp(die)?;
        a.set_label(&mut wrap)?; // единственный путь — через die
        a.push(1)?;
        a.call(die)?;
        a.ret()?;
        a.set_label(&mut maybe)?; // есть путь до ret
        a.test(eax, eax)?;
        a.jz(out)?;
        a.call(wrap)?;
        a.set_label(&mut out)?;
        a.ret()?;
        // Рекурсия, выход которой только через саму себя: не возвращается.
        a.set_label(&mut rec)?;
        a.test(eax, eax)?;
        a.jz(rec_base)?;
        a.call(rec)?;
        a.ret()?;
        a.set_label(&mut rec_base)?;
        a.call(die)?;
        a.set_label(&mut user)?; // зовёт maybe и возвращается
        a.call(maybe)?;
        a.ret()?;
        Ok(vec![die, wrap, maybe, rec, user])
    });
    let (die, wrap, rec) = (p.entries[0], p.entries[1], p.entries[3]);
    assert_eq!(p.solve(&[]), vec![die, wrap, rec]);
    // Обработчик исключений: `catch` мог бы вернуть управление мимо CFG —
    // `wrap` не выводится, а за ним и ничего, что держится только на нём.
    assert_eq!(p.solve(&[wrap]), vec![die, rec]);
}

#[test]
fn incomplete_graphs_count_as_returning() {
    let p = Program::new(|a| {
        let mut debug = a.create_label();
        let mut fail = a.create_label();
        let mut dispatch = a.create_label();
        let mut tail_die = a.create_label();
        let mut die = a.create_label();
        a.set_label(&mut debug)?; // `int3` — отладчик продолжает
        a.int3()?;
        a.ret()?;
        a.set_label(&mut fail)?; // `ud2` — нет
        a.ud2()?;
        a.set_label(&mut dispatch)?; // косвенный переход — выход
        a.jmp(eax)?;
        a.set_label(&mut tail_die)?; // хвостовой переход наружу в die
        a.jmp(die)?;
        a.set_label(&mut die)?;
        a.jmp(die)?;
        Ok(vec![debug, fail, dispatch, tail_die, die])
    });
    let (fail, tail_die, die) = (p.entries[1], p.entries[3], p.entries[4]);
    assert_eq!(p.solve(&[]), vec![fail, tail_die, die]);
    assert!(p.img.code.len() > 4);
}

#[test]
fn a_seh_frame_writer_and_its_callers_are_never_inferred() {
    // `mov fs:[0], esp` — кадр SEH; функция и зовущий её не выводятся,
    // даже если путь до `ret` не виден.
    let p = Program::new(|a| {
        let mut prolog = a.create_label();
        let mut user = a.create_label();
        let mut spin = a.create_label();
        let mut spin2 = a.create_label();
        a.set_label(&mut prolog)?;
        a.mov(dword_ptr(0).fs(), esp)?;
        a.set_label(&mut spin)?;
        a.jmp(spin)?;
        a.set_label(&mut user)?;
        a.call(prolog)?;
        a.set_label(&mut spin2)?;
        a.jmp(spin2)?;
        Ok(vec![prolog, user])
    });
    assert!(p.summaries[0].seh_frame);
    assert!(p.solve(&[]).is_empty(), "{:x?}", p.solve(&[]));
}

#[test]
fn the_import_list_is_conservative() {
    for name in ["ExitProcess", "exit", "_exit", "abort", "longjmp", "_CxxThrowException"] {
        assert!(is_noreturn_import(name), "{name}");
    }
    assert!(is_noreturn_import("?_Xlength_error@std@@YAXPEBD@Z"));
    for name in ["RaiseException", "TerminateProcess", "_assert", "exit_thread_x", "Exit"] {
        assert!(!is_noreturn_import(name), "{name}");
    }
}

#[test]
fn all_return_is_the_old_graph() {
    let (img, _) = assemble(|a| {
        a.call(dword_ptr(SLOT as u32))?;
        a.ret()?;
        Ok(vec![])
    });
    let a = recover_cfg(&img, &dis(), CODE, None);
    let b = recover_cfg_with(&img, &dis(), CODE, None, &AllReturn);
    assert_eq!(a, b);
    let _: &dyn CallExits = &AllReturn;
}

/// Цепочка из 100 000 функций `f_i: call f_{i+1}; ret`: неподвижная точка —
/// рабочий список, и глубина графа вызовов стека не тратит (дамп в сотни
/// тысяч функций). Последняя — вечный цикл: не возвращается никто; последняя
/// с `ret` — возвращаются все.
#[test]
fn a_call_chain_of_a_hundred_thousand_functions_needs_no_stack() {
    const N: usize = 100_000;
    for last_returns in [false, true] {
        let p = Program::new(|a| {
            let mut labels: Vec<CodeLabel> = (0..N).map(|_| a.create_label()).collect();
            for i in 0..N {
                a.set_label(&mut labels[i])?;
                if i + 1 < N {
                    a.call(labels[i + 1])?;
                    a.ret()?;
                } else if last_returns {
                    a.ret()?;
                } else {
                    a.jmp(labels[i])?;
                }
            }
            Ok(labels)
        });
        // Решатель — в потоке с маленьким стеком: рекурсия по цепочке его
        // переполнила бы.
        let solved = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || p.solve(&[]).len())
            .expect("thread")
            .join()
            .expect("no stack overflow");
        assert_eq!(solved, if last_returns { 0 } else { N });
    }
}

/// RV-C 7: сводку можно остановить посреди спуска. Функция в 10 000 `nop`
/// — несколько опросов `stop`; сработавший опрос даёт `None` (не пустую
/// сводку: пустая значила бы «возвращается»), не сработавший — ту же
/// сводку, что без пробы.
#[test]
fn a_summary_stops_mid_descent_without_a_partial_answer() {
    let (img, _) = assemble(|a| {
        for _ in 0..10_000 {
            a.nop()?;
        }
        a.ret()?;
        Ok(Vec::new())
    });
    let polls = std::cell::Cell::new(0usize);
    let stop_at_second = || {
        polls.set(polls.get() + 1);
        polls.get() >= 2
    };
    let stopped = summarize_until(&img, &dis(), CODE, None, &AllReturn, &stop_at_second);
    assert_eq!(stopped, None, "a fired stop must not produce a summary");
    assert_eq!(polls.get(), 2, "the descent polls the stop while it runs");

    let whole = summarize_until(&img, &dis(), CODE, None, &AllReturn, &|| false);
    assert_eq!(whole, Some(summarize(&img, &dis(), CODE, None, &AllReturn)));
}

/// RV-C 7: неподвижную точку можно остановить; недосчитанная точка — не
/// ответ (`None`), не сработавшая проба — тот же ответ, что без неё.
#[test]
fn the_fixpoint_stops_without_a_partial_answer() {
    let empty = ExitSummary::default();
    let items: Vec<SummaryOf<'_>> = (0..10_000u64)
        .map(|i| SummaryOf {
            entry: CODE + i,
            summary: &empty,
            handler: false,
            known_noreturn: false,
        })
        .collect();
    let polls = std::cell::Cell::new(0usize);
    let stop_now = || {
        polls.set(polls.get() + 1);
        true
    };
    assert_eq!(solve_noreturn_until(&items, &stop_now), None);
    assert_eq!(polls.get(), 1);
    assert_eq!(solve_noreturn_until(&items, &|| false), Some(solve_noreturn(&items)));
}
