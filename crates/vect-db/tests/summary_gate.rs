//! Ворота `summary_gate` (CS-2): полная сводка `vect_db::summary` на всём
//! корпусе — инварианты, неподвижная точка и сверка с PDB как замер.
//!
//! **Инварианты** (каждая функция каждого бинаря): регистр режима — ровно в
//! одном из `may_write` / `preserved` (у `noreturn` и отказа — ни в одном); входы полной ⊇ входов локальной;
//! выходы полной ⊆ выходов локальной; функция без вызовов — ровно её
//! локальная сводка; на корпусе не срабатывает ни один бюджет (`done`
//! полной = `done` локальной); неподвижная точка — не больше трёх итераций
//! (потолок — 32).
//!
//! **Замер против PDB** (`summaries_against_the_pdb`): число позиций
//! параметров из `inputs` (параметрические регистры ABI) и стековых входов —
//! против прототипа PDB, локальная сводка против полной. Порога нет: CS-2
//! сводку только считает, потребители (аргументы вызовов, `signature`)
//! перейдут на неё в CS-4; числа — в плане («CS-2 — сделано»).

mod common;
use common::corpus::*;

use std::collections::BTreeSet;

use vect_db::ImageInput;
use vect_db::queries::{Function, functions};
use vect_decomp::Abi;
use vect_decomp::signature::{LocalSummary, Summary, summary_registers};
use vect_symbols::{ArgClass, PdbConvention, PdbSignature, pdb_modules, pdb_signatures};

#[derive(Default)]
struct Totals {
    functions: usize,
    with_calls: usize,
    done: usize,
    preserved: [usize; 2],
    may_write: [usize; 2],
    inputs: [usize; 2],
    outputs: [usize; 2],
    max_iteration: u32,
}

#[test]
fn full_summaries_hold_their_invariants_on_the_corpus() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut t = Totals::default();
    let mut bad: Vec<String> = Vec::new();
    for (exe, _) in pairs {
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        db.set_telemetry(true);
        let abi = Abi::for_bits(img.parsed(&db).bits());
        let universe = summary_registers(&abi);
        for &entry in functions(&db, img).iter() {
            let f = Function::new(&db, entry);
            let local = vect_db::local_summary(&db, img, f);
            let full = vect_db::summary(&db, img, f);
            let (l, s): (&LocalSummary, &Summary) = (&local.value, &full.value);
            t.functions += 1;
            t.with_calls += usize::from(!l.calls.is_empty());
            t.done += usize::from(full.done);
            if full.done != local.done {
                bad.push(format!(
                    "{name} {entry:#x}: done {} у полной, {} у локальной: {:?}",
                    full.done, local.done, full.diagnostics
                ));
            }
            if !local.done {
                // Отказ или бюджет локальной — сводка «ничего не известно»,
                // утверждать нечего.
                continue;
            }
            if s.noreturn {
                // Не возвращает — о выходе нечего утверждать: оба списка пусты.
                if !s.may_write.is_empty() || !s.preserved.is_empty() {
                    bad.push(format!("{name} {entry:#x}: noreturn с утверждениями: {s:?}"));
                }
            } else {
                for &r in &universe {
                    if s.writes(r) == s.keeps(r).is_some() {
                        bad.push(format!("{name} {entry:#x}: {r:?} не в одном списке: {s:?}"));
                    }
                }
            }
            if let Some(r) = l.inputs.iter().find(|r| !s.inputs.contains(r)) {
                bad.push(format!("{name} {entry:#x}: вход {r:?} локальной пропал"));
            }
            if let Some(r) = s.outputs.iter().find(|r| !l.outputs.contains(r)) {
                bad.push(format!("{name} {entry:#x}: выход {r:?} не из локальной"));
            }
            if l.calls.is_empty() && *s != Summary::unknown(l, &abi) {
                bad.push(format!("{name} {entry:#x}: без вызовов, а сводка не локальная"));
            }
            t.preserved[0] += l.preserved.len();
            t.preserved[1] += s.preserved.len();
            t.may_write[0] += l.may_write.len();
            t.may_write[1] += s.may_write.len();
            t.inputs[0] += l.inputs.len();
            t.inputs[1] += s.inputs.len();
            t.outputs[0] += l.outputs.len();
            t.outputs[1] += s.outputs.len();
        }
        let iterations = db.take_iterations();
        let most = iterations
            .iter()
            .filter(|(q, _)| q.starts_with("summary("))
            .map(|&(_, i)| i)
            .max()
            .unwrap_or(0);
        t.max_iteration = t.max_iteration.max(most);
    }
    eprintln!(
        "сводок {} (с вызовами {}), done {}; сохранённых {} → {}, испорченных {} → {}, \
         входов {} → {}, выходов {} → {}; наибольшая итерация {}",
        t.functions,
        t.with_calls,
        t.done,
        t.preserved[0],
        t.preserved[1],
        t.may_write[0],
        t.may_write[1],
        t.inputs[0],
        t.inputs[1],
        t.outputs[0],
        t.outputs[1],
        t.max_iteration
    );
    for b in bad.iter().take(40) {
        eprintln!("  {b}");
    }
    assert!(bad.is_empty(), "{} нарушений", bad.len());
    assert!(t.max_iteration <= 3, "неподвижная точка — {} итераций", t.max_iteration);
}

/// Позиции параметров по сводке: параметрические регистры ABI во `inputs`
/// (наибольший номер + 1) и стековые входы (номер слота + 1). x86 `__fastcall`
/// — `ecx`, `edx` впереди стека; `__thiscall` — `ecx`.
fn positions(inputs: &[vect_ir::Varnode], stack: &[i64], abi: &Abi, conv: PdbConvention) -> usize {
    let ptr = i64::from(abi.ptr);
    let regs: &[vect_ir::Varnode] = match (abi.bits, conv) {
        (64, _) => abi.int_args,
        (_, PdbConvention::NearFast) => abi.fastcall_args,
        (_, PdbConvention::ThisCall) => &abi.fastcall_args[..1],
        _ => &[],
    };
    let mut n = regs
        .iter()
        .enumerate()
        .filter(|(i, r)| {
            inputs.contains(r)
                || (abi.bits == 64 && abi.float_args.get(*i).is_some_and(|x| inputs.contains(x)))
        })
        .map(|(i, _)| i + 1)
        .max()
        .unwrap_or(0);
    // Стек: на x64 первые четыре слота — тень регистров (та же позиция); на
    // x86 регистровые позиции `__fastcall` идут впереди стековых.
    let shift = if abi.bits == 64 { 0 } else { regs.len() };
    for &off in stack {
        if off >= ptr {
            n = n.max(((off - ptr) / ptr) as usize + 1 + shift);
        }
    }
    n
}

fn pdb_positions(sig: &PdbSignature, bits: u32) -> usize {
    let ptr = bits / 8;
    sig.args
        .iter()
        .map(|a| {
            let size = if a.class == ArgClass::Struct && a.size == 0 { ptr } else { a.size };
            (size.max(1) as usize).div_ceil(ptr as usize)
        })
        .sum()
}

#[derive(Default)]
struct Score {
    total: usize,
    exact: [usize; 2],
    over: [usize; 2],
    under: [usize; 2],
}

#[test]
fn summaries_against_the_pdb() {
    let mut all = Score::default();
    for (exe, pdb) in corpus_pairs() {
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let abi = Abi::for_bits(bits);
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let objects = corpus_objects(&exe);
        let addrs: BTreeSet<u64> = pdb_modules(&pdb_bytes, base)
            .unwrap()
            .iter()
            .filter(|m| objects.contains(&module_file(&m.name)))
            .flat_map(|m| m.functions.iter().map(|f| f.addr))
            .collect();
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let mut sc = Score::default();
        for p in pdb_signatures(&pdb_bytes, base).unwrap() {
            if !addrs.contains(&p.addr) || !found.contains(&p.addr) || p.variadic {
                continue;
            }
            let f = Function::new(&db, p.addr);
            let (local, full) =
                (vect_db::local_summary(&db, img, f), vect_db::summary(&db, img, f));
            if !local.done || !full.done {
                continue;
            }
            sc.total += 1;
            let truth = pdb_positions(&p, bits);
            let ours = [
                positions(&local.value.inputs, &local.value.stack_inputs, &abi, p.convention),
                positions(&full.value.inputs, &full.value.stack_inputs, &abi, p.convention),
            ];
            // `VECTRE_SUMMARY_PDB_SHOW=1` — где полная сводка дальше от PDB,
            // чем локальная.
            if std::env::var_os("VECTRE_SUMMARY_PDB_SHOW").is_some()
                && ours[1].abs_diff(truth) > ours[0].abs_diff(truth)
            {
                eprintln!(
                    "  {name} {} {:#x}: pdb {truth}, локальная {}, полная {} — входы {:?} → {:?}",
                    p.name, p.addr, ours[0], ours[1], local.value.inputs, full.value.inputs
                );
            }
            for (k, &n) in ours.iter().enumerate() {
                sc.exact[k] += usize::from(n == truth);
                sc.over[k] += usize::from(n > truth);
                sc.under[k] += usize::from(n < truth);
            }
        }
        eprintln!(
            "{name}: {} прототипов; точно {} → {}, больше {} → {}, меньше {} → {}",
            sc.total, sc.exact[0], sc.exact[1], sc.over[0], sc.over[1], sc.under[0], sc.under[1]
        );
        all.total += sc.total;
        for k in 0..2 {
            all.exact[k] += sc.exact[k];
            all.over[k] += sc.over[k];
            all.under[k] += sc.under[k];
        }
    }
    let share = |n: usize| n as f64 / all.total.max(1) as f64;
    eprintln!(
        "ИТОГ: {} прототипов; точно {:.3} → {:.3}, больше {:.3} → {:.3}, меньше {:.3} → {:.3}",
        all.total,
        share(all.exact[0]),
        share(all.exact[1]),
        share(all.over[0]),
        share(all.over[1]),
        share(all.under[0]),
        share(all.under[1])
    );
    assert!(all.total > 0);
}
