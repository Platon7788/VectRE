//! Оракул выхода из SSA («O4-lite», DQ-1): модель напечатанного C против
//! SSA, исполнением, по всему корпусу.
//!
//! Выход из SSA ([`vect_decomp::out_of_ssa`]) переводит φ High в
//! копии и сливает переменные. [`c_semantics`] делает из результата
//! исполнимую модель C: переменные с присваиваниями — локальные (без записи
//! в регистры), значение возврата пишется в регистр возврата у `Return`.
//! `eval_structure` на этой модели сверяется с `run_ssa` (эталон: оракул 2
//! сверил SSA с лифтом) на тех же состояниях: исход, регистр возврата (если
//! он есть в сигнатуре и функция вернулась), страница `DATA` и оверлеи.
//! Регистры, кроме возврата, C не хранит — не сравниваются.
//!
//! Эталон — SSA, а не дерево: `eval_high`/`eval_structure` читают φ как
//! значение слота на входе **текущего** блока, и φ, прочитанная после
//! вызова, портящего её регистр, в дереве получает мусор (`lua_pushlstring`:
//! `return getstr(ts)` после `luaC_step`) — это именные остатки 2′. Выход
//! из SSA такую φ переводит верно, и сверка с деревом записала бы верный C в
//! расхождения. Дерево на исходном High гоняется только при расхождении C с
//! SSA — чтобы назвать виновника: C = дерево — неточность унаследована от
//! High/дерева (остатки 2′/2″, считаются и печатаются); C ≠ дерево —
//! расхождение внёс выход из SSA.
//!
//! Функции — как у `structure_gate`: PDB-процедуры модулей корпуса с
//! `ssa_verdict == Same` и полным High. Контракт честности: расхождение,
//! внесённое выходом из SSA, допустимо только у функции, где он сам назвал
//! проблему диагностикой [`DiagnosticKind::OutOfSsa`]; безымянное — провал.
//! Печатается счёт копий до/после слияния.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::{FUEL, in_dead_frame, observable_overlay, seed_machine};
use vect_db::queries::{Function, functions, image_map, vir_low, vir_ssa};
use vect_db::{Comparison, ImageInput, SsaVerdict, high, signature, ssa_verdict, structure};
use vect_decomp::out_of_ssa::{c_semantics, out_of_ssa};
use vect_decomp::{Abi, DiagnosticKind, ValueKind, eval_structure};
use vect_ir::Varnode;
use vect_symbols::{PdbFunction, pdb_modules};
use vect_vir_interp::states::{DATA, PAGE, State, states};
use vect_vir_interp::{InterpError, Machine, Stop};

/// Состояний на функцию.
const STATES: usize = 16;

/// Потолок расхождений, прикрытых диагностикой `OutOfSsa` (замер
/// 2026-09-25: 11 — все «чтение неопределённого значения», в основном
/// аргументы вызова из раздутой сигнатуры вызываемого, DQ-10). Замер
/// 2026-09-27 (RV-F3): 13 при сравнённых 3558 вместо 3227 — на `master`
/// до RV-F3 уже 12 (сравнённых 3299, рост выборки после 09-25; ворота с
/// тех пор не гонялись), +1 `jumponcond` lua-x64-O2, который перепись
/// оракула 2 теперь сверяет целиком.
const NAMED_CEILING: usize = 13;

/// Потолок расхождений C с SSA, где C совпал с деревом (неточность High или
/// дерева — остатки 2′/2″, топливо, деобфускатор; замер 2026-09-25: 13).
/// На `master` до RV-F3 было 15 (+`luaV_lessequal`/`luaV_lessthan`: путь
/// руки `switch` в тело `default` печатался `break`); RV-F3 их починил — 13.
const INHERITED_CEILING: usize = 13;

fn corpus_truth(exe: &std::path::Path, pdb_bytes: &[u8], base: u64) -> Vec<PdbFunction> {
    let objects = corpus_objects(exe);
    let modules = pdb_modules(pdb_bytes, base).unwrap();
    let mut truth: Vec<PdbFunction> = modules
        .iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions.iter().cloned())
        .collect();
    truth.sort_by_key(|f| f.addr);
    truth.dedup_by_key(|f| f.addr);
    truth
}

fn outcome(r: &Result<Stop, InterpError>) -> String {
    match r {
        Ok(stop) => format!("{stop:?}"),
        Err(e) => format!("ошибка «{e}»"),
    }
}

/// Прогон одной стороны: исход и машина после него.
struct Run {
    stop: Result<Stop, InterpError>,
    m: Machine,
}

/// Что видит C у вызывающего: исход, регистр возврата (если функция
/// вернулась на адрес возврата), страница `DATA`, оверлеи. `None` — совпало.
fn visible_diff(a: &Run, b: &Run, ret: Option<Varnode>, ret_addr: Option<u64>) -> Option<String> {
    match (&a.stop, &b.stop) {
        (Ok(x), Ok(y)) if x == y => {}
        (Err(x), Err(y)) if x.to_string() == y.to_string() => return None,
        _ => return Some(format!("исход {} против {}", outcome(&a.stop), outcome(&b.stop))),
    }
    // `Exit` — и проваливание за последний блок (адрес конца функции), не
    // только `ret`: настоящий возврат — уход на адрес возврата. У хвостового
    // перехода и проваливания у C нет `return`.
    let returned = matches!(a.stop, Ok(Stop::Left(t)) if Some(t) == ret_addr);
    if let Some(r) = ret.filter(|_| returned) {
        let x = a.m.read_wide(&r).expect("ret");
        let y = b.m.read_wide(&r).expect("ret");
        if x != y {
            return Some(format!("возврат {x:#x} против {y:#x}"));
        }
    }
    for i in 0..PAGE as u64 {
        let at = DATA + i;
        if in_dead_frame(at) {
            continue;
        }
        let x = a.m.read(&Varnode::ram(at, 1)).expect("page");
        let y = b.m.read(&Varnode::ram(at, 1)).expect("page");
        if x != y {
            return Some(format!("память [{at:#x}] {x:#x} против {y:#x}"));
        }
    }
    overlay_diff(&a.m, &b.m)
}

/// Итог сверки модели C на одном состоянии.
enum Verdict {
    /// C совпал с SSA.
    Same,
    /// C ≠ SSA, но C совпал с деревом: неточность унаследована от High или
    /// дерева (остатки 2′/2″), выход из SSA её не вносил.
    Inherited(String),
    /// C ≠ SSA и C ≠ дерево: расхождение внёс выход из SSA.
    Diverged(String),
}

/// Модель C против SSA (эталон: оракул 2 сверил его с лифтом); дерево на
/// исходном High — только чтобы назвать виновника расхождения.
#[allow(clippy::too_many_arguments)]
fn compare_one(
    ssa: &vect_ir::SsaFunc,
    high: &vect_decomp::HighFunc,
    c_model: &vect_decomp::HighFunc,
    tree: &vect_decomp::Structured,
    ret: Option<Varnode>,
    bits: u32,
    st: &State,
    image: Option<&vect_analysis::oracle2::ImageMap>,
    entry: u64,
    end: u64,
) -> Verdict {
    let mut m_ssa = seeded(st, bits, image);
    let ret_addr = Some(ret_sentinel(bits));
    let stop = m_ssa.run_ssa(ssa, entry, end, FUEL);
    let r_ssa = Run { stop, m: m_ssa };
    let mut m_c = seeded(st, bits, image);
    let stop = eval_structure(&mut m_c, tree, c_model, entry, end);
    let r_c = Run { stop, m: m_c };
    let Some(what) = visible_diff(&r_ssa, &r_c, ret, ret_addr) else {
        return Verdict::Same;
    };
    let mut m_tree = seeded(st, bits, image);
    let stop = eval_structure(&mut m_tree, tree, high, entry, end);
    let r_tree = Run { stop, m: m_tree };
    match visible_diff(&r_tree, &r_c, ret, ret_addr) {
        None => Verdict::Inherited(format!("SSA против C: {what}")),
        Some(vs_tree) => {
            Verdict::Diverged(format!("SSA против C: {what}; дерево против C: {vs_tree}"))
        }
    }
}

/// Адрес возврата вызывающему, записанный в `[SP]` на входе: не адрес
/// образа и не значение состояний. Без него `[SP]` ленивой памяти — ноль, и
/// хвостовой переход на регистр, равный нулю в каком-то состоянии, выглядел
/// возвратом: ворота сверяли `rax`, которого C не хранит (RV-G: `jmp rcx`
/// в `apply_ptr` fptr, состояние #2).
fn ret_sentinel(bits: u32) -> u64 {
    if bits == 64 { 0x0000_7ffe_c0de_0000 } else { 0x7ec0_de00 }
}

/// Машина состояния `st` с адресом возврата [`ret_sentinel`] в `[SP]`.
fn seeded(st: &State, bits: u32, image: Option<&vect_analysis::oracle2::ImageMap>) -> Machine {
    let mut m = seed_machine(st, bits, image);
    let abi = Abi::for_bits(bits);
    let sp = m.read(&abi.sp).expect("sp") & if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
    m.write(&Varnode::ram(sp, abi.ptr), ret_sentinel(bits)).expect("[SP]");
    m
}

/// Оверлеи без мёртвого кадра (`oracle2::in_dead_frame`): C, как и High,
/// законно не пишет исходящие аргументы и адрес возврата.
fn overlay_diff(a: &Machine, b: &Machine) -> Option<String> {
    let (a, b) = (observable_overlay(a), observable_overlay(b));
    if a == b {
        return None;
    }
    let mut addrs: Vec<u64> = a.keys().chain(b.keys()).copied().collect();
    addrs.sort_unstable();
    addrs.dedup();
    addrs.into_iter().find_map(|at| {
        let (x, y) = (a.get(&at), b.get(&at));
        (x != y).then(|| format!("память [{at:#x}]: дерево {x:?}, C {y:?}"))
    })
}

fn ret_slot(sig: &vect_decomp::Signature, abi: &Abi) -> Option<Varnode> {
    let r = sig.ret?;
    match r.kind {
        // Не шире машинного слова: на x86 слот `eax` восьмибайтовый, а
        // `edx:eax` (64-битный возврат) печать не моделирует — C возвращает
        // `uint32_t`.
        ValueKind::Int => Some(Varnode { size: r.size.min(abi.ptr), ..abi.ret_int }),
        ValueKind::Float => abi.ret_float,
    }
}

#[derive(Default)]
struct Totals {
    functions: usize,
    compared: usize,
    skipped: usize,
    no_prologue_site: usize,
    with_diag: usize,
    diverged_named: Vec<String>,
    diverged_unnamed: Vec<String>,
    inherited: Vec<String>,
    phis: usize,
    by_edges: usize,
    copies_inserted: usize,
    copies_left: usize,
    dead_removed: usize,
    unplaced: usize,
    coalescing_skipped: usize,
    diag_classes: std::collections::BTreeMap<String, usize>,
    diag_lines: Vec<String>,
}

#[test]
fn out_of_ssa_c_model_agrees_with_the_tree_on_the_corpus() {
    std::thread::Builder::new()
        .name("oracle-o4-lite".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .expect("spawn")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let all = states();
    let used = &all[..STATES.min(all.len())];
    let mut t = Totals::default();
    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let abi = Abi::for_bits(bits);
        let truth = corpus_truth(&exe, &std::fs::read(&pdb).unwrap(), base);
        let found: std::collections::BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let image = image_map(&db, img);
        t.functions += truth.len();
        let mut bin_compared = 0usize;
        let mut bin_div = 0usize;
        for pf in &truth {
            if !found.contains(&pf.addr) {
                t.skipped += 1;
                continue;
            }
            let f = Function::new(&db, pf.addr);
            if !matches!(
                ssa_verdict(&db, img, f, STATES),
                SsaVerdict::Compared { outcome: Comparison::Same, .. }
            ) {
                t.skipped += 1;
                continue;
            }
            let h = high(&db, img, f);
            let st = structure(&db, img, f);
            if !h.done || !st.done {
                t.skipped += 1;
                continue;
            }
            let sig = signature(&db, img, f);
            let ret = ret_slot(&sig.value, &abi);
            let full_ret = sig.value.ret.map(|r| match r.kind {
                ValueKind::Int => abi.ret_int,
                ValueKind::Float => abi.ret_float.unwrap_or(abi.ret_int),
            });
            let o = out_of_ssa(&h.value, &st.value, &abi, full_ret, pf.addr);
            t.phis += o.stats.phis;
            t.by_edges += o.stats.by_edges;
            t.copies_inserted += o.stats.copies_inserted;
            t.copies_left += o.stats.copies_left;
            t.dead_removed += o.stats.dead_removed;
            t.unplaced += o.stats.unplaced;
            t.coalescing_skipped += usize::from(o.stats.coalescing_skipped);
            let named = o.diagnostics.iter().any(|d| d.kind == DiagnosticKind::OutOfSsa);
            t.with_diag += usize::from(named);
            for d in o.diagnostics.iter().filter(|d| d.kind == DiagnosticKind::OutOfSsa) {
                let class = d.message.split(':').nth(1).unwrap_or("").trim();
                let class: String = class.chars().take(40).collect();
                *t.diag_classes.entry(class).or_default() += 1;
                t.diag_lines.push(format!("{name} {} {:#x}: {}", pf.name, d.addr, d.message));
            }
            let Some(c_model) = c_semantics(&o, &abi, full_ret) else {
                t.no_prologue_site += 1;
                continue;
            };
            let lifted = vir_low(&db, img, f);
            let ssa = vir_ssa(&db, img, f).as_ref().expect("Compared/Same — SSA построена");
            t.compared += 1;
            bin_compared += 1;
            for (i, s) in used.iter().enumerate() {
                let verdict = compare_one(
                    ssa,
                    &h.value,
                    &c_model,
                    &st.value,
                    ret,
                    bits,
                    s,
                    Some(image),
                    lifted.entry,
                    lifted.end,
                );
                let what = match verdict {
                    Verdict::Same => continue,
                    Verdict::Inherited(what) => {
                        t.inherited.push(format!("{name} {} {:#x} #{i}: {what}", pf.name, pf.addr));
                        break;
                    }
                    Verdict::Diverged(what) => what,
                };
                bin_div += 1;
                let line = format!("{name} {} {:#x} #{i}: {what}", pf.name, pf.addr);
                if named {
                    t.diverged_named.push(line);
                } else {
                    eprintln!("DIV {line}");
                    t.diverged_unnamed.push(line);
                }
                break;
            }
        }
        eprintln!("{name}: compared {bin_compared}, diverged {bin_div}");
    }
    eprintln!(
        "O4-lite: functions {}, compared {}, skipped {}, no-prologue-site {}, with OutOfSsa diag {}, \
         diverged named {}, unnamed {}, inherited from High/tree {}, states {}",
        t.functions,
        t.compared,
        t.skipped,
        t.no_prologue_site,
        t.with_diag,
        t.diverged_named.len(),
        t.diverged_unnamed.len(),
        t.inherited.len(),
        used.len()
    );
    eprintln!(
        "out-of-SSA: phis {} (by SSA edges {}), copies inserted {}, copies left {}, dead removed {}, unplaced {}, \
         coalescing skipped {}",
        t.phis,
        t.by_edges,
        t.copies_inserted,
        t.copies_left,
        t.dead_removed,
        t.unplaced,
        t.coalescing_skipped
    );
    for (class, n) in &t.diag_classes {
        eprintln!("OutOfSsa diag «{class}»: {n}");
    }
    for n in t.diverged_named.iter().take(40) {
        eprintln!("named: {n}");
    }
    for n in &t.inherited {
        eprintln!("inherited: {n}");
    }
    let dump = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let _ = std::fs::create_dir_all(&dump);
    let _ = std::fs::write(dump.join("o4lite_unnamed.txt"), t.diverged_unnamed.join("\n"));
    let _ = std::fs::write(dump.join("o4lite_named.txt"), t.diverged_named.join("\n"));
    let _ = std::fs::write(dump.join("o4lite_diags.txt"), t.diag_lines.join("\n"));
    assert!(t.compared > 0, "нечего сверять");
    assert!(
        t.diverged_unnamed.is_empty(),
        "модель C разошлась с SSA и с деревом без диагностики выхода из SSA ({}): {:#?}",
        t.diverged_unnamed.len(),
        t.diverged_unnamed.iter().take(20).collect::<Vec<_>>()
    );
    // Храповик: расхождения, прикрытые диагностикой (C читает значение,
    // которого нет, — аргумент раздутой сигнатуры вызываемого), и
    // унаследованные от High/дерева не растут молча.
    assert!(
        t.diverged_named.len() <= NAMED_CEILING,
        "расхождений под диагностикой OutOfSsa {} > {NAMED_CEILING}",
        t.diverged_named.len()
    );
    assert!(
        t.inherited.len() <= INHERITED_CEILING,
        "расхождений, унаследованных от High/дерева, {} > {INHERITED_CEILING}",
        t.inherited.len()
    );
}
