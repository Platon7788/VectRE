//! `call_graph` — свёртка `direct_calls` по `functions`: симметричен
//! (`callers` — инверсия `callees`), и после патча заново исполняются
//! `direct_calls` только тех функций, чей `cfg` пересчитался, а сама свёртка
//! — ровно один раз.

use vect_db::oracle::{PatchPlan, SEED, plan_patches};
use vect_db::queries::{Function, functions};
use vect_db::{call_graph, direct_calls, open, patch};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

/// Имя запроса из записи `executed`: `direct_calls(Id(7))` → `direct_calls`.
fn name(entry: &str) -> &str {
    entry.split('(').next().unwrap()
}

#[test]
fn the_call_graph_is_symmetric_and_folds_direct_calls() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    let found = functions(&db, img);
    let g = call_graph(&db, img);
    for (caller, callees) in &g.callees {
        assert!(found.contains(caller), "caller {caller:#x} is not a function");
        assert!(callees.windows(2).all(|w| w[0] < w[1]), "callees of {caller:#x} not sorted");
        for callee in callees {
            assert!(found.contains(callee), "callee {callee:#x} is not a function");
            assert!(g.callers[callee].contains(caller));
        }
        // Свёртка отбрасывает цели, которых нет среди функций: `callees` —
        // это `direct_calls` без таких целей.
        let direct = direct_calls(&db, img, Function::new(&db, *caller));
        let expected: Vec<u64> = direct.iter().copied().filter(|t| found.contains(t)).collect();
        assert_eq!(callees, &expected);
    }
    for (callee, callers) in &g.callers {
        assert!(callers.windows(2).all(|w| w[0] < w[1]), "callers of {callee:#x} not sorted");
        for caller in callers {
            assert!(g.callees[caller].contains(callee));
        }
    }
    let edges: usize = g.callees.values().map(Vec::len).sum();
    let back: usize = g.callers.values().map(Vec::len).sum();
    assert_eq!(edges, back);
    assert!(edges > 100, "notepad64 has hundreds of direct calls, got {edges}");
}

#[test]
fn direct_calls_are_sorted_and_unique() {
    if !vect_image::test_input::present(NOTEPAD) {
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (db, img) = open(&file).unwrap();
    for &f in functions(&db, img) {
        let calls = direct_calls(&db, img, Function::new(&db, f));
        assert!(calls.windows(2).all(|w| w[0] < w[1]), "{f:#x}: {calls:x?}");
    }
}

/// Первый патч плана, который меняет `direct_calls` своей функции — на
/// отдельной базе. Байт по `SEED` может лечь в префикс REX или в
/// операнд, не трогающий ни одного вызова: тогда `direct_calls`
/// откатывается по дате, свёртка не пересчитывается, и утверждение о
/// свёртке проверяло бы пустоту. Тест целится, а не ослабляет.
fn aimed_target(file: &[u8], plan: &[PatchPlan]) -> PatchPlan {
    for &t in plan {
        let (mut scratch, img) = open(file).unwrap();
        let before = direct_calls(&scratch, img, Function::new(&scratch, t.function)).clone();
        patch(&mut scratch, t.addr, &[t.byte]).unwrap();
        let after = direct_calls(&scratch, img, Function::new(&scratch, t.function)).clone();
        if before != after {
            return t;
        }
    }
    panic!("no patch in the plan changes the direct calls of its function");
}

#[test]
fn a_patch_reexecutes_direct_calls_only_where_cfg_reran_and_the_graph_folds_once() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let file = std::fs::read(NOTEPAD).unwrap();
    let (mut db, img) = open(&file).unwrap();
    let all: Vec<u64> = functions(&db, img).clone();
    let edges_before: usize = call_graph(&db, img).callees.values().map(Vec::len).sum();
    assert!(edges_before > 100);
    let target = aimed_target(&file, &plan_patches(&db, img, 32, SEED));
    db.take_executed();

    patch(&mut db, target.addr, &[target.byte]).unwrap();
    db.take_executed();
    let mut reran_cfg = Vec::new();
    let mut reran_calls = Vec::new();
    let mut reran_sites = Vec::new();
    for &entry in &all {
        direct_calls(&db, img, Function::new(&db, entry));
        for e in db.take_executed() {
            match name(&e) {
                "cfg" => reran_cfg.push(entry),
                "direct_calls" => reran_calls.push(entry),
                "call_sites" => reran_sites.push(entry),
                // `cfg` спрашивает `is_noreturn` своих вызываемых: неподвижная
                // точка над образом пересчитывается на патче (и откатывается
                // по дате, если набор не изменился).
                "noreturn_functions" | "handler_ranges" | "is_noreturn" | "functions"
                | "discovery_split" | "hole_functions" => {}
                other => panic!("{other} re-executed for {entry:#x}"),
            }
        }
    }
    let strangers: Vec<u64> =
        reran_calls.iter().copied().filter(|e| !reran_cfg.contains(e)).collect();
    assert!(strangers.is_empty(), "direct_calls re-executed where cfg was not: {strangers:x?}");
    assert!(
        reran_sites.iter().all(|e| reran_cfg.contains(e)),
        "site scan escaped the patched CFGs"
    );
    assert!(
        reran_calls.iter().all(|e| reran_sites.contains(e)),
        "targets must derive from the site scan"
    );
    assert!(reran_calls.contains(&target.function));
    assert!(
        reran_cfg.len() * 2 < all.len(),
        "cfg re-executed for {} of {}",
        reran_cfg.len(),
        all.len()
    );

    // Патч может открыть новую функцию — её `direct_calls` считается впервые,
    // законно; снимаем до сверки свёртки.
    let after = functions(&db, img).clone();
    for &entry in after.iter().filter(|e| !all.contains(e)) {
        direct_calls(&db, img, Function::new(&db, entry));
    }
    db.take_executed();
    call_graph(&db, img);
    let names: Vec<String> = db.take_executed().iter().map(|e| name(e).to_owned()).collect();
    assert_eq!(names, ["call_graph"], "the fold re-executed more than itself");
    eprintln!(
        "patch at {:#x} in {:#x}: {} functions; re-executed cfg / direct_calls: {} / {}",
        target.addr,
        target.function,
        all.len(),
        reran_cfg.len(),
        reran_calls.len()
    );
}
