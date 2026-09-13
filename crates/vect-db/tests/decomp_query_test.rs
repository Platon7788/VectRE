//! Запрос `frame` (B1, задача 3): кадр настоящей функции корпуса, по имени
//! из PDB — сбалансированный `two` из `calls-x64-Od.exe` (два домашних
//! слота), и ловушка `trap_callpop`, у которой нет обязательства сойтись, но
//! есть обязательство ответить без паники. Задача 3b: снятие аргументов
//! вызываемым доходит до кадра — `three` из `calls-x86-Od.exe` зовёт CRT
//! `_allmul` (`ret 16`) и теперь сбалансирован; SSA рекурсивной функции
//! строится (зависимость от Low вызываемых — не цикл).

mod common;
use common::corpus::corpus_dir;

use vect_db::frame;
use vect_db::queries::{Function, call_purges, stack_purge, vir_ssa};
use vect_decomp::frame::SlotKind;
use vect_symbols::pdb_functions;

/// Адрес функции `name` по PDB — без ведущего подчёркивания декорации x86.
fn addr_of(pdb: &[u8], base: u64, name: &str) -> u64 {
    pdb_functions(pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name}: not in the PDB"))
        .addr
}

#[test]
fn frame_of_two_in_calls_x64_is_balanced_with_two_home_slots() {
    let exe = corpus_dir().join("build").join("calls-x64-Od.exe");
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, "two");

    let fr = frame(&db, img, Function::new(&db, addr));
    assert!(fr.value.balanced, "{:?}", fr.diagnostics);
    assert_eq!(fr.value.purge, Some(0));
    assert!(
        fr.value.slots.iter().any(|s| s.kind == SlotKind::Home { index: 0 }),
        "{:?}",
        fr.value.slots
    );
    assert!(
        fr.value.slots.iter().any(|s| s.kind == SlotKind::Home { index: 1 }),
        "{:?}",
        fr.value.slots
    );
}

#[test]
fn frame_of_trap_callpop_answers_without_panicking() {
    let exe = corpus_dir().join("build").join("traps-x64-Od.exe");
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let addr = addr_of(&pdb, base, "trap_callpop");

    let fr = frame(&db, img, Function::new(&db, addr));
    // `call $+5; pop rax; add rax,8; jmp rax` — не обязан сойтись; здесь важно
    // только, что ядро ответило, а не запаниковало.
    eprintln!(
        "trap_callpop: done={}, purge={:?}, diagnostics={:?}",
        fr.done, fr.value.purge, fr.diagnostics
    );
}

/// `calls-x86-Od.exe`: CRT-хелпер `_allmul` кончается `ret 16` —
/// `stack_purge == Some(16)`; `three` зовёт его дважды, и обе точки вызова
/// в `call_purges(three)` — по 16; кадр `three` сбалансирован (в задаче 3
/// он был «SP перед ret смещён на −32»), `purge == 0`, у обоих
/// `CallSite.purge == 16`.
#[test]
fn three_in_calls_x86_is_balanced_once_allmul_is_known_to_pop_sixteen_bytes() {
    let exe = corpus_dir().join("build").join("calls-x86-Od.exe");
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let allmul = addr_of(&pdb, base, "allmul");
    let three = addr_of(&pdb, base, "three");

    assert_eq!(stack_purge(&db, img, Function::new(&db, allmul)), Some(16));
    assert_eq!(stack_purge(&db, img, Function::new(&db, three)), Some(0), "three — cdecl");
    let purges = call_purges(&db, img, Function::new(&db, three));
    assert_eq!(purges.len(), 2, "{purges:?}");
    assert!(purges.values().all(|&p| p == 16), "{purges:?}");

    let fr = frame(&db, img, Function::new(&db, three));
    assert!(fr.value.balanced, "{:?}", fr.diagnostics);
    assert!(fr.done, "{:?}", fr.diagnostics);
    assert_eq!(fr.value.purge, Some(0));
    let calls: Vec<(u64, u32)> = fr.value.calls.iter().map(|c| (c.at, c.purge)).collect();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|&(at, p)| p == 16 && purges.get(&at) == Some(&16)), "{calls:?}");
}

/// `recursion-x86-Od.exe`: SSA рекурсивной функции (и взаимно рекурсивных)
/// строится — `call_purges(f)` зависит от `vir_low` вызываемых, а тот ни
/// от кого, так что `f → f` и `is_even → is_odd → is_even` — не цикл.
#[test]
fn the_ssa_of_a_recursive_function_is_built_without_a_cycle() {
    let exe = corpus_dir().join("build").join("recursion-x86-Od.exe");
    let file = std::fs::read(&exe).unwrap_or_else(|e| panic!("{}: {e}", exe.display()));
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    for name in ["factorial", "fib", "is_even", "is_odd", "ackermann", "gcd"] {
        let f = Function::new(&db, addr_of(&pdb, base, name));
        assert!(vir_ssa(&db, img, f).is_ok(), "{name}");
        assert!(call_purges(&db, img, f).is_empty(), "{name}: cdecl зовёт cdecl");
        assert!(frame(&db, img, f).value.balanced, "{name}: {:?}", frame(&db, img, f).diagnostics);
    }
}
