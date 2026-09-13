//! Запрос `frame` (B1, задача 3): кадр настоящей функции корпуса, по имени
//! из PDB — сбалансированный `two` из `calls-x64-Od.exe` (два домашних
//! слота), и ловушка `trap_callpop`, у которой нет обязательства сойтись, но
//! есть обязательство ответить без паники.

mod common;
use common::corpus::corpus_dir;

use vect_db::frame;
use vect_db::queries::Function;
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
