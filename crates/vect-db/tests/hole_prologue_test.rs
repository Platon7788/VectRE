//! F24 `hole_prologue`: функция, которую никто не зовёт из найденного кода,
//! находится по строгому прологу за заполнителем — поздней затравкой, после
//! обхода; функция, до которой обход дошёл, своим источником остаётся
//! обход; мусор с прологом не проходит проверку кода; ответ не зависит от
//! прогона.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use vect_db::FunctionSource;
use vect_db::queries::{functions, hole_functions};

// mov edi,edi; push ebp; mov ebp,esp; pop ebp; ret
const HOT: [u8; 7] = [0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3];

/// `.text`: f (+0, вход) зовёт g (+0x10); h (+0x20) никто не зовёт; мусор
/// (+0x30) с прологом и `aaa`.
fn text() -> Vec<u8> {
    // f: push ebp; mov ebp,esp; call g; pop ebp; ret
    let mut t = vec![0x55, 0x8B, 0xEC, 0xE8];
    t.extend((0x10_i32 - 8).to_le_bytes());
    t.extend([0x5D, 0xC3]);
    t.resize(0x10, 0xCC);
    t.extend(HOT);
    t.resize(0x20, 0xCC);
    t.extend(HOT);
    t.resize(0x30, 0xCC);
    // push ebp; mov ebp,esp; aaa; ret — `aaa` компилятор не выпускает.
    t.extend([0x55, 0x8B, 0xEC, 0x37, 0xC3]);
    t
}

fn image() -> Vec<u8> {
    let mut file = pe_fixture::x86().with_text(text()).build();
    let pe = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
    file[pe + 0x28..pe + 0x2C].copy_from_slice(&pe_fixture::TEXT_RVA.to_le_bytes());
    file
}

#[test]
fn an_uncalled_function_behind_padding_is_found_late_and_named_so() {
    let (db, img) = vect_db::open(&image()).expect("open fixture");
    let text = img.parsed(&db).base() + u64::from(pe_fixture::TEXT_RVA);
    let (f, g, h) = (text, text + 0x10, text + 0x20);
    assert_eq!(functions(&db, img), &[f, g, h], "not the junk at +0x30");
    assert_eq!(hole_functions(&db, img), &[h]);
    let sources = vect_db::function_sources(&db, img);
    assert_eq!(
        sources,
        vec![(f, FunctionSource::Entry), (g, FunctionSource::Call), (h, FunctionSource::Holes)]
    );
    assert_eq!(FunctionSource::Holes.key(), "hole_prologue");
    assert_eq!(vect_db::discovery_sources(&db, img).holes, 1);
}

#[test]
fn late_seeds_give_the_same_answer_on_every_run() {
    let runs: Vec<(Vec<u64>, Vec<u64>)> = (0..3)
        .map(|_| {
            let (db, img) = vect_db::open(&image()).expect("open fixture");
            (functions(&db, img).clone(), hole_functions(&db, img).clone())
        })
        .collect();
    assert!(runs.windows(2).all(|w| w[0] == w[1]), "{runs:x?}");
}

mod common;
use common::corpus::{corpus_objects, corpus_pairs, module_file};

/// Корпус MSVC без PDB (`vect_db::open` байтов — PDB не читается): каждая
/// функция, которую добавил `hole_prologue`, — процедура PDB с тем же
/// началом (ложных — ноль), и полнота по модулям корпуса не падает.
#[test]
fn on_the_corpus_every_hole_function_is_a_pdb_procedure() {
    let mut rows = Vec::new();
    for (exe, pdb) in corpus_pairs() {
        let (db, img) = vect_db::open(&std::fs::read(&exe).unwrap()).unwrap();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let all: std::collections::BTreeSet<u64> =
            vect_symbols::pdb_functions(&pdb_bytes, base).unwrap().iter().map(|f| f.addr).collect();
        let objects = corpus_objects(&exe);
        let truth: std::collections::BTreeSet<u64> = vect_symbols::pdb_modules(&pdb_bytes, base)
            .unwrap()
            .iter()
            .filter(|m| objects.contains(&module_file(&m.name)))
            .flat_map(|m| m.functions.iter().map(|f| f.addr))
            .collect();
        let found: std::collections::BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let holes = hole_functions(&db, img);
        // Вне PDB законен только thunk импорта (`jmp [IAT]`), который видно
        // лишь из функции, найденной поздно: то же правило, что у
        // `corpus_gate` (`is_explained`); PDB thunk процедурой не держит.
        let image = img.parsed(&db);
        let dis = vect_disasm::Disassembler::new(image.bits()).unwrap();
        let thunk = |a: u64| {
            let d = dis.decode_at(&image.bytes_at(a, 16).unwrap_or_default(), a);
            d.flow == vect_disasm::Flow::IndirectJump
                && d.mem_ref
                    .is_some_and(|s| !image.is_executable(s) && image.bytes_at(s, 1).is_some())
        };
        let thunks = holes.iter().filter(|&&a| !all.contains(&a) && thunk(a)).count();
        let false_holes: Vec<String> = holes
            .iter()
            .filter(|&&a| !all.contains(&a) && !thunk(a))
            .map(|a| format!("{a:#x}"))
            .collect();
        let before: std::collections::BTreeSet<u64> =
            found.iter().copied().filter(|a| holes.binary_search(a).is_err()).collect();
        let recall = |s: &std::collections::BTreeSet<u64>| {
            truth.iter().filter(|a| s.contains(a)).count() as f64 / truth.len().max(1) as f64
        };
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        eprintln!(
            "hole_prologue {name}: added {}, in the PDB {}, import thunks {thunks}, false {}; corpus recall {:.4} -> {:.4}",
            holes.len(),
            holes.len() - false_holes.len() - thunks,
            false_holes.len(),
            recall(&before),
            recall(&found)
        );
        rows.push((name, false_holes));
    }
    let bad: Vec<_> = rows.into_iter().filter(|(_, f)| !f.is_empty()).collect();
    assert!(bad.is_empty(), "hole_prologue functions that are no PDB procedure: {bad:?}");
}
