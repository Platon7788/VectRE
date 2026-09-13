//! Оракул кадра: каждое «SP + k» из `frame` равно `STACK + k` при исполнении
//! SSA на 8 состояниях — по всем функциям корпуса из PDB. И перечень
//! `FrameUnbalanced` по бинарям: ожидание — только динамические кадры.

mod common;
use common::corpus::*;

use vect_analysis::oracle2::{FUEL, STACK, seed_machine};
use vect_db::queries::{Function, image_map, vir_low, vir_ssa};
use vect_db::{ImageInput, frame};
use vect_decomp::DiagnosticKind;
use vect_decomp::frame::{Rel, check_frame};
use vect_symbols::{PdbFunction, pdb_modules};
use vect_vir_interp::states::states;

const STATES: usize = 8;

/// Верхняя граница числа несбалансированных функций корпуса (модули корпуса,
/// не CRT) на бинарь. Заполняется первым замером; регресс — красный.
///
/// Ни одной записи здесь не соответствует ошибка `check_frame` (несовпадение
/// оракула с исполнением) — только диагностики `FrameUnbalanced`, и у каждой
/// измеренной причина одна из трёх, ни одна не в `frame.rs`:
///
/// 1. **`.pdata`-фрагменты.** `function_bounds` считает каждую запись
///    `UNW_FLAG_CHAININFO` отдельной функцией (известная неточность B0,
///    журнал, задача 5) — CFG обрывается посреди тела по границе фрагмента,
///    до настоящего `ret`, и `frame` честно говорит «нет Return»:
///    `arrays-x64-O2.exe` (`fill_squares`, `sum`), `goto-x64-O2.exe`
///    (`find_pair`), `recursion-x64-O2.exe` (`ackermann`).
/// 2. **Хвостовой вызов.** `return f(a, b)` через указатель на функцию МСVC
///    компилирует в `jmp` без явного `ret`: `fptr-x64-O1.exe`/`-O2.exe`
///    (`apply`, `apply_ptr`).
/// 3. **Самоочищающийся вызов.** Статический хелпер (в т.ч. `_allmul`-подобные
///    во время выполнения арифметики над 64-битными числами на x86) сам
///    снимает со стека не только свои явные аргументы, а весь блок,
///    положенный вызывающим (`ret 0x10` вместо ожидаемых по числу
///    явных `push` восьми байт) — по байтам вызывающего этого не видно,
///    только заглянув в тело вызываемого (межпроцедурный анализ вне области
///    этой стадии). Модель кадра внутрипроцедурна и здесь совпадает с
///    допущением `Machine::run_ssa`/лифтера про `Call` (SP восстанавливается
///    явной операцией построителя, как при обычном `cdecl`):
///    `bits-x86-O1.exe`/`-O2.exe`/`-Od.exe` (`mix64`), `calls-x86-O1.exe`/
///    `-O2.exe`/`-Od.exe` (`three`, `(long long)a*b*c`), `structs-x86-Od.exe`
///    (`fill`, деление 64-битного индекса).
///
/// В `lua-*` то же самое, помноженное на объём (735–1086 функций на бинарь):
/// доминирует «нет Return» (хвостовые вызовы часты в стиле Lua, плюс
/// `luaV_execute` — диспетчер по таблице переходов, как `trap_flatten`/
/// `trap_vm` из ловушек) и «адрес получен из SP, но смещение потеряно» —
/// `rep movsq`/`movsb` копирует стек-структуры (`swapexps` и подобные):
/// счётчик компилятор задаёт константой, но лифтер строит цикл, и
/// SP-относительный указатель в теле цикла становится `Indexed`, а на входе
/// цикла (φ) сходится с `Known` до цикла — `Known` и `Indexed` в решётке не
/// сравнимы по построению (задача 2: «значение проходит их не больше одного
/// раза»), join даёт `Lost`. Это не даёт неверных `Known`-значений (оракул
/// `check_frame` по всему корпусу — 1 536 882 проверенных значения — не
/// нашёл ни одного расхождения), только честную осторожность там, где кадр
/// не может назвать имя.
const UNBALANCED_CEILING: &[(&str, usize)] = &[
    ("arrays-x64-O2.exe", 2),
    ("bits-x86-O1.exe", 1),
    ("bits-x86-O2.exe", 1),
    ("bits-x86-Od.exe", 1),
    ("calls-x86-O1.exe", 1),
    ("calls-x86-O2.exe", 1),
    ("calls-x86-Od.exe", 1),
    ("fptr-x64-O1.exe", 2),
    ("fptr-x64-O2.exe", 2),
    ("goto-x64-O2.exe", 1),
    ("lua-x64-O2.exe", 160),
    ("lua-x64-Od.exe", 3),
    ("lua-x86-O2.exe", 76),
    ("lua-x86-Od.exe", 54),
    ("recursion-x64-O2.exe", 1),
    ("structs-x86-Od.exe", 1),
];

fn ceiling_of(name: &str) -> usize {
    UNBALANCED_CEILING.iter().find(|(n, _)| *n == name).map_or(0, |(_, c)| *c)
}

/// Правда корпуса: `Procedure`-символы PDB из модулей `.obj` этого бинаря —
/// то же самое множество, что судит `corpus_gate` (без CRT).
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

#[test]
fn every_frame_relative_value_is_sp_plus_k_when_executed() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut ceiling_violations: Vec<String> = Vec::new();
    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let is_trap = name.starts_with("traps-");

        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let truth = corpus_truth(&exe, &pdb_bytes, base);
        assert!(!truth.is_empty(), "{}: no corpus procedures in the PDB", exe.display());

        let mut functions = 0usize;
        let mut checked_values = 0usize;
        let mut unbalanced: Vec<String> = Vec::new();

        for pf in &truth {
            let f = Function::new(&db, pf.addr);
            let fr = frame(&db, img, f);
            // Пустой `rel` — функция отказана (лифтер или построитель SSA),
            // и оракулу нечего сверять: не её отказ проверяют эти ворота.
            if fr.value.rel.is_empty() {
                continue;
            }
            functions += 1;

            let ssa = vir_ssa(&db, img, f).as_ref().expect("непустой rel — SSA построена");
            let lifted = vir_low(&db, img, f);
            for st in &states()[..STATES] {
                let mut m = seed_machine(st, bits, Some(image_map(&db, img)));
                let (_, values) = m.run_ssa_values(ssa, lifted.entry, lifted.end, FUEL);
                checked_values += fr
                    .value
                    .rel
                    .iter()
                    .zip(values.iter())
                    .filter(|(r, v)| matches!(r, Rel::Known(_)) && v.is_some())
                    .count();
                let bad = check_frame(&fr.value, &values, STACK, bits);
                assert!(bad.is_empty(), "{name} {:#x}: {bad:?}", pf.addr);
            }

            let reasons: Vec<&str> = fr
                .diagnostics
                .iter()
                .filter(|d| d.kind == DiagnosticKind::FrameUnbalanced)
                .map(|d| d.message.as_str())
                .collect();
            if !reasons.is_empty() {
                unbalanced.push(format!("{} ({:#x}): {reasons:?}", pf.name, pf.addr));
            }
        }

        eprintln!(
            "{name}: functions {functions}, checked values {checked_values}, unbalanced {}: {unbalanced:?}",
            unbalanced.len()
        );
        if !is_trap {
            let ceiling = ceiling_of(&name);
            if unbalanced.len() > ceiling {
                ceiling_violations.push(format!(
                    "{name}: {} unbalanced > ceiling {ceiling}: {unbalanced:?}",
                    unbalanced.len()
                ));
            }
        }
    }
    assert!(ceiling_violations.is_empty(), "{ceiling_violations:#?}");
}
