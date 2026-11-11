//! `noreturn` на корпусе: вывод VectRE ([`noreturn_functions`]) против
//! флага `never` процедур PDB.
//!
//! - **Полнота:** каждая найденная процедура, которую PDB помечает
//!   `never` (`__declspec(noreturn)`, `l_noret` в lua), выведена.
//! - **Точность:** выведенное сверх PDB — только переходник импорта
//!   (`jmp [ячейка]` в `exit`/`longjmp`/…: у него нет процедуры в PDB) или
//!   функция из [`noreturn_by_source`] — не возвращается по исходнику, но
//!   объявлена без `noreturn` (`int luaL_error(...)` возвращает
//!   `lua_error(L)`, который не возвращается). Прочее — безымянный fail.

mod common;
use common::corpus::*;

use std::collections::BTreeSet;

use vect_db::queries::{Function, cfg, functions, noreturn_functions};
use vect_disasm::{Disassembler, Flow};
use vect_symbols::{pdb_functions, pdb_signatures};

/// Не возвращаются по исходнику lua 5.4.7, хотя объявлены с типом:
/// каждая кончается `return lua_error(L)`/`luaL_error(...)` или
/// `luaG_*error`.
fn noreturn_by_source(name: &str) -> bool {
    matches!(
        name,
        "lua_error"
            | "luaL_error"
            | "luaL_argerror"
            | "luaL_typeerror"
            | "luaB_error"
            | "tag_error"
            | "interror"
            | "lstop"
    )
}

#[test]
fn inferred_noreturn_matches_the_pdb_on_the_corpus() {
    let mut failures: Vec<String> = Vec::new();
    for (exe, pdb) in corpus_pairs() {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let image = img.parsed(&db);
        let base = image.base();
        let dis = Disassembler::new(image.bits()).unwrap();
        let pdb_bytes = std::fs::read(&pdb).unwrap();
        let declared: BTreeSet<u64> = pdb_signatures(&pdb_bytes, base)
            .unwrap()
            .iter()
            .filter(|s| s.noreturn)
            .map(|s| s.addr)
            .collect();
        let names: std::collections::BTreeMap<u64, String> = pdb_functions(&pdb_bytes, base)
            .unwrap()
            .into_iter()
            .map(|f| (f.addr, f.name))
            .collect();
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let ours: BTreeSet<u64> = noreturn_functions(&db, img).iter().copied().collect();
        let name_of = |a: u64| names.get(&a).cloned().unwrap_or_else(|| format!("{a:#x}"));

        for &a in declared.iter().filter(|a| found.contains(a) && !ours.contains(a)) {
            failures.push(format!("{name}: {} is noreturn in the PDB, not inferred", name_of(a)));
        }
        for &a in ours.iter().filter(|a| !declared.contains(a)) {
            let thunk = image.bytes_at(a, dis.max_insn_len().min(6)).is_some_and(|b| {
                let d = dis.decode_insn(&b, a);
                d.flow == Flow::IndirectJump && d.mem_ref.is_some_and(|s| !image.is_executable(s))
            });
            let by_source =
                names.get(&a).is_some_and(|n| noreturn_by_source(n.trim_start_matches('_')));
            if !(thunk || by_source) {
                failures.push(format!("{name}: {} inferred noreturn, unexplained", name_of(a)));
            }
        }
        eprintln!(
            "{name}: found {}, noreturn inferred {}, declared {}",
            found.len(),
            ours.len(),
            declared.len()
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Форма, ради которой модель заведена: `body` из `lua-x86-O2`, выходы с
/// ошибкой упакованы подряд (`0x4180c5`, `cd`, `d8`, `e0`) — каждый
/// кончается своим вызовом, без дуги в следующий.
#[test]
fn packed_error_exits_of_lua_x86_o2_body_are_separate() {
    let exe = corpus_dir().join("build").join("lua-x86-O2.exe");
    let Ok(file) = std::fs::read(&exe) else {
        vect_image::test_input::missing(format_args!("{} not present", exe.display()));
        return;
    };
    let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
    let (db, img) = vect_db::open(&file).unwrap();
    let base = img.parsed(&db).base();
    let body = pdb_functions(&pdb, base)
        .unwrap()
        .into_iter()
        .find(|f| f.name.trim_start_matches('_') == "body")
        .expect("body in the PDB");
    let g = cfg(&db, img, Function::new(&db, body.addr));
    let exits: Vec<u64> = [0x4180c5, 0x4180cd, 0x4180d8, 0x4180e0]
        .into_iter()
        .filter(|&a| g.block_at(a).is_some_and(|id| g.block(id).start == a))
        .collect();
    assert!(!exits.is_empty(), "the packed error exits start blocks");
    for a in exits {
        let b = g.block(g.block_at(a).unwrap());
        assert!(b.succs.is_empty(), "{a:#x}: an error exit has no successor, got {:?}", b.succs);
    }
}

/// System32: ни один экспорт, который очевидно возвращается, не выведен,
/// а `ExitProcess` kernel32 — выведен.
#[test]
fn system_dlls_keep_returning_exports() {
    let path = r"C:\Windows\System32\kernel32.dll";
    let Ok(file) = std::fs::read(path) else {
        vect_image::test_input::missing(format_args!("{path}: not present"));
        return;
    };
    let (db, img) = vect_db::open(&file).unwrap();
    let ours: BTreeSet<u64> = noreturn_functions(&db, img).iter().copied().collect();
    let export =
        |n: &str| img.parsed(&db).exports_slice().iter().find(|e| e.name == n).map(|e| e.addr);
    assert!(export("ExitProcess").is_some_and(|a| ours.contains(&a)), "ExitProcess");
    for n in
        ["GetLastError", "Sleep", "CreateFileW", "HeapAlloc", "GetProcAddress", "RaiseException"]
    {
        if let Some(a) = export(n) {
            assert!(!ours.contains(&a), "{n} inferred noreturn");
        }
    }
}

/// `summarize` (один спуск, инструкции из того же декодирования) отвечает
/// так же, как `exit_summary` над отдельно построенным CFG, — на каждой
/// функции каждого lua корпуса.
#[test]
fn single_pass_summaries_equal_two_pass_ones_on_lua() {
    use vect_analysis::{NoReturnTargets, exit_summary, recover_cfg_with, summarize};
    use vect_db::PageSource;
    use vect_db::queries::{disassembler, noreturn_slots};
    for (exe, _) in corpus_pairs() {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        if !name.starts_with("lua-") {
            continue;
        }
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let dis = disassembler(img.parsed(&db).bits());
        let code = PageSource::new(&db, img);
        let exits =
            NoReturnTargets { functions: &[], slots: noreturn_slots(&db, img), self_exit: None };
        for &f in functions(&db, img) {
            let cfg = recover_cfg_with(&code, &dis, f, None, &exits);
            let two = exit_summary(&code, &dis, &cfg, &exits);
            assert_eq!(summarize(&code, &dis, f, None, &exits), two, "{name} {f:#x}");
        }
    }
}
