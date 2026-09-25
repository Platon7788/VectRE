//! Замер читаемости печати C на lua (DQ-1/DQ-20): строки и копии
//! `a = b;` (присваивание переменной переменной) по функциям корпуса.
//! Не ворота — журнал: `cargo test -p vect-db --release --test
//! out_of_ssa_metrics -- --ignored --nocapture`.

mod common;
use common::corpus::*;

use vect_db::decompile;
use vect_db::queries::{Function, functions};
use vect_symbols::pdb_modules;

/// Строка — копия переменной в переменную: `    x = y;`.
fn is_copy_line(line: &str) -> bool {
    let t = line.trim();
    let Some(body) = t.strip_suffix(';') else { return false };
    let Some((l, r)) = body.split_once(" = ") else { return false };
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    ident(l) && ident(r)
}

#[test]
#[ignore = "замер: строки и копии C на lua"]
fn lua_c_lines_and_copies_are_journaled() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    for bin in ["lua-x64-O2.exe", "lua-x64-Od.exe", "lua-x86-O2.exe", "lua-x86-Od.exe"] {
        let exe = corpus_dir().join("build").join(bin);
        let pe = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&pe).unwrap();
        let base = img.parsed(&db).base();
        let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
        let objects = corpus_objects(&exe);
        let found: std::collections::BTreeSet<u64> = functions(&db, img).iter().copied().collect();
        let mut funcs: Vec<(String, u64)> = pdb_modules(&pdb, base)
            .unwrap()
            .into_iter()
            .filter(|m| objects.contains(&module_file(&m.name)))
            .flat_map(|m| m.functions)
            .map(|f| (f.name.trim_start_matches('_').to_string(), f.addr))
            .filter(|(_, a)| found.contains(a))
            .collect();
        funcs.sort_by_key(|(_, a)| *a);
        funcs.dedup_by_key(|(_, a)| *a);
        let mut lines = 0u64;
        let mut copies = 0u64;
        let mut per_fn: Vec<u64> = Vec::new();
        let mut not_done = 0usize;
        let mut oossa_diag = 0usize;
        let mut top: Vec<(u64, u64, String)> = Vec::new();
        for (name, addr) in &funcs {
            let d = decompile(&db, img, Function::new(&db, *addr));
            let text = &d.value.text;
            let l = text.lines().count() as u64;
            let c = text.lines().filter(|x| is_copy_line(x)).count() as u64;
            lines += l;
            copies += c;
            per_fn.push(c);
            not_done += usize::from(!d.done);
            oossa_diag +=
                usize::from(d.diagnostics.iter().any(|x| format!("{:?}", x.kind) == "OutOfSsa"));
            top.push((c, l, name.clone()));
        }
        per_fn.sort_unstable();
        let median = per_fn.get(per_fn.len() / 2).copied().unwrap_or(0);
        top.sort_by(|a, b| b.cmp(a));
        eprintln!(
            "{bin}: functions {}, lines {lines}, copies {copies}, median copies/fn {median}, \
             done=false {not_done}, OutOfSsa diag {oossa_diag}",
            funcs.len()
        );
        for (c, l, n) in top.iter().take(5) {
            eprintln!("  {n}: copies {c}, lines {l}");
        }
        if let Some((_, l, _)) = top.iter().find(|(_, _, n)| n == "str_find_aux") {
            let c = top.iter().find(|(_, _, n)| n == "str_find_aux").map(|t| t.0).unwrap_or(0);
            eprintln!("  str_find_aux: copies {c}, lines {l}");
        }
    }
}
