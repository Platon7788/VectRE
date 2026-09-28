//! Замер размера структурированного C (RV-H H2): `goto`, операторы High в
//! копиях хвостов и байты напечатанного C по функциям lua и kernel32.
//! Не ворота — журнал: `cargo xtask measure structure_size_metrics`.
//! Тексты `pmain` и kernel32 `0x1800066c0` пишутся в `target/structure_size/`.

mod common;
use common::corpus::*;

use vect_db::queries::{Function, functions};
use vect_db::{decompile, high, structure};
use vect_decomp::copy_stats;
use vect_symbols::pdb_modules;

/// Операторов в дереве, больше которых функция не печатается (см. `measure`).
const SKIP_PRINTED: u64 = 4_000_000;

#[derive(Default)]
struct Row {
    name: String,
    addr: u64,
    gotos: u64,
    copied: u64,
    bytes: u64,
    done: bool,
}

fn measure(db: &vect_db::Database, img: vect_db::ImageInput, name: String, addr: u64) -> Row {
    let f = Function::new(db, addr);
    let h = high(db, img, f);
    let p = structure(db, img, f);
    let cs = copy_stats(&h.value, &p.value);
    // Печать без предела байт падала на дереве с миллионами операторов
    // (до RV-H H2: 64 ГиБ на одну строку). Такое дерево не печатается —
    // в строке остаётся число операторов.
    if cs.printed > SKIP_PRINTED {
        eprintln!(
            "  {name} {addr:#x}: {} statements printed, {} copied - not printed",
            cs.printed,
            cs.copied()
        );
        return Row { name, addr, gotos: cs.gotos, copied: cs.copied(), bytes: 0, done: false };
    }
    let d = decompile(db, img, f);
    Row {
        name,
        addr,
        gotos: cs.gotos,
        copied: cs.copied(),
        bytes: d.value.text.len() as u64,
        done: d.done,
    }
}

fn report(tag: &str, rows: &mut [Row]) {
    let sum = |f: fn(&Row) -> u64| rows.iter().map(f).sum::<u64>();
    eprintln!(
        "{tag}: functions {}, goto {}, copied stmts {}, C bytes {}, done=false {}",
        rows.len(),
        sum(|r| r.gotos),
        sum(|r| r.copied),
        sum(|r| r.bytes),
        rows.iter().filter(|r| !r.done).count()
    );
    rows.sort_by(|a, b| b.copied.cmp(&a.copied).then(b.bytes.cmp(&a.bytes)));
    for r in rows.iter().take(8).filter(|r| r.copied > 0) {
        eprintln!(
            "  copies {:>8}  bytes {:>10}  goto {:>3}  {} {:#x}",
            r.copied, r.bytes, r.gotos, r.name, r.addr
        );
    }
    rows.sort_by(|a, b| b.gotos.cmp(&a.gotos).then(b.bytes.cmp(&a.bytes)));
    for r in rows.iter().take(5).filter(|r| r.gotos > 0) {
        eprintln!(
            "  goto   {:>10}  copies {:>8}  bytes {:>8}  {} {:#x}",
            r.gotos, r.copied, r.bytes, r.name, r.addr
        );
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.bytes));
    for r in rows.iter().take(5) {
        eprintln!(
            "  bytes  {:>10}  copies {:>8}  goto {:>3}  {} {:#x}",
            r.bytes, r.copied, r.gotos, r.name, r.addr
        );
    }
}

fn dump(db: &vect_db::Database, img: vect_db::ImageInput, file: &str, addr: u64) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/structure_size");
    let _ = std::fs::create_dir_all(&dir);
    let d = decompile(db, img, Function::new(db, addr));
    let _ = std::fs::write(dir.join(file), &d.value.text);
}

#[test]
#[ignore = "замер: goto, копии хвостов и байты C на lua и kernel32"]
fn structure_size_is_journaled() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(inner)
        .unwrap()
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn inner() {
    let mut all: Vec<Row> = Vec::new();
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
        let mut rows: Vec<Row> = funcs.into_iter().map(|(n, a)| measure(&db, img, n, a)).collect();
        if let Some(r) = rows.iter().find(|r| r.name == "pmain") {
            dump(&db, img, &format!("{bin}.pmain.c"), r.addr);
        }
        report(bin, &mut rows);
        all.extend(rows.into_iter().map(|r| Row { name: format!("{bin} {}", r.name), ..r }));
    }
    report("lua total", &mut all);

    let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
    let Ok(pe) = std::fs::read(path) else {
        eprintln!("kernel32.dll: not present on this host");
        return;
    };
    let (db, img) = vect_db::open(&pe).unwrap();
    let entries: Vec<u64> = functions(&db, img).clone();
    let mut rows: Vec<Row> =
        entries.iter().map(|&a| measure(&db, img, format!("sub_{a:X}"), a)).collect();
    dump(&db, img, "kernel32.0x1800066c0.c", 0x1_8000_66c0);
    report("kernel32", &mut rows);
}

/// Одна функция: `VECTRE_C_OF="lua-x64-O2.exe pmain"` печатает её C (с числом
/// `goto` и копий) и сверяет дерево с High на 32 состояниях, как оракул 2″
/// (исход, `rax`, первый расходящийся байт памяти) — для разбора одного
/// случая. Бинарь — имя в `corpus/build` или абсолютный путь к образу
/// (kernel32), функция — имя из PDB или адрес `0x…`.
#[test]
#[ignore = "печать одной функции: VECTRE_C_OF=\"<bin> <func>\""]
fn c_of_one_corpus_function() {
    let Ok(spec) = std::env::var("VECTRE_C_OF") else { return };
    let (bin, func) = spec.split_once(' ').expect("\"<bin> <func>\"");
    // Бинарь корпуса по имени или путь к образу (`C:\Windows\…\kernel32.dll`).
    let exe = if std::path::Path::new(bin).is_absolute() {
        std::path::PathBuf::from(bin)
    } else {
        corpus_dir().join("build").join(bin)
    };
    let pe = std::fs::read(&exe).unwrap();
    let (db, img) = vect_db::open(&pe).unwrap();
    let base = img.parsed(&db).base();
    // Имя из PDB или адрес `0x…`.
    let addr = match func.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).expect("hex address"),
        None => {
            let pdb = std::fs::read(exe.with_extension("pdb")).unwrap();
            vect_symbols::pdb_functions(&pdb, base)
                .unwrap()
                .into_iter()
                .find(|f| f.name.trim_start_matches('_') == func)
                .unwrap_or_else(|| panic!("{func}: not in the PDB"))
                .addr
        }
    };
    let r = measure(&db, img, func.to_owned(), addr);
    let d = decompile(&db, img, Function::new(&db, addr));
    eprintln!("{}\n// goto {} copied {} bytes {}", d.value.text, r.gotos, r.copied, r.bytes);
    // Дерево против High на 32 состояниях генератора, как оракул 2″
    // (`structure_gate`): исход и rax, где они расходятся.
    let f = Function::new(&db, addr);
    let h = high(&db, img, f);
    let st = structure(&db, img, f);
    let lifted = vect_db::queries::vir_low(&db, img, f);
    let bits = img.parsed(&db).bits();
    let image = vect_db::queries::image_map(&db, img);
    let rax = vect_ir::Varnode::reg(0, 8);
    for (i, s) in vect_vir_interp::states::states().iter().take(32).enumerate() {
        let mut mh = vect_analysis::oracle2::seed_machine(s, bits, Some(image));
        let mut mt = vect_analysis::oracle2::seed_machine(s, bits, Some(image));
        let a = vect_decomp::eval_high(&mut mh, &h.value, lifted.entry, lifted.end);
        let b = vect_decomp::eval_structure(&mut mt, &st.value, &h.value, lifted.entry, lifted.end);
        let (ra, rb) = (mh.read(&rax).unwrap_or(0), mt.read(&rax).unwrap_or(0));
        if format!("{a:?}") != format!("{b:?}") || ra != rb {
            eprintln!("// state #{i}: High {a:?} rax {ra:#x}; tree {b:?} rax {rb:#x}");
        }
        if mh.overlay() != mt.overlay() {
            let at = mh
                .overlay()
                .keys()
                .chain(mt.overlay().keys())
                .copied()
                .filter(|k| mh.overlay().get(k) != mt.overlay().get(k))
                .min();
            eprintln!("// state #{i}: memory differs first at {at:x?}");
        }
    }
}
