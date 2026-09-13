//! Ворота корпуса: функции, найденные VectRE, против PDB.
//!
//! Правда — `Procedure`-символы PDB, но только из модулей корпуса: `.obj`
//! наших исходников (`cond.obj`; для lua — `lapi.obj`, `lvm.obj`, …). CRT
//! приходит в exe из `MSVCRT.lib` со своими процедурами; они в PDB тоже есть,
//! и их recall печатается для сведения, но не судится: это чужой код, и его
//! доля в маленьком exe больше нашей. Обратное — найденное, чего нет в PDB
//! (по всем модулям), — судится по-другому: каждый такой адрес обязан быть
//! объясним (thunk импорта, начало диапазона `.pdata`), иначе это
//! выдуманная функция, и ворота падают с адресом и первой инструкцией.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vect_db::call_graph;
use vect_db::queries::functions;
use vect_disasm::{Decoded, Disassembler, Flow};
use vect_image::Image;
use vect_symbols::{PdbFunction, pdb_functions, pdb_modules};

/// Порог recall по модулям корпуса — на каждом бинаре.
const GATE: f64 = 0.99;

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("corpus")
}

/// Все `corpus/build/*.exe` с соседним `.pdb`, по имени.
fn corpus_pairs() -> Vec<(PathBuf, PathBuf)> {
    let build = corpus_dir().join("build");
    let Ok(entries) = std::fs::read_dir(&build) else { return Vec::new() };
    let mut out: Vec<(PathBuf, PathBuf)> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("exe"))
        .filter_map(|exe| {
            let pdb = exe.with_extension("pdb");
            pdb.is_file().then_some((exe, pdb))
        })
        .collect();
    out.sort();
    out
}

/// Имена `.obj` корпуса для бинаря `<name>-<arch>-<opt>.exe`: `<name>.obj`,
/// а для lua — по одному на каждый `corpus/src/lua-5.4.7/src/*.c`.
fn corpus_objects(exe: &Path) -> BTreeSet<String> {
    let stem = exe.file_stem().unwrap().to_str().unwrap();
    let name = stem.split('-').next().unwrap();
    if name == "lua" {
        std::fs::read_dir(corpus_dir().join("src").join("lua-5.4.7").join("src"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("c"))
            .map(|p| format!("{}.obj", p.file_stem().unwrap().to_str().unwrap()).to_lowercase())
            .collect()
    } else {
        BTreeSet::from([format!("{name}.obj")])
    }
}

/// Имя файла модуля PDB в нижнем регистре: `D:\…\cond.obj` → `cond.obj`.
fn module_file(name: &str) -> String {
    name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase()
}

/// Найденное сверх PDB, которое там и не должно значиться процедурой:
///
/// - thunk импорта — `jmp qword [rip+IAT]` (x64) или `jmp dword [IAT]`
///   (x86): переход по слоту таблицы импорта, которая лежит в данных;
/// - начало диапазона `.pdata`: фрагмент функции с собственной записью
///   (`UNW_FLAG_CHAININFO`) — `function_bounds` считает каждую запись
///   функцией, и это известная неточность, которую решает стадия B
///   (журнал, задача 5);
/// - цель прямого `call`: у вызванного есть адрес возврата, и это функция
///   по определению обнаружения, даже если PDB её не выделяет — так
///   написанный руками `_dtol3` из CRT x86 зовёт `call` собственную метку
///   `+0x48`.
fn is_explained(image: &Image, called: &BTreeSet<u64>, d: &Decoded) -> bool {
    let thunk = d.flow == Flow::IndirectJump
        && d.mem_ref
            .is_some_and(|slot| !image.is_executable(slot) && image.bytes_at(slot, 1).is_some());
    thunk || called.contains(&d.addr) || image.function_bounds().iter().any(|b| b.start == d.addr)
}

struct Recall {
    hit: usize,
    total: usize,
    misses: Vec<PdbFunction>,
}

impl Recall {
    fn of(truth: &[PdbFunction], found: &BTreeSet<u64>) -> Self {
        let misses: Vec<PdbFunction> =
            truth.iter().filter(|f| !found.contains(&f.addr)).cloned().collect();
        Self { hit: truth.len() - misses.len(), total: truth.len(), misses }
    }

    fn share(&self) -> f64 {
        if self.total == 0 { 1.0 } else { self.hit as f64 / self.total as f64 }
    }
}

#[test]
fn functions_match_the_pdb_on_every_corpus_binary() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut worst: Option<(f64, PathBuf)> = None;
    for (exe, pdb) in pairs {
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();

        let objects = corpus_objects(&exe);
        let modules = pdb_modules(&pdb_bytes, base).unwrap();
        let mut truth: Vec<PdbFunction> = modules
            .iter()
            .filter(|m| objects.contains(&module_file(&m.name)))
            .flat_map(|m| m.functions.iter().cloned())
            .collect();
        truth.sort_by_key(|f| f.addr);
        truth.dedup_by_key(|f| f.addr);
        assert!(!truth.is_empty(), "{}: no corpus procedures in the PDB", exe.display());

        let all = pdb_functions(&pdb_bytes, base).unwrap();
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();

        let ours = Recall::of(&truth, &found);
        let raw = Recall::of(&all, &found);
        let truth_addrs: BTreeSet<u64> = all.iter().map(|f| f.addr).collect();
        let extras: Vec<u64> = found.iter().copied().filter(|a| !truth_addrs.contains(a)).collect();
        let extra = extras.len();
        // Точность: всё, что найдено сверх PDB, обязано объясняться.
        let image = img.parsed(&db);
        let dis = Disassembler::new(image.bits()).unwrap();
        let called: BTreeSet<u64> =
            call_graph(&db, img).callees.values().flatten().copied().collect();
        let unexplained: Vec<String> = extras
            .iter()
            .filter_map(|&a| {
                let d = dis.decode_at(image.bytes_at(a, 16).unwrap_or(&[]), a);
                (!is_explained(image, &called, &d)).then(|| format!("{a:#x} `{}`", d.text))
            })
            .collect();
        assert!(
            unexplained.is_empty(),
            "{}: found beyond the PDB and not a thunk or a .pdata start: {unexplained:?}",
            exe.display()
        );
        eprintln!(
            "{}: corpus {}/{} = {:.4}; all modules {}/{} = {:.4}; found beyond the PDB: {extra}",
            exe.file_name().unwrap().to_str().unwrap(),
            ours.hit,
            ours.total,
            ours.share(),
            raw.hit,
            raw.total,
            raw.share()
        );
        for m in &ours.misses {
            eprintln!("    miss {:#x} len {} {}", m.addr, m.len, m.name);
        }
        let share = ours.share();
        if worst.as_ref().is_none_or(|(w, _)| share < *w) {
            worst = Some((share, exe.clone()));
        }
    }
    let (worst, at) = worst.unwrap();
    assert!(worst >= GATE, "worst recall {worst:.4} < {GATE} on {}", at.display());
}
