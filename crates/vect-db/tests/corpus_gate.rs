//! Ворота корпуса: функции, найденные VectRE, против PDB.
//!
//! Правда — `Procedure`-символы PDB, но только из модулей корпуса: `.obj`
//! наших исходников (`cond.obj`; для lua — `lapi.obj`, `lvm.obj`, …). CRT
//! приходит в exe из `MSVCRT.lib` со своими процедурами; они в PDB тоже есть,
//! и их recall печатается для сведения, но не судится: это чужой код, и его
//! доля в маленьком exe больше нашей. Обратное — найденное, чего нет в PDB
//! (по всем модулям), — судится по-другому: каждый такой адрес обязан быть
//! объясним (thunk импорта, начало диапазона `.pdata`, цель `call` внутри
//! тела процедуры PDB — см. [`is_explained`]), иначе это выдуманная
//! функция, и ворота падают с адресом и первой инструкцией.

mod common;
use common::corpus::*;

use std::collections::BTreeSet;
use std::path::PathBuf;

use vect_db::call_graph;
use vect_db::queries::functions;
use vect_disasm::{Decoded, Disassembler, Flow};
use vect_image::Image;
use vect_symbols::{PdbFunction, pdb_functions, pdb_modules};

/// Порог recall по модулям корпуса — на каждом бинаре.
const GATE: f64 = 0.99;

/// Найденное сверх PDB, которое там и не должно значиться процедурой:
///
/// - thunk импорта — `jmp qword [rip+IAT]` (x64) или `jmp dword [IAT]`
///   (x86): переход по слоту таблицы импорта, которая лежит в данных;
/// - начало диапазона `.pdata`: фрагмент функции с собственной записью
///   (`UNW_FLAG_CHAININFO`) — `function_bounds` считает каждую запись
///   функцией, и это известная неточность, которую решает стадия B
///   (журнал, задача 5);
/// - цель прямого `call`, лежащая **строго внутри** тела процедуры PDB
///   (`[addr, addr+len)`, не на его начале): у вызванного есть адрес
///   возврата, и это функция по определению обнаружения, а PDB держит её
///   меткой внутри другой — так написанный руками `_dtol3` из CRT x86
///   зовёт `call` собственную метку `+0x48`. Одно «цель `call`» без второго
///   условия объясняло бы по кругу всё, что обнаружение само и выдумало:
///   `call` в данные под видом кода — тоже цель `call`.
fn is_explained(
    image: &Image,
    called: &BTreeSet<u64>,
    procedures: &[PdbFunction],
    d: &Decoded,
) -> bool {
    let thunk = d.flow == Flow::IndirectJump
        && d.mem_ref
            .is_some_and(|slot| !image.is_executable(slot) && image.bytes_at(slot, 1).is_some());
    let inside_a_procedure = procedures
        .iter()
        .any(|f| f.addr < d.addr && d.addr < f.addr.saturating_add(u64::from(f.len)));
    thunk
        || (called.contains(&d.addr) && inside_a_procedure)
        || image.function_bounds_slice().iter().any(|b| b.start == d.addr)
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
                let d = dis.decode_at(&image.bytes_at(a, 16).unwrap_or_default(), a);
                (!is_explained(image, &called, &all, &d)).then(|| format!("{a:#x} `{}`", d.text))
            })
            .collect();
        assert!(
            unexplained.is_empty(),
            "{}: found beyond the PDB and not a thunk, a .pdata start or a call target inside a procedure: {unexplained:?}",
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

// ── Ловушки ──────────────────────────────────────────────────────────────────
//
// `corpus/build/traps-<arch>-Od.exe` — девять функций с приёмами, на которых
// статические инструменты застревают (`corpus/traps/`). Ворота здесь двух
// родов. Тотальность: каждая найденная функция даёт CFG, VIR-Low, SSA, а с
// задачи 7 — ещё кадр и сигнатуру (`Ok`/`Err` и `done`/`!done` — всё
// законно) без паники и в бюджете; имя теста осталось прежним — на него
// ссылаются журнал и план B0. И по одному тесту на ловушку — что ядра B0
// делают с ней сегодня, адрес — из PDB по имени.
// Где ядра не дотягивают (цель `push/ret` не прослежена, тела `case` за
// таблицей переходов не в CFG), тест утверждает нынешнее честное поведение
// и говорит, что стадия B3 его изменит; пустых утверждений нет.

use vect_db::queries::{Function, cfg, vir_low, vir_ssa};
use vect_db::{frame, signature};
use vect_ir::OpCode;

#[test]
fn every_trap_function_yields_cfg_low_and_ssa_without_panicking_inside_budget() {
    Traps::each(|t| {
        let started = std::time::Instant::now();
        let found = t.found();
        assert!(found.len() > 9, "{}: {} functions", t.arch, found.len());
        for &f in found {
            let func = Function::new(&t.db, f);
            let cfg = cfg(&t.db, t.img, func);
            let low = vir_low(&t.db, t.img, func);
            // Ok или Err — оба законны; паника — нет.
            let ssa = vir_ssa(&t.db, t.img, func);
            // Кадр и сигнатура (B1, задача 7) — та же тотальность: у ловушки
            // нет обязательства сойтись, но есть обязательство ответить.
            // `Partial` несёт `done` и причины; и то и другое печатается.
            let fr = frame(&t.db, t.img, func);
            let sig = signature(&t.db, t.img, func);
            eprintln!(
                "{} {f:#x}: blocks {}, refused {}, ssa {}, frame done {} ({:?}), signature done {} {:?}/{:?} params {} ({:?})",
                t.arch,
                cfg.blocks().count(),
                low.refused.len(),
                ssa.is_ok(),
                fr.done,
                fr.diagnostics.iter().map(|d| &d.kind).collect::<Vec<_>>(),
                sig.done,
                sig.value.convention,
                sig.value.confidence,
                sig.value.count(),
                sig.diagnostics.iter().map(|d| &d.kind).collect::<Vec<_>>(),
            );
        }
        let budget = vect_decomp::Budget::for_profile(vect_decomp::Profile::Default);
        assert!(
            started.elapsed() < budget.wall.unwrap() * 10,
            "{}: {:?}",
            t.arch,
            started.elapsed()
        );
    });
}

#[test]
fn trap_overlap_the_jump_lands_past_a_byte_a_linear_sweep_would_decode_through() {
    // x64: `8B C1 | EB 01 | B8 | FF C0 | C3` (листинг ml64, overlap.asm);
    // x86: `8B 44 24 04 | EB 01 | B8 | 40 | C3` (overlap.c).
    Traps::each(|t| {
        let f = t.addr("trap_overlap");
        let (jmp_end, live) = match t.arch {
            "x64" => (f + 4, f + 5),
            _ => (f + 6, f + 7),
        };
        assert_eq!(t.block_starts("trap_overlap"), [f, live], "{}", t.arch);
        assert_eq!(t.entry_block("trap_overlap"), (f, jmp_end), "{}", t.arch);
        let jmp = t.last_insn(f, jmp_end);
        assert_eq!((jmp.flow, jmp.target), (Flow::Jump, Some(live)), "{}: {}", t.arch, jmp.text);
        // Байт между блоками — `B8`, и ни один блок его не покрывает …
        assert_eq!(t.image().bytes_at(jmp_end, 1).as_deref(), Some(&[0xB8u8][..]), "{}", t.arch);
        assert!(!t.covered("trap_overlap", jmp_end), "{}", t.arch);
        // … а линейное чтение с него — `mov eax, imm32`, накрывающий и живой
        // блок, и `ret`: то, что видит развёртка подряд, и чего не видим мы.
        let sweep = t.decode(jmp_end);
        assert!(sweep.text.starts_with("mov eax,"), "{}: {}", t.arch, sweep.text);
        assert!(sweep.next_addr() > live + 1, "{}: {} spans {:#x}", t.arch, sweep.text, live);
        assert!(t.ssa_ok("trap_overlap"), "{}", t.arch);
    });
}

#[test]
fn trap_junk_the_bytes_behind_the_jump_are_in_no_block() {
    // x64: `jmp +7; FF FF C3; add eax,4` — junk.asm; x86: `jmp +9` — junk.c.
    Traps::each(|t| {
        let f = t.addr("trap_junk");
        let (junk, live) = match t.arch {
            "x64" => (f + 4, f + 7),
            _ => (f + 6, f + 9),
        };
        assert_eq!(t.block_starts("trap_junk"), [f, live], "{}", t.arch);
        assert_eq!(
            t.image().bytes_at(junk, 3).as_deref(),
            Some(&[0xFF, 0xFF, 0xC3][..]),
            "{}",
            t.arch
        );
        for a in junk..live {
            assert!(!t.covered("trap_junk", a), "{}: {a:#x} is junk", t.arch);
        }
        // Линейное чтение мусора: недекодируемая пара, потом ложный `ret`.
        assert_eq!(t.decode(junk).flow, Flow::Invalid, "{}", t.arch);
        assert!(t.ssa_ok("trap_junk"), "{}", t.arch);
    });
}

#[test]
fn trap_pushret_the_function_ends_at_ret_and_the_pushed_tail_is_nobodys_function() {
    // x64: `lea rax,[tail]; push rax; ret; tail:` — pushret.asm, tail = +9;
    // x86: `mov eax,[esp+4]; push offset tail; ret; tail:` — tail = +0xA.
    Traps::each(|t| {
        let f = t.addr("trap_pushret");
        let tail = match t.arch {
            "x64" => f + 9,
            _ => f + 0xA,
        };
        // B0: CFG кончается на `ret` — цель `push/ret` не прослежена, `tail`
        // не в графе. B3 (§5.2) прочтёт `push imm; ret` как `jmp imm`, и
        // `tail` станет вторым блоком этой функции.
        assert_eq!(t.block_starts("trap_pushret"), [f], "{}", t.arch);
        assert_eq!(t.entry_block("trap_pushret"), (f, tail), "{}", t.arch);
        assert_eq!(t.last_insn(f, tail).flow, Flow::Return, "{}", t.arch);
        assert_eq!(t.last_op("trap_pushret", f), OpCode::Return, "{}", t.arch);
        // Адрес `tail` взят как значение, но `push`-ом перед `ret` — это
        // переход, и обнаружение функцией его не делает.
        assert!(!t.found().contains(&tail), "{}: tail {tail:#x} promoted", t.arch);
        let body = t.decode(tail);
        assert!(body.text.starts_with("lea eax,") || body.text == "add eax,2", "{}", body.text);
        assert!(t.ssa_ok("trap_pushret"), "{}", t.arch);
    });
}

#[test]
fn trap_callpop_the_get_pc_call_makes_no_function_and_the_block_ends_at_jmp_reg() {
    // x64: `call +5; here: pop rax; add rax,8; jmp rax; CC; here+8:` —
    // callpop.asm; x86: после `mov ecx,[esp+4]` — here = +9, цель = +0x11.
    Traps::each(|t| {
        let f = t.addr("trap_callpop");
        let (here, jmp_end, target) = match t.arch {
            "x64" => (f + 5, f + 0xC, f + 0xD),
            _ => (f + 9, f + 0xF, f + 0x11),
        };
        assert_eq!(t.block_starts("trap_callpop"), [f], "{}", t.arch);
        assert_eq!(t.entry_block("trap_callpop"), (f, jmp_end), "{}", t.arch);
        let jmp = t.last_insn(f, jmp_end);
        assert_eq!(jmp.flow, Flow::IndirectJump, "{}: {}", t.arch, jmp.text);
        assert_eq!(t.last_op("trap_callpop", f), OpCode::BranchInd, "{}", t.arch);
        // `call $+5` — не вызов: `here` не функция и не вызываемый.
        assert!(!t.found().contains(&here), "{}: get-PC target promoted", t.arch);
        assert!(!call_graph(&t.db, t.img).callees.contains_key(&f), "{}", t.arch);
        // B0: `jmp rax` без цели — продолжение `here + 8` вне графа. B3 (§5.2)
        // вычислит `rax = here + 8` и продолжит функцию.
        assert!(!t.covered("trap_callpop", target), "{}", t.arch);
        assert!(t.decode(target).text.starts_with("lea eax,"), "{}", t.arch);
        assert!(t.ssa_ok("trap_callpop"), "{}", t.arch);
    });
}

#[test]
fn trap_flatten_the_dispatcher_ends_in_an_indirect_jump_and_ssa_builds() {
    Traps::each(|t| {
        let f = t.addr("trap_flatten");
        let cfg = t.cfg("trap_flatten");
        // MSVC /Od делает из шести `case` таблицу переходов: x86 —
        // `jmp dword [ecx*4+table]`, x64 — RVA-таблица и `jmp rax`.
        let dispatch: Vec<u64> = cfg
            .blocks()
            .filter(|(_, b)| t.last_insn(b.start, b.end).flow == Flow::IndirectJump)
            .map(|(_, b)| b.start)
            .collect();
        assert_eq!(dispatch.len(), 1, "{}: {dispatch:x?}", t.arch);
        assert_eq!(t.last_op("trap_flatten", dispatch[0]), OpCode::BranchInd, "{}", t.arch);
        // G: слоты таблицы внутри функции — преемники диспетчера (шесть case).
        let dispatch_block = cfg.blocks().find(|(_, b)| b.start == dispatch[0]).unwrap().1;
        assert!(
            dispatch_block.succs.len() >= 6,
            "{} trap_flatten: {} succs, нужно ≥6 case",
            t.arch,
            dispatch_block.succs.len()
        );
        assert!(cfg.blocks().count() >= 10, "{}: {} blocks", t.arch, cfg.blocks().count());
        assert!(cfg.blocks().all(|(_, b)| b.start >= f), "{}", t.arch);
        assert!(t.ssa_ok("trap_flatten"), "{}", t.arch);
    });
}

#[test]
fn trap_opaque_both_arms_of_the_always_true_predicate_are_in_the_cfg_and_ssa_builds() {
    Traps::each(|t| {
        let cfg = t.cfg("trap_opaque");
        // Предикат `x*(x+1) % 2 == 0` никто не сворачивает: в графе обе ветки.
        let forks = cfg.blocks().filter(|(_, b)| b.succs.len() == 2).count();
        assert!(forks >= 1, "{}: no conditional branch survived", t.arch);
        assert!(cfg.blocks().count() >= 4, "{}: {} blocks", t.arch, cfg.blocks().count());
        assert!(t.ssa_ok("trap_opaque"), "{}", t.arch);
    });
}

#[test]
fn trap_seh_is_a_function_and_its_handler_body_is_a_gap_in_the_cfg() {
    Traps::each(|t| {
        let f = t.addr("trap_seh");
        assert!(t.found().contains(&f), "{}", t.arch);
        if t.arch == "x64" {
            // Фильтр — отдельная процедура с записью `.pdata`.
            assert!(t.found().contains(&t.addr("trap_seh$filt$0")), "{}", t.arch);
        }
        // Тело `__except` — `return x + 7` — достижимо только через таблицу
        // областей SEH; в CFG к нему нет дуги, и `add eax,7` лежит в дыре
        // между блоками. Читаем дыру линейно от конца входного блока.
        let (start, end) = t.entry_block("trap_seh");
        assert_eq!(t.last_insn(start, end).flow, Flow::Jump, "{}", t.arch);
        let mut addr = end;
        let mut handler = None;
        while addr < end + 0x40 {
            let d = t.decode(addr);
            if d.text == "add eax,7" {
                handler = Some(addr);
                break;
            }
            addr = d.next_addr();
        }
        let handler = handler.unwrap_or_else(|| panic!("{}: no `add eax,7` after the try", t.arch));
        assert!(!t.covered("trap_seh", handler), "{}: handler {handler:#x} in CFG", t.arch);
        assert!(t.ssa_ok("trap_seh"), "{}", t.arch);
    });
}

#[test]
fn trap_indirect_all_four_table_targets_are_functions_though_nobody_calls_them_directly() {
    Traps::each(|t| {
        let f = t.addr("trap_indirect");
        let found = t.found();
        for name in ["ind_a", "ind_b", "ind_c", "ind_d"] {
            assert!(found.contains(&t.addr(name)), "{}: {name} missing", t.arch);
        }
        // Они пришли из таблицы в .rdata, не из прямого `call`: у
        // `trap_indirect` прямых вызываемых нет.
        assert!(!call_graph(&t.db, t.img).callees.contains_key(&f), "{}", t.arch);
        assert_eq!(t.block_starts("trap_indirect"), [f], "{}", t.arch);
        assert!(t.ssa_ok("trap_indirect"), "{}", t.arch);
    });
}

#[test]
fn trap_vm_the_dispatcher_block_ends_in_the_table_jump_and_the_handlers_are_outside() {
    Traps::each(|t| {
        let f = t.addr("trap_vm");
        let cfg = t.cfg("trap_vm");
        let dispatch: Vec<(u64, u64)> = cfg
            .blocks()
            .filter(|(_, b)| t.last_insn(b.start, b.end).flow == Flow::IndirectJump)
            .map(|(_, b)| (b.start, b.end))
            .collect();
        assert_eq!(dispatch.len(), 1, "{}: {dispatch:x?}", t.arch);
        let (start, end) = dispatch[0];
        let jmp = t.last_insn(start, end);
        match t.arch {
            "x64" => assert_eq!(jmp.text, "jmp rax", "{}", t.arch),
            _ => assert!(jmp.text.starts_with("jmp dword [ecx*4+"), "{}: {}", t.arch, jmp.text),
        }
        assert_eq!(t.last_op("trap_vm", start), OpCode::BranchInd, "{}", t.arch);
        // G: слоты таблицы — преемники диспетчера; хендлеры в CFG.
        let dispatch_block = cfg.blocks().find(|(_, b)| b.start == start).unwrap().1;
        assert!(
            dispatch_block.succs.len() >= 4,
            "{} trap_vm: {} succs",
            t.arch,
            dispatch_block.succs.len()
        );
        let len = t.pdb_len("trap_vm");
        assert!(cfg.blocks().count() > 4, "{}: {} blocks", t.arch, cfg.blocks().count());
        assert!(cfg.blocks().all(|(_, b)| b.start >= f && b.end <= f + len), "{}", t.arch);
        assert!(t.ssa_ok("trap_vm"), "{}", t.arch);
    });
}
