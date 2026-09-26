//! Оракул кэша сам по себе: план детерминирован и лежит в телах функций, а
//! сравнение умеет провалиться — ворота, которые не могут упасть, ничего не
//! сторожат.
//!
//! Реальный образ — как в `pages_test`: тест пропускается, если файла нет на
//! хосте.

use vect_analysis::CodeSource;
use vect_db::oracle::{CENSUS_STATES, PatchPlan, SEED, plan_patches, step, warm};
use vect_db::queries::{Function, cfg, vir_ssa};
use vect_db::{Database, ImageInput, PageSource, function_census, open, patch, ssa_verdict};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<Vec<u8>> {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return None;
    }
    Some(std::fs::read(NOTEPAD).unwrap())
}

#[test]
fn the_plan_is_deterministic_and_patches_the_middle_of_a_block_of_the_named_function() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let plan = plan_patches(&db, img, 8, SEED);
    assert_eq!(plan.len(), 8);
    assert_eq!(plan, plan_patches(&db, img, 8, SEED));
    assert_eq!(plan[..3], plan_patches(&db, img, 3, SEED)[..]);

    let src = PageSource::new(&db, img);
    for (i, p) in plan.iter().enumerate() {
        assert!(plan[..i].iter().all(|q| q.addr != p.addr), "{:#x} planned twice", p.addr);
        assert_ne!(p.addr, p.function, "the entry byte is not a patch target");
        let graph = cfg(&db, img, Function::new(&db, p.function));
        let (_, block) = graph.blocks().find(|(_, b)| b.end - b.start >= 4).unwrap();
        assert_eq!(p.addr, block.start + (block.end - block.start) / 2);
        assert_eq!(p.byte, src.bytes_at(p.addr, 1).unwrap()[0] ^ 0x01);
    }
}

#[test]
fn a_step_counts_reexecutions_and_finds_no_divergence_on_an_honest_database() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    let total = warm(&mut db, img);
    let plan = plan_patches(&db, img, 2, SEED);
    let mut applied: Vec<PatchPlan> = Vec::new();
    for (i, next) in plan.into_iter().enumerate() {
        let last = i == 1;
        let r = step(&mut db, img, &file, &mut applied, next, last).unwrap();
        assert!(r.divergences.is_empty(), "{:?}", r.divergences);
        // Переписи сверяются только на последнем шаге (R5) — и там равны.
        assert_eq!(r.census_equal, if last { Some(true) } else { None });
        assert!(r.reexecuted_cfg >= 1 && r.reexecuted_cfg < total, "{}", r.reexecuted_cfg);
        assert!(r.reexecuted_ssa <= r.reexecuted_cfg);
        assert!(r.functions > 0);
    }
    assert_eq!(applied.len(), 2);
}

fn ssa_text(db: &Database, img: ImageInput, entry: u64) -> String {
    match vir_ssa(db, img, Function::new(db, entry)) {
        Ok(ssa) => ssa.to_string(),
        Err(e) => format!("{e}"),
    }
}

/// Патч, наложенный на живую базу мимо `applied`, свежая база не видит —
/// и сравнение обязано это назвать: функцию и первую отличающуюся строку.
#[test]
fn a_patch_the_fresh_database_does_not_know_about_is_a_divergence() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    warm(&mut db, img);
    let plan = plan_patches(&db, img, 8, SEED);
    let next = plan[0];
    // Тайный патч — первый из плана, который меняет текст SSA своей
    // функции: `old ^ 0x01` может задеть и байт, от которого подъём не
    // зависит (бит REX.B при RIP-относительном операнде), а такой патч
    // расхождения честно не даёт. Неподошедший патчится обратно.
    let hidden = plan[1..]
        .iter()
        .copied()
        .find(|p| {
            let before = ssa_text(&db, img, p.function);
            patch(&mut db, p.addr, &[p.byte]).unwrap();
            if ssa_text(&db, img, p.function) != before {
                return true;
            }
            patch(&mut db, p.addr, &[p.byte ^ 0x01]).unwrap();
            false
        })
        .expect("a patch that changes some SSA");

    let mut applied: Vec<PatchPlan> = Vec::new();
    let r = step(&mut db, img, &file, &mut applied, next, true).unwrap();
    assert!(!r.divergences.is_empty(), "the oracle cannot fail");
    assert!(
        r.divergences.iter().any(|d| d.function == Some(hidden.function)),
        "{:#x} not among {:x?}",
        hidden.function,
        r.divergences
    );
    let d = r.divergences.iter().find(|d| d.function == Some(hidden.function)).unwrap();
    assert!(d.what.starts_with("строка "), "{}", d.what);
    assert_eq!(applied, [next]);
}

/// Переписи тоже умеют расходиться: тайный патч, меняющий перепись своей
/// функции (таблицу `Code` или вердикт SSA), свежая база не видит — и
/// сверка переписей на этом шаге обязана назвать перепись и строку.
#[test]
fn a_hidden_patch_that_changes_a_verdict_is_a_census_divergence() {
    let Some(file) = notepad() else { return };
    let (mut db, img) = open(&file).unwrap();
    warm(&mut db, img);
    let plan = plan_patches(&db, img, 32, SEED);
    let next = plan[0];
    let changes_census = |db: &Database, f: u64| {
        let f = Function::new(db, f);
        (function_census(db, img, f).clone(), ssa_verdict(db, img, f, CENSUS_STATES).clone())
    };
    let hidden = plan[1..]
        .iter()
        .copied()
        .find(|p| {
            let before = changes_census(&db, p.function);
            patch(&mut db, p.addr, &[p.byte]).unwrap();
            if changes_census(&db, p.function) != before {
                return true;
            }
            patch(&mut db, p.addr, &[p.byte ^ 0x01]).unwrap();
            false
        })
        .expect("a patch that changes some census record");

    let mut applied: Vec<PatchPlan> = Vec::new();
    let r = step(&mut db, img, &file, &mut applied, next, true).unwrap();
    assert_eq!(r.census_equal, Some(false), "{:?}", r.divergences);
    let named: Vec<&str> = r
        .divergences
        .iter()
        .filter(|d| d.function.is_none())
        .map(|d| d.what.split(':').next().unwrap())
        .collect();
    assert!(
        named.contains(&"census") || named.contains(&"ssa_census"),
        "{:#x}: {:x?}",
        hidden.function,
        r.divergences
    );
    assert!(
        r.divergences.iter().filter(|d| d.function.is_none()).all(|d| d.what.contains(": строка ")),
        "{:x?}",
        r.divergences
    );
}
