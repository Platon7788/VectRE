//! `lift_function` на настоящем образе.
//!
//! Живёт в `vect-cli`, а не в `vect-analysis/tests`, по ruling R1 стадии A3:
//! `impl CodeSource for Image` — в `vect-image`, которая уже зависит от
//! `vect-analysis` в `[dependencies]`; заведи `vect-analysis` `[dev-dependencies]
//! vect-image`, получился бы цикл зависимостей на этот же крейт. `vect-cli`
//! видит оба крейта в обычных `[dependencies]` — цикла нет.

use std::path::Path;

use vect_analysis::{
    FlagMetrics, SsaBuildError, build_ssa, flag_metrics, lift_function, recover_cfg, run_passes,
};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

const PATH: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn every_function_of_a_real_image_lifts_without_panic() {
    // Как census_test: пропускается, если образа нет на хосте.
    if !Path::new(PATH).exists() {
        eprintln!("skipping {PATH}: not present on this host");
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let bounds: Vec<(u64, u64)> =
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();

    let mut complete = 0;
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        complete += usize::from(lifted.is_complete());
    }
    assert_eq!(complete, bounds.len(), "A2c обещала ноль отказов");
}

#[test]
fn every_complete_function_of_a_real_image_builds_and_validates() {
    if !Path::new(PATH).exists() {
        eprintln!("skipping {PATH}: not present on this host");
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let layout = lifter.layout();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();

    let mut built = 0;
    // Принятый отказ по рулингу R4 — точка входа внутри цикла; его считает
    // ssa-census, а не этот тест. На этом хосте таких функций в notepad64
    // ноль, но тест обязан быть верным и там, где они есть.
    let mut refused = 0;
    let mut phis = 0;
    let mut failures = Vec::new();
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        if !lifted.is_complete() {
            continue;
        }
        match build_ssa(&lifted, &cfg, &layout) {
            Ok(ssa) => {
                if let Err(why) = ssa.validate() {
                    failures.push(format!("{start:#x}: {why}"));
                }
                built += 1;
                phis += ssa.blocks.iter().map(|b| b.phis.len()).sum::<usize>();
            }
            Err(SsaBuildError::EntryHasPredecessors) => refused += 1,
            Err(err) => failures.push(format!("{start:#x}: {err}")),
        }
    }
    eprintln!(
        "SSA built for {built} of {} functions ({refused} refused: entry inside a loop), {phis} phis",
        bounds.len()
    );
    assert!(
        failures.is_empty(),
        "{} функций не построились или не прошли validate:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(
        built + refused,
        bounds.len(),
        "A2c обещала ноль отказов подъёма — SSA либо строится, либо отказывает по R4"
    );
}

#[test]
fn every_complete_function_survives_the_passes_and_validates() {
    if !Path::new(PATH).exists() {
        eprintln!("skipping {PATH}: not present on this host");
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let layout = lifter.layout();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds().iter().map(|b| (b.start, b.end)).collect();

    let mut passed = 0;
    let mut total = FlagMetrics { low_flag_ops: 0, ssa_flag_ops: 0, ssa_flag_reads: 0 };
    let mut failures = Vec::new();
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        if !lifted.is_complete() {
            continue;
        }
        let mut ssa = match build_ssa(&lifted, &cfg, &layout) {
            Ok(ssa) => ssa,
            Err(SsaBuildError::EntryHasPredecessors) => continue,
            Err(err) => {
                failures.push(format!("{start:#x}: {err}"));
                continue;
            }
        };
        run_passes(&mut ssa);
        if let Err(why) = ssa.validate() {
            failures.push(format!("{start:#x}: после проходов {why}"));
        }
        let m = flag_metrics(&lifted.ir, &ssa);
        total.low_flag_ops += m.low_flag_ops;
        total.ssa_flag_ops += m.ssa_flag_ops;
        total.ssa_flag_reads += m.ssa_flag_reads;
        passed += 1;
    }
    let removed = total.low_flag_ops.saturating_sub(total.ssa_flag_ops);
    eprintln!(
        "passes ran on {passed} functions: {} flag ops in Low, {} left in SSA ({removed} removed, {:.1}%), {} flag reads left",
        total.low_flag_ops,
        total.ssa_flag_ops,
        100.0 * removed as f64 / total.low_flag_ops.max(1) as f64,
        total.ssa_flag_reads
    );
    assert!(
        failures.is_empty(),
        "{} функций не прошли validate после проходов:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Ворота на долю удалённых флаговых операций: после DCE было 91,9 %,
    // со свёрткой условий — 95,5 %; остаток — флаги от `test`/`and`, `adc`
    // и слитые φ (журнал, задача 7).
    let removed_share = removed as f64 / total.low_flag_ops.max(1) as f64;
    assert!(removed_share >= 0.93, "удалено лишь {:.1}% флаговых операций", 100.0 * removed_share);
    assert!(
        total.ssa_flag_reads <= 2300,
        "чтений флагов осталось {} — свёртка условий что-то перестала узнавать",
        total.ssa_flag_reads
    );
}
