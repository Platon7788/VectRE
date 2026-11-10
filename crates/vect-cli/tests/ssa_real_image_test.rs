//! `lift_function` на настоящем образе.
//!
//! Живёт в `vect-cli`, а не в `vect-analysis/tests`, по ruling R1 стадии A3:
//! `impl CodeSource for Image` — в `vect-image`, которая уже зависит от
//! `vect-analysis` в `[dependencies]`; заведи `vect-analysis` `[dev-dependencies]
//! vect-image`, получился бы цикл зависимостей на этот же крейт. `vect-cli`
//! видит оба крейта в обычных `[dependencies]` — цикла нет.

use std::path::Path;

use vect_ir::ImageHashMap;

use vect_analysis::oracle2::{ImageMap, Outcome, compare_one};
use vect_analysis::{FlagMetrics, build_ssa, flag_metrics, lift_function, recover_cfg, run_passes};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states;

const PATH: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn every_function_of_a_real_image_lifts_without_panic() {
    // Как census_test: пропускается, если образа нет на хосте.
    if !Path::new(PATH).exists() {
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();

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
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let layout = lifter.layout();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();

    let mut built = 0;
    // Точка входа внутри цикла (прежний отказ R4) с B0, задачи 4, строится
    // через синтетический входной блок; на этом хосте таких функций в
    // notepad64 ноль, но тест обязан быть верным и там, где они есть.
    let mut synthetic = 0;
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
                synthetic += usize::from(ssa.synthetic_entry);
                phis += ssa.blocks.iter().map(|b| b.phis.len()).sum::<usize>();
            }
            Err(err) => failures.push(format!("{start:#x}: {err}")),
        }
    }
    eprintln!(
        "SSA built for {built} of {} functions ({synthetic} with a synthetic entry), {phis} phis",
        bounds.len()
    );
    assert!(
        failures.is_empty(),
        "{} функций не построились или не прошли validate:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(built, bounds.len(), "A2c обещала ноль отказов подъёма — SSA строится у всех");
}

#[test]
fn every_complete_function_survives_the_passes_and_validates() {
    if !Path::new(PATH).exists() {
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let layout = lifter.layout();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();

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

#[test]
fn the_image_is_what_a_real_function_reads_not_invented_bytes() {
    // Память образа (B0, задача 2) и ленивая память (B0-R3): без карты
    // образа глобал читается как выдумка по адресу, с картой — как байты
    // секции. Что карта действительно читается, видно по остановке: у
    // переходника импорта `jmp [rip+IAT]` цель — слово из `.idata`, и с
    // картой обе стороны уходят на настоящий адрес, без неё — на выдумку.
    // Ни с картой, ни без неё ни одна функция не расходится.
    if !Path::new(PATH).exists() {
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let map = ImageMap::from(&image);
    assert!(
        map.segments.iter().any(|s| !s.writable) && map.segments.iter().any(|s| s.writable),
        "у notepad64 есть и read-only, и записываемые секции"
    );
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let layout = lifter.layout();
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();
    let all = states::states();
    let used = &all[..4];

    let mut differs = 0;
    let mut first: Option<u64> = None;
    // Без таблицы снятий: x64, вызываемые ничего не снимают.
    let purges = ImageHashMap::default();
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        let Ok(mut ssa) = build_ssa(&lifted, &cfg, &layout) else { continue };
        run_passes(&mut ssa);
        for (i, st) in used.iter().enumerate() {
            let without = compare_one(&lifted, &ssa, image.bits(), st, None, &purges);
            let with = compare_one(&lifted, &ssa, image.bits(), st, Some(&map), &purges);
            for (name, outcome) in [("без карты", &without), ("с картой", &with)] {
                if let Outcome::Diverged { what, low, ssa } = outcome {
                    panic!("{start:#x}, состояние #{i}, {name}: {what}: Low {low}, SSA {ssa}");
                }
            }
            if let (Outcome::Same(a), Outcome::Same(b)) = (&without, &with)
                && a != b
            {
                differs += 1;
                first.get_or_insert(start);
                break;
            }
        }
    }
    eprintln!(
        "{differs} functions stop elsewhere with the image mapped; first {:#x}",
        first.unwrap_or(0)
    );
    assert!(differs > 0, "карта образа ни на одной функции notepad64 ничего не изменила");
}

// Печать SSA — общий код подкоманды `ssa` и переписи; с A4 живёт в
// `vect-db` (`render_ssa`), и это ровно то, что печатает подкоманда.
use vect_db::render_ssa;

const WINTRUST64: &str = r"C:\Windows\System32\wintrust.dll";

#[test]
fn a_function_whose_entry_sits_inside_a_loop_builds_through_a_synthetic_front_door() {
    if !Path::new(WINTRUST64).exists() {
        vect_image::test_input::missing(format_args!("{WINTRUST64}: not present on this host"));
        return;
    }
    let file = std::fs::read(WINTRUST64).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    // Точка входа внутри цикла — случай R4 стадии A3, до B0 (задача 4)
    // единственный структурный отказ построителя в корпусе: первая функция
    // `.pdata`, на вход которой ведёт ребро и которую лифтер поднимает
    // целиком. Адрес не зашит — обновление Windows переставляет функции
    // (2026-11-08 прежний `0x1800022f5` стал другой функцией).
    let (entry_in_a_loop, cfg, lifted) = image
        .function_bounds_slice()
        .iter()
        .find_map(|b| {
            let cfg = recover_cfg(&image, &dis, b.start, Some(b.end));
            let entry = cfg.entry()?;
            if !cfg.blocks().any(|(_, x)| x.succs.contains(&entry)) {
                return None;
            }
            let lifted = lift_function(&image, &dis, &cfg, &lifter);
            lifted.is_complete().then_some((b.start, cfg, lifted))
        })
        .expect("wintrust64 has a function whose entry sits inside a loop");
    let entry = cfg.entry().expect("вход есть");
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("строится, а не отказывает");
    ssa.validate().expect("valid SSA");
    assert!(ssa.synthetic_entry);
    assert_eq!(ssa.block(ssa.entry).succs, vec![entry]);

    let raw = render_ssa(&lifted, &ssa);
    let line = format!(
        "; block {}: synthetic entry -> block {} @ {entry_in_a_loop:#x}",
        ssa.entry.index(),
        entry.index()
    );
    assert_eq!(raw.lines().next(), Some(line.as_str()), "{raw}");

    // Оракул 2 на четырёх состояниях, до и после проходов: согласие, не
    // расхождение — синтетический вход исполняется как в Low.
    let map = ImageMap::from(&image);
    let states = states::states();
    let purges = ImageHashMap::default();
    let check = |ssa: &vect_ir::SsaFunc| {
        for (i, st) in states[..4].iter().enumerate() {
            if let Outcome::Diverged { what, low, ssa } =
                compare_one(&lifted, ssa, image.bits(), st, Some(&map), &purges)
            {
                panic!("состояние #{i}: {what}: Low {low}, SSA {ssa}");
            }
        }
    };
    check(&ssa);
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA после проходов");
    assert!(ssa.synthetic_entry, "проходы не снимают синтетический вход");
    check(&ssa);
    assert_eq!(render_ssa(&lifted, &ssa).lines().next(), Some(line.as_str()));
}

#[test]
fn the_entry_function_of_a_real_image_renders_as_ssa() {
    if !Path::new(PATH).exists() {
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let entry = image.entry_point().expect("у exe есть точка входа");
    let limit = image.function_bounds_slice().iter().find(|b| b.start == entry).map(|b| b.end);

    let cfg = recover_cfg(&image, &dis, entry, limit);
    let lifted = lift_function(&image, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "входная функция поднимается целиком");
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("SSA строится");
    run_passes(&mut ssa);

    let text = render_ssa(&lifted, &ssa);
    assert!(text.contains("block 0 @ "), "нет ни одного заголовка блока:\n{text}");
    assert!(text.contains(" = "), "нет ни одной операции с выходом:\n{text}");
    assert!(
        text.lines().last().is_some_and(|l| l.contains("флаговых операций")),
        "последняя строка — метрики флагов:\n{text}"
    );
}

#[test]
fn a_function_with_an_intrinsic_renders_its_name_not_only_the_number() {
    if !Path::new(PATH).exists() {
        vect_image::test_input::missing(format_args!("{PATH}: not present on this host"));
        return;
    }
    let file = std::fs::read(PATH).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let lifter = X86Lifter::new(image.bits());
    let bounds: Vec<(u64, u64)> =
        image.function_bounds_slice().iter().map(|b| (b.start, b.end)).collect();

    // Первая функция образа, в чьей SSA после проходов остался интринсик:
    // номер без имени человеку ничего не говорит, и подкоманда обязана
    // печатать расшифровку — ровно как `vir`.
    let mut checked = 0;
    for &(start, end) in &bounds {
        let cfg = recover_cfg(&image, &dis, start, Some(end));
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        let Ok(mut ssa) = build_ssa(&lifted, &cfg, &lifter.layout()) else { continue };
        run_passes(&mut ssa);
        let ids: Vec<_> = ssa
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .filter_map(|op| match op.code {
                vect_ir::OpCode::Intrinsic(id) => Some(id),
                _ => None,
            })
            .collect();
        if ids.is_empty() {
            continue;
        }
        let text = render_ssa(&lifted, &ssa);
        for id in ids {
            let name = X86Lifter::intrinsic_name(id).expect("интринсик от этого лифтера");
            let legend = format!("INTRINSIC#{} = {name}", id.0);
            assert!(text.contains(&legend), "{start:#x}: нет строки «{legend}»:\n{text}");
        }
        checked += 1;
        if checked == 3 {
            break;
        }
    }
    assert!(checked > 0, "в notepad64 не нашлось функции с интринсиком — тест пуст");
}
