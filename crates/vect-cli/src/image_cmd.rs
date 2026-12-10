//! Переписи и оракул по всему образу: `census`, `ssa-census`,
//! `incremental`. Вынесены из `main.rs` (размер файла).

use anyhow::{Context, Result, bail};
use vect_db::oracle::{PatchPlan, SEED, plan_patches, step, warm};

use crate::{open, perf, regions};

/// Перепись покрытия лифтера: не впечатление от пары примеров, а число по
/// всем блокам всех найденных функций образа.
pub(crate) fn census(path: &str, top: usize, intrinsics: bool) -> Result<()> {
    let (db, img) = open(path)?;
    let total = perf::functions(&db, img, path).len();
    let c = perf::walk(vect_perf::Phase::Census, path, total, || {
        let c = vect_db::census(&db, img);
        (c, c.functions)
    });

    print!("{}", vect_print::census(path, img.parsed(&db).bits(), c, top, intrinsics));
    print!("{}", regions::census_note(&db, img).unwrap_or_default());
    Ok(())
}

/// Перепись SSA (спек §2): сколько функций поднято целиком, сколько
/// согласны с Low на всех состояниях, сколько — по отказу, сколько
/// разошлись (обязано быть ноль), и что стало с флагами.
pub(crate) fn ssa_census(path: &str, states: usize) -> Result<()> {
    let (db, img) = open(path)?;
    // Время в выводе — как было: поиск функций и перепись вместе.
    let started = std::time::Instant::now();
    let total = perf::functions(&db, img, path).len();
    let c = perf::walk(vect_perf::Phase::SsaCensus, path, total, || {
        let c = vect_db::ssa_census(&db, img, vect_db::clamp_states(states));
        (c, c.functions)
    });
    let elapsed = started.elapsed();

    print!("{}", vect_print::ssa_census(path, img.parsed(&db).bits(), c, Some(elapsed)));
    Ok(())
}

/// Оракул кэша (спек A4 §2, §7): число, которым стадия отвечает за
/// инкрементальность. Каждая строка — один патч: сколько `cfg` и `vir_ssa`
/// исполнились заново из всех функций, сошёлся ли кэш со свежей базой и
/// сошлись ли переписи — их свежая база считает с нуля, и сверяются они на
/// последнем шаге (рулинг R5), на остальных — «не проверялась».
pub(crate) fn incremental(path: &str, patches: usize) -> Result<()> {
    let (mut db, img) = open(path)?;
    // Оракул считает пересчёты по телеметрии — ей здесь быть.
    db.set_telemetry(true);
    // `step` открывает свежую базу из байтов: оракул кэша — про PE. Дамп
    // отображается, не копируется, и патч дампа этот оракул не поддерживает.
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    if file.starts_with(b"MDMP") {
        bail!("{path}: оракул кэша работает по байтам PE; minidump отображается, не копируется");
    }
    let started = std::time::Instant::now();
    let total = warm(&mut db, img);
    let plan = plan_patches(&db, img, patches, SEED);
    println!(
        "{path}: {}-bit, {total} функций, прогрев {:.1} с, патчей {} (зерно {SEED:#x})",
        img.parsed(&db).bits(),
        started.elapsed().as_secs_f64(),
        plan.len()
    );
    if plan.is_empty() {
        bail!("нет функций с блоком ≥ 4 байт — нечего патчить");
    }
    if plan.len() < patches {
        println!("  в образе нашлось меньше мест для патча, чем запрошено");
    }
    println!(
        "  {:>3}  {:>18}  {:>18}  {:>4}  {:>12}  {:>12}  {:>11}  перепись",
        "шаг", "функция", "адрес", "байт", "cfg заново", "ssa заново", "расхождений"
    );

    let mut applied: Vec<PatchPlan> = Vec::new();
    let (mut ssa_sum, mut cfg_sum, mut diverged) = (0usize, 0usize, 0usize);
    let steps = plan.len();
    for (i, next) in plan.into_iter().enumerate() {
        let (function, addr, byte) = (next.function, next.addr, next.byte);
        let r = step(&mut db, img, &file, &mut applied, next, i + 1 == steps)
            .with_context(|| format!("шаг {i}: патч {addr:#x} не лёг"))?;
        let census = match r.census_equal {
            Some(true) => "равна",
            Some(false) => "РАЗОШЛАСЬ",
            None => "не проверялась",
        };
        println!(
            "  {i:>3}  {function:#18x}  {addr:#18x}  {byte:#04x}  {:>5} / {:<5}  {:>5} / {:<5}  {:>11}  {census}",
            r.reexecuted_cfg,
            r.functions,
            r.reexecuted_ssa,
            r.functions,
            r.divergences.len()
        );
        for d in r.divergences.iter().take(10) {
            match d.function {
                Some(f) => println!("       {f:#018x}  {}", d.what),
                None => println!("       {:>18}  {}", "перепись", d.what),
            }
        }
        ssa_sum += r.reexecuted_ssa;
        cfg_sum += r.reexecuted_cfg;
        diverged += r.divergences.len();
    }
    let steps = applied.len().max(1) as f64;
    println!(
        "  итог: за патч в среднем cfg {:.1}, ssa {:.1} из {total} ({:.2}%); расхождений {diverged}; время {:.1} с",
        cfg_sum as f64 / steps,
        ssa_sum as f64 / steps,
        100.0 * ssa_sum as f64 / steps / total.max(1) as f64,
        started.elapsed().as_secs_f64()
    );
    if diverged > 0 {
        bail!("кэш разошёлся со свежей базой: {diverged}");
    }
    Ok(())
}
