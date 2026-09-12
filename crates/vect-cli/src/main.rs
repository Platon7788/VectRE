//! Командная строка VectRE.
//!
//! На стадии A1 это ещё не «зеркало запросов» из спека §2 — query-движка нет.
//! Но команды выбраны те, что зеркалом станут: `functions` и `cfg` — это
//! будущие запросы `func_starts` и `cfg(func)`, и переименовывать их потом не
//! придётся.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use vect_analysis::{build_ssa, discover_functions, lift_function, recover_cfg, run_passes};
use vect_db::oracle::{PatchPlan, SEED, plan_patches, step, warm};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

mod census;
mod ssa_census;

#[derive(Parser)]
#[command(name = "vectre", version, about = "VectRE — reverse engineering engine")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Перечислить найденные функции.
    Functions {
        /// Путь к PE-образу.
        path: String,
    },
    /// Напечатать CFG одной функции.
    Cfg {
        path: String,
        /// Адрес начала функции, например `0x140001000`.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Напечатать VIR одного базового блока рядом с породившими его
    /// инструкциями.
    Vir {
        path: String,
        /// Адрес начала блока.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
    /// Напечатать SSA одной функции после проходов.
    Ssa {
        path: String,
        /// Адрес начала функции.
        #[arg(value_parser = parse_addr)]
        addr: u64,
        /// Печатать SSA до проходов — как её построил построитель.
        #[arg(long)]
        raw: bool,
    },
    /// Перепись покрытия лифтера по всему образу.
    Census {
        path: String,
        /// Сколько строк таблицы печатать.
        #[arg(long, default_value_t = 40)]
        top: usize,
        /// Печатать и таблицу интринсиков.
        #[arg(long)]
        intrinsics: bool,
    },
    /// Перепись SSA по всему образу: Low против SSA после проходов на
    /// каждой функции.
    SsaCensus {
        path: String,
        /// Сколько начальных состояний прогонять на функцию (до 32).
        #[arg(long, default_value_t = 4)]
        states: usize,
    },
    /// Оракул кэша: K патчей по одному байту, после каждого — сравнение
    /// базы с базой без мемо на тех же патчах. Код выхода 1 при расхождении.
    Incremental {
        path: String,
        /// Сколько патчей наложить.
        #[arg(long, default_value_t = 8)]
        patches: usize,
    },
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).map_err(|e| format!("not a hex address: {e}"))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Functions { path } => functions(&path),
        Command::Cfg { path, addr } => cfg(&path, addr),
        Command::Vir { path, addr } => vir(&path, addr),
        Command::Ssa { path, addr, raw } => ssa(&path, addr, raw),
        Command::Census { path, top, intrinsics } => census(&path, top, intrinsics),
        Command::SsaCensus { path, states } => ssa_census(&path, states),
        Command::Incremental { path, patches } => incremental(&path, patches),
    }
}

/// Образ, дизассемблер и всё, что служит затравками для анализа.
type Loaded = (Image, Disassembler, Vec<u64>, Vec<(u64, u64)>);

/// Загрузить образ и собрать всё, что служит затравками.
fn load(path: &str) -> Result<Loaded> {
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let image = Image::open(&file).with_context(|| format!("parsing {path}"))?;
    let dis = Disassembler::new(image.bits())?;

    let bounds = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    Ok((image, dis, seeds, bounds))
}

fn functions(path: &str) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let found = discover_functions(&image, &dis, &seeds, &bounds);

    println!("{path}: {}-bit, base {:#x}, {} functions", image.bits(), image.base(), found.len());
    for addr in found {
        println!("  {addr:#018x}");
    }
    Ok(())
}

fn cfg(path: &str, addr: u64) -> Result<()> {
    let (image, dis, _, bounds) = load(path)?;
    let limit = bounds.iter().find(|(b, _)| *b == addr).map(|(_, e)| *e);
    let cfg = recover_cfg(&image, &dis, addr, limit);

    if cfg.is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }

    println!("{addr:#x}: {} blocks", cfg.len());
    for (id, block) in cfg.blocks() {
        let succs: Vec<String> =
            block.succs.iter().map(|s| format!("{:#x}", cfg.block(*s).start)).collect();
        let marker = if Some(id) == cfg.entry() { "*" } else { " " };
        println!("{marker} {:#x}..{:#x} -> [{}]", block.start, block.end, succs.join(", "));
    }
    Ok(())
}

/// Один базовый блок в VIR, инструкция за инструкцией.
///
/// Печать идёт парами «машинный текст — операции, которые он породил»,
/// потому что в этом виде расхождение видно глазом: список операций сам по
/// себе не с чем сравнить.
fn vir(path: &str, addr: u64) -> Result<()> {
    let (image, dis, _, bounds) = load(path)?;
    let limit = bounds.iter().find(|(b, _)| *b == addr).map(|(_, e)| *e);
    let cfg = recover_cfg(&image, &dis, addr, limit);

    let entry = cfg.entry().context("не код")?;
    let block = cfg.block(entry);
    let lifter = X86Lifter::new(image.bits());

    println!("{path}: {}-bit, блок {:#x}..{:#x}", image.bits(), block.start, block.end);

    let mut at = block.start;
    while at < block.end {
        // Инструкция у границы секции может не поместиться целиком — тогда
        // байт для разбора просто нет, и это конец обхода, а не ошибка.
        let Some(bytes) = image.bytes_at(at, dis.max_insn_len()) else { break };
        let decoded = dis.decode_at(bytes, at);

        println!("{at:#018x}  {}", decoded.text);

        let mut ir = vect_ir::FuncIr::new();
        match lifter.lift_bytes(bytes, at, &mut ir) {
            Ok(_) if ir.is_empty() => println!("      (без операций)"),
            Ok(_) => {
                for (_, op) in ir.ops() {
                    // Номер интринсика человеку ничего не говорит, а его имя
                    // знает только лифтер: `vect-ir` печатает `INTRINSIC#n`,
                    // расшифровку добавляет тот, кто знает таблицу.
                    match op.code {
                        vect_ir::OpCode::Intrinsic(id) => {
                            let name =
                                X86Lifter::intrinsic_name(id).unwrap_or_else(|| "?".to_owned());
                            println!("      {op}  ; {name}");
                        }
                        _ => println!("      {op}"),
                    }
                }
            }
            // Отказ печатается, а не прерывает обход: в блоке из двадцати
            // инструкций полезно увидеть все девятнадцать поднятых и ровно
            // ту одну, что стадии пока не по зубам.
            Err(e) => println!("      ОТКАЗ: {e}"),
        }

        at = decoded.next_addr();
        if at <= decoded.addr {
            break;
        }
    }
    Ok(())
}

/// SSA одной функции: то, что стадия A3 строит поверх подъёма, — блоки с
/// адресами, φ, операции над версиями слотов.
///
/// Функция с отказом лифтера не печатается вовсе: SSA по функции с дырами
/// лгала бы о том, какая версия куда доходит (`SsaBuildError::Incomplete`),
/// и вместо неё печатаются сами отказы — адрес и причина.
fn ssa(path: &str, addr: u64, raw: bool) -> Result<()> {
    let (image, dis, _, bounds) = load(path)?;
    let limit = bounds.iter().find(|(b, _)| *b == addr).map(|(_, e)| *e);
    let cfg = recover_cfg(&image, &dis, addr, limit);
    if cfg.is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }
    let lifter = X86Lifter::new(image.bits());
    let lifted = lift_function(&image, &dis, &cfg, &lifter);
    if !lifted.is_complete() {
        for r in &lifted.refused {
            println!("{:#018x}  ОТКАЗ: {}", r.addr, r.error);
        }
        bail!("{addr:#x}: функция поднята не целиком, отказов {}", lifted.refused.len());
    }
    let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout())
        .with_context(|| format!("{addr:#x}: SSA не построена"))?;
    if !raw {
        run_passes(&mut ssa);
    }

    println!(
        "{path}: {}-bit, функция {addr:#x}..{:#x}, {} блоков{}",
        image.bits(),
        lifted.end,
        ssa.blocks.len(),
        if raw { ", до проходов" } else { "" }
    );
    print!("{}", ssa_census::render_ssa(&lifted, &ssa));
    Ok(())
}

/// Перепись покрытия лифтера: не впечатление от пары примеров, а число по
/// всем блокам всех найденных функций образа.
fn census(path: &str, top: usize, intrinsics: bool) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let lifter = X86Lifter::new(image.bits());
    let c = census::take(&image, &dis, &lifter, &seeds, &bounds);

    println!(
        "{path}: {}-bit, {} функций, {} блоков, {} инструкций",
        image.bits(),
        c.functions,
        c.blocks,
        c.insns
    );
    println!(
        "  поднято {:.2}% (честно {}, INTRINSIC {} = {:.2}%), отказов {}",
        100.0 * c.lifted_share(),
        c.lifted,
        c.intrinsic,
        100.0 * c.intrinsic_share(),
        c.refused
    );
    let refusals = c.refusals();
    if refusals.is_empty() {
        // Пустой заголовок без строк читается как оборванный вывод, а не
        // как хорошая новость: печатаем «нет», а не молчим.
        println!("  отказы по кодировке: нет");
    } else {
        println!("  отказы по кодировке:");
    }
    for (code, t) in refusals.into_iter().take(top) {
        println!(
            "    {:<40} {:>7}  {:>5.2}%",
            format!("{code:?}"),
            t.refused,
            100.0 * t.refused as f64 / c.insns as f64
        );
    }
    if intrinsics {
        println!("  интринсики по кодировке:");
        for (code, t) in c.intrinsics().into_iter().take(top) {
            println!("    {:<40} {:>7}", format!("{code:?}"), t.intrinsic);
        }
    }
    Ok(())
}

/// Перепись SSA (спек §2): сколько функций поднято целиком, сколько
/// согласны с Low на всех состояниях, сколько — по отказу, сколько
/// разошлись (обязано быть ноль), и что стало с флагами.
fn ssa_census(path: &str, states: usize) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let lifter = X86Lifter::new(image.bits());
    let started = std::time::Instant::now();
    let c = ssa_census::take(&image, &dis, &lifter, &seeds, &bounds, states);
    let elapsed = started.elapsed();

    println!(
        "{path}: {}-bit, {} функций, состояний на функцию {}",
        image.bits(),
        c.functions,
        c.states
    );
    println!(
        "  поднято целиком {}, согласны {}, по отказу {}, расходятся {}",
        c.complete,
        c.same,
        c.same_error,
        c.diverged.len()
    );
    let removed = c.flags.low_flag_ops.saturating_sub(c.flags.ssa_flag_ops);
    println!(
        "  флаговых операций: в Low {}, в SSA {} (удалено {removed}, {:.1}%), чтений флагов осталось {}",
        c.flags.low_flag_ops,
        c.flags.ssa_flag_ops,
        100.0 * removed as f64 / c.flags.low_flag_ops.max(1) as f64,
        c.flags.ssa_flag_reads
    );
    // Пустой заголовок без строк читается как оборванный вывод: «нет» —
    // и это лучшая из строк переписи.
    if c.diverged.is_empty() {
        println!("  расходятся: нет");
    } else {
        println!("  расходятся:");
        for (addr, what) in c.diverged.iter().take(10) {
            println!("    {addr:#018x}  {what}");
        }
    }
    if c.liveness_violations.is_empty() {
        println!("  нарушений живости у вызовов в слияниях: нет");
    } else {
        println!("  нарушений живости у вызовов в слияниях: {}", c.liveness_violations.len());
        for (addr, what) in c.liveness_violations.iter().take(10) {
            println!("    {addr:#018x}  {what}");
        }
    }
    for (title, table) in
        [("по отказу", &c.error_reasons), ("не дошли до сравнения", &c.incomplete_reasons)]
    {
        if table.is_empty() {
            println!("  {title}: нет");
            continue;
        }
        println!("  {title}:");
        let mut reasons: Vec<_> = table.iter().collect();
        reasons.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (why, n) in reasons.into_iter().take(10) {
            println!("    {n:>6}  {why}");
        }
    }
    println!("  время {:.1} с", elapsed.as_secs_f64());
    Ok(())
}

/// Оракул кэша (спек A4 §2, §7): число, которым стадия отвечает за
/// инкрементальность. Каждая строка — один патч: сколько `cfg` и `vir_ssa`
/// исполнились заново из всех функций и сошёлся ли кэш со свежей базой.
fn incremental(path: &str, patches: usize) -> Result<()> {
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let (mut db, img) = vect_db::open(&file).with_context(|| format!("parsing {path}"))?;
    let started = std::time::Instant::now();
    let total = warm(&mut db, img);
    let plan = plan_patches(&db, img, patches, SEED);
    println!(
        "{path}: {}-bit, {total} функций, прогрев {:.1} с, патчей {} (зерно {SEED:#x})",
        img.parsed(&db).bits(),
        started.elapsed().as_secs_f64(),
        plan.len()
    );
    if plan.len() < patches {
        println!("  в образе нашлось меньше мест для патча, чем запрошено");
    }
    println!(
        "  {:>3}  {:>18}  {:>18}  {:>4}  {:>12}  {:>12}  {:>11}",
        "шаг", "функция", "адрес", "байт", "cfg заново", "ssa заново", "расхождений"
    );

    let mut applied: Vec<PatchPlan> = Vec::new();
    let (mut ssa_sum, mut cfg_sum, mut diverged) = (0usize, 0usize, 0usize);
    for (i, next) in plan.into_iter().enumerate() {
        let (function, addr, byte) = (next.function, next.addr, next.byte);
        let r = step(&mut db, img, &file, &mut applied, next);
        println!(
            "  {i:>3}  {function:#18x}  {addr:#18x}  {byte:#04x}  {:>5} / {:<5}  {:>5} / {:<5}  {:>11}",
            r.reexecuted_cfg,
            r.functions,
            r.reexecuted_ssa,
            r.functions,
            r.divergences.len()
        );
        for d in r.divergences.iter().take(10) {
            println!("       {:#018x}  {}", d.function, d.what);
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
