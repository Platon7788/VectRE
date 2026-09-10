//! Командная строка VectRE.
//!
//! На стадии A1 это ещё не «зеркало запросов» из спека §2 — query-движка нет.
//! Но команды выбраны те, что зеркалом станут: `functions` и `cfg` — это
//! будущие запросы `func_starts` и `cfg(func)`, и переименовывать их потом не
//! придётся.

#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

#[derive(Parser)]
#[command(
    name = "vectre",
    version,
    about = "VectRE — reverse engineering engine"
)]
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
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).map_err(|e| format!("not a hex address: {e}"))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Functions { path } => functions(&path),
        Command::Cfg { path, addr } => cfg(&path, addr),
    }
}

/// Образ, дизассемблер и всё, что служит затравками для анализа.
type Loaded = (Image, Disassembler, Vec<u64>, Vec<(u64, u64)>);

/// Загрузить образ и собрать всё, что служит затравками.
fn load(path: &str) -> Result<Loaded> {
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let image = Image::open(&file).with_context(|| format!("parsing {path}"))?;
    let dis = Disassembler::new(image.bits())?;

    let bounds = image
        .function_bounds()
        .iter()
        .map(|b| (b.start, b.end))
        .collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    Ok((image, dis, seeds, bounds))
}

fn functions(path: &str) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let found = discover_functions(&image, &dis, &seeds, &bounds);

    println!(
        "{path}: {}-bit, base {:#x}, {} functions",
        image.bits(),
        image.base(),
        found.len()
    );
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
        let succs: Vec<String> = block
            .succs
            .iter()
            .map(|s| format!("{:#x}", cfg.block(*s).start))
            .collect();
        let marker = if Some(id) == cfg.entry() { "*" } else { " " };
        println!(
            "{marker} {:#x}..{:#x} -> [{}]",
            block.start,
            block.end,
            succs.join(", ")
        );
    }
    Ok(())
}
