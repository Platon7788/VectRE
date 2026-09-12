//! Печать CFG — текст подкоманды `cfg`.
//!
//! Живёт отдельно от `main.rs` по той же причине, что жили `census.rs` и
//! `ssa_census.rs` до A4: у бинаря нет библиотеки, а тест обязан звать ровно
//! тот код, который печатает подкоманда, — он включает этот файл через
//! `#[path]`.

use std::fmt::Write as _;

use vect_ir::Cfg;

/// Текст подкоманды `cfg`: заголовок с числом блоков, затем по строке на
/// блок — `*` у входного, диапазон адресов и адреса преемников.
pub fn render_cfg(addr: u64, cfg: &Cfg) -> String {
    let mut out = format!("{addr:#x}: {} blocks\n", cfg.len());
    for (id, block) in cfg.blocks() {
        let succs: Vec<String> =
            block.succs.iter().map(|s| format!("{:#x}", cfg.block(*s).start)).collect();
        let marker = if Some(id) == cfg.entry() { "*" } else { " " };
        let _ = writeln!(
            out,
            "{marker} {:#x}..{:#x} -> [{}]",
            block.start,
            block.end,
            succs.join(", ")
        );
    }
    out
}
