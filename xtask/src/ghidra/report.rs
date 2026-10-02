//! Печать отчёта: сравнение функций и ловушки.

use vect_symbols::PdbFunction;

use super::export::{Export, Truth};
use super::metrics::Comparison;

// ── печать ─────────────────────────────────────────────────────────────────

/// Сколько адресов печатать в списках: десять или все (`--all`).
pub(super) fn shown(all: bool) -> usize {
    if all { usize::MAX } else { 10 }
}

pub(super) fn first_addrs(v: &[u64], n: usize) -> String {
    let mut s: Vec<String> = v.iter().take(n).map(|a| format!("{a:#x}")).collect();
    if v.len() > n {
        s.push("…".into());
    }
    s.join(" ")
}

pub(super) fn print_comparison(label: &str, c: &Comparison, truth: Option<&Truth>, n: usize) {
    println!("{label}");
    println!(
        "  ours {}  ghidra {}  both {}  ours-only {}  ghidra-only {}",
        c.ours,
        c.ghidra,
        c.both,
        c.ours_only.len(),
        c.ghidra_only.len()
    );
    if let (Some(ro), Some(rg)) = (&c.recall_ours, &c.recall_ghidra) {
        println!(
            "  recall vs PDB: ours {}/{} = {:.4}   ghidra {}/{} = {:.4}",
            ro.hit,
            ro.total,
            ro.share(),
            rg.hit,
            rg.total,
            rg.share()
        );
        let name = |a: &u64| match truth.and_then(|t| t.name_of(*a)) {
            Some(n) => format!("{a:#x} {n}"),
            None => format!("{a:#x}"),
        };
        if !ro.misses.is_empty() {
            let v: Vec<String> = ro.misses.iter().take(n).map(name).collect();
            println!(
                "    ours misses:   {}{}",
                v.join(", "),
                if ro.misses.len() > n { " …" } else { "" }
            );
        }
        if !rg.misses.is_empty() {
            let v: Vec<String> = rg.misses.iter().take(n).map(name).collect();
            println!(
                "    ghidra misses: {}{}",
                v.join(", "),
                if rg.misses.len() > n { " …" } else { "" }
            );
        }
    }
    if !c.ours_only.is_empty() {
        println!("  ours-only:   {}", first_addrs(&c.ours_only, n));
    }
    if !c.ghidra_only.is_empty() {
        println!("  ghidra-only: {}", first_addrs(&c.ghidra_only, n));
    }
}

/// Ловушки: что Ghidra сделала с каждой `trap_*` (по имени из PDB).
pub(super) fn print_traps(export: &Export, truth: &Truth, bits: u32) {
    let traps: Vec<&PdbFunction> =
        truth.all.iter().filter(|f| f.name.trim_start_matches('_').starts_with("trap_")).collect();
    if traps.is_empty() {
        return;
    }
    println!("traps (Ghidra):");
    for t in traps {
        let name = t.name.trim_start_matches('_');
        let f = t.addr;
        let Some(g) = export.function_at(f) else {
            println!("  {name:<16} {f:#x}: NOT a function in Ghidra");
            continue;
        };
        let covered = g.covered_of(f, u64::from(t.len));
        let d = export.decompiled_at(f);
        let verdict = match d {
            Some(d) if d.ok => format!("C {} lines, {} goto", d.lines, d.goto_count),
            Some(d) => format!("decompile FAILED: {}", d.error.as_deref().unwrap_or("?")),
            None => "not decompiled".into(),
        };
        println!(
            "  {name:<16} {f:#x}: {} `{}` body {} bytes, {covered}/{} of the PDB body ({} range{}), {verdict}",
            g.name,
            g.signature,
            g.len,
            t.len,
            g.ranges.len(),
            if g.ranges.len() == 1 { "" } else { "s" }
        );
        // Где именно продолжение, которое B0 обрезает (числа — из листингов,
        // как в `corpus_gate.rs`).
        let probe = |what: &str, addr: u64| {
            let inside = g.covers(addr);
            let own = export.function_at(addr).map(|o| o.name.clone());
            let other = export
                .functions
                .iter()
                .find(|o| o.addr != f && o.covers(addr))
                .map(|o| o.name.clone());
            let where_ = if inside {
                "inside the trap's body".to_string()
            } else if let Some(own) = own {
                format!("a separate function {own}")
            } else if let Some(other) = other {
                format!("inside {other}")
            } else {
                "in no function".to_string()
            };
            println!("      {what} {addr:#x}: {where_}");
        };
        match (name, bits) {
            ("trap_pushret", 64) => probe("push/ret tail", f + 0x9),
            ("trap_pushret", _) => probe("push/ret tail", f + 0xA),
            ("trap_callpop", 64) => probe("call/pop continuation", f + 0xD),
            ("trap_callpop", _) => probe("call/pop continuation", f + 0x11),
            _ => {}
        }
        if let Some(c) = d.filter(|d| d.ok).and_then(|d| d.c.as_deref()) {
            let has_switch = c.contains("switch");
            let warnings = c.lines().filter(|l| l.contains("WARNING")).count();
            println!("      switch: {has_switch}, decompiler warnings: {warnings}");
            if matches!(
                name,
                "trap_pushret" | "trap_callpop" | "trap_overlap" | "trap_junk" | "trap_seh"
            ) {
                for line in c.lines() {
                    println!("      | {line}");
                }
            }
        }
    }
}
