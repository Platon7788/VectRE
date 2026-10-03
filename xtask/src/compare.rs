//! Общее для `compare-ghidra` и `compare-ida`: правда из PDB, сравнение
//! множеств функций, печать списков адресов.

pub mod sets;
pub mod truth;

/// Сколько адресов печатать в списках: десять или все (`--all`).
pub fn shown(all: bool) -> usize {
    if all { usize::MAX } else { 10 }
}

pub fn first_addrs(v: &[u64], n: usize) -> String {
    let mut s: Vec<String> = v.iter().take(n).map(|a| format!("{a:#x}")).collect();
    if v.len() > n {
        s.push("…".into());
    }
    s.join(" ")
}
