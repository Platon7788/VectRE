//! Экспорт Ghidra (JSON `ExportFunctions.java`) и правда из PDB.

use anyhow::Context;
use serde::Deserialize;
use std::collections::BTreeSet;

use super::metrics::GotoRate;

// ── экспорт Ghidra ─────────────────────────────────────────────────────────

/// То, что пишет `ExportFunctions.java`.
#[derive(Debug, Deserialize)]
pub struct Export {
    pub program: String,
    pub base: u64,
    #[serde(default)]
    pub language: String,
    pub functions: Vec<GhidraFunction>,
    #[serde(default)]
    pub decompile_limit: u32,
    #[serde(default)]
    pub decompiled: Vec<Decompiled>,
    #[serde(default)]
    pub decompile_ms: u64,
}

/// Функция, как её видит Ghidra после автоанализа.
#[derive(Debug, Deserialize)]
pub struct GhidraFunction {
    pub addr: u64,
    /// Число адресов в теле (сумма диапазонов, не `end - start`).
    pub len: u64,
    pub name: String,
    #[serde(default)]
    pub thunk: bool,
    #[serde(default)]
    pub signature: String,
    /// Диапазоны тела `[start, end)`.
    #[serde(default)]
    pub ranges: Vec<(u64, u64)>,
}

impl GhidraFunction {
    /// Есть ли адрес в теле функции.
    pub fn covers(&self, addr: u64) -> bool {
        self.ranges.iter().any(|&(s, e)| s <= addr && addr < e)
    }

    /// Сколько байт из `[start, start + len)` покрыто телом.
    pub fn covered_of(&self, start: u64, len: u64) -> u64 {
        let end = start.saturating_add(len);
        self.ranges.iter().map(|&(s, e)| e.min(end).saturating_sub(s.max(start))).sum()
    }
}

/// Вердикт декомпилятора по одной функции.
#[derive(Debug, Deserialize)]
pub struct Decompiled {
    pub addr: u64,
    pub ok: bool,
    #[serde(default)]
    pub goto_count: u32,
    #[serde(default)]
    pub lines: u32,
    #[serde(default)]
    pub c: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Export {
    pub fn parse(json: &str) -> anyhow::Result<Export> {
        serde_json::from_str(json).context("Ghidra export JSON")
    }

    pub fn addrs(&self) -> BTreeSet<u64> {
        self.functions.iter().map(|f| f.addr).collect()
    }

    pub fn function_at(&self, addr: u64) -> Option<&GhidraFunction> {
        self.functions.iter().find(|f| f.addr == addr)
    }

    pub fn decompiled_at(&self, addr: u64) -> Option<&Decompiled> {
        self.decompiled.iter().find(|d| d.addr == addr)
    }

    /// `goto` на 1000 строк по всем декомпилированным функциям.
    pub fn goto_rate(&self) -> GotoRate {
        let mut r = GotoRate::default();
        for d in &self.decompiled {
            r.functions += 1;
            if d.ok {
                r.ok += 1;
                r.gotos += u64::from(d.goto_count);
                r.lines += u64::from(d.lines);
                if d.goto_count > 0 {
                    r.with_goto += 1;
                }
            }
        }
        r
    }
}
