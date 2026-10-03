//! Сравнение множеств функций: recall против правды и «у обоих / только у …».

use std::collections::BTreeSet;

// ── сравнение множеств ─────────────────────────────────────────────────────

/// Recall множества `found` против правды.
#[derive(Debug, PartialEq, Eq)]
pub struct Recall {
    pub hit: usize,
    pub total: usize,
    pub misses: Vec<u64>,
}

impl Recall {
    pub fn of(truth: &BTreeSet<u64>, found: &BTreeSet<u64>) -> Self {
        let misses: Vec<u64> = truth.difference(found).copied().collect();
        Self { hit: truth.len() - misses.len(), total: truth.len(), misses }
    }

    pub fn share(&self) -> f64 {
        if self.total == 0 { 1.0 } else { self.hit as f64 / self.total as f64 }
    }
}

/// Наши функции против функций Ghidra (и против правды, если она есть).
#[derive(Debug, PartialEq, Eq)]
pub struct Comparison {
    pub ours: usize,
    pub ghidra: usize,
    pub both: usize,
    pub ours_only: Vec<u64>,
    pub ghidra_only: Vec<u64>,
    pub recall_ours: Option<Recall>,
    pub recall_ghidra: Option<Recall>,
}

impl Comparison {
    pub fn of(ours: &BTreeSet<u64>, ghidra: &BTreeSet<u64>, truth: Option<&BTreeSet<u64>>) -> Self {
        Self {
            ours: ours.len(),
            ghidra: ghidra.len(),
            both: ours.intersection(ghidra).count(),
            ours_only: ours.difference(ghidra).copied().collect(),
            ghidra_only: ghidra.difference(ours).copied().collect(),
            recall_ours: truth.map(|t| Recall::of(t, ours)),
            recall_ghidra: truth.map(|t| Recall::of(t, ghidra)),
        }
    }
}
