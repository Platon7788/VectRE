//! Метрики: `goto` на 1000 строк C (Ghidra и наш), recall и сравнение множеств.

use std::collections::BTreeSet;

/// Сводка по `goto` в декомпиляте Ghidra.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GotoRate {
    /// Сколько функций декомпилятор пробовал.
    pub functions: usize,
    /// Сколько закончил.
    pub ok: usize,
    /// Сколько из законченных содержат хотя бы один `goto`.
    pub with_goto: usize,
    pub gotos: u64,
    pub lines: u64,
}

impl GotoRate {
    /// `goto` на 1000 строк; `None`, если строк нет.
    pub fn per_1000(&self) -> Option<f64> {
        (self.lines > 0).then(|| self.gotos as f64 * 1000.0 / self.lines as f64)
    }
}

/// Число `\bgoto\b` в C; строки-комментарии (`/*`, `*`, `//`) пропускаются,
/// как у Ghidra `ExportFunctions.countGotos`.
pub(super) fn count_gotos(c: &str) -> u32 {
    let mut n = 0u32;
    for line in c.lines() {
        let t = line.trim_start();
        if t.starts_with("/*") || t.starts_with('*') || t.starts_with("//") {
            continue;
        }
        n += count_word(line, "goto");
    }
    n
}

/// Строки как у Ghidra: пусто → 0, иначе 1 + число `'\n'`.
pub(super) fn count_lines(c: &str) -> u32 {
    if c.is_empty() { 0 } else { 1 + c.bytes().filter(|&b| b == b'\n').count() as u32 }
}

fn count_word(s: &str, word: &str) -> u32 {
    let bytes = s.as_bytes();
    let w = word.as_bytes();
    let mut n = 0u32;
    let mut i = 0;
    while i + w.len() <= bytes.len() {
        if &bytes[i..i + w.len()] == w {
            let before = i == 0 || !is_word_byte(bytes[i - 1]);
            let after = i + w.len() == bytes.len() || !is_word_byte(bytes[i + w.len()]);
            if before && after {
                n += 1;
            }
            i += w.len();
        } else {
            i += 1;
        }
    }
    n
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Наш `goto`/1000: `decompile`/`emit_c` по адресам столбца Ghidra (первые N).
/// lua на основном стеке Windows (1 МиБ) переполняет `structure_from`;
/// тот же 64 МиБ, что у `structure_gate`.
pub(super) fn ours_goto_rate(
    db: &vect_db::Database,
    img: vect_db::ImageInput,
    addrs: &[u64],
) -> GotoRate {
    let db = db.clone();
    let addrs = addrs.to_vec();
    std::thread::Builder::new()
        .name("ours-goto".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || ours_goto_rate_inner(&db, img, &addrs))
        .expect("spawn ours-goto")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

fn ours_goto_rate_inner(
    db: &vect_db::Database,
    img: vect_db::ImageInput,
    addrs: &[u64],
) -> GotoRate {
    use vect_db::queries::Function;
    let mut r = GotoRate::default();
    for &addr in addrs {
        r.functions += 1;
        let d = vect_db::decompile(db, img, Function::new(db, addr));
        if d.value.text.is_empty() {
            continue;
        }
        r.ok += 1;
        let gotos = u64::from(count_gotos(&d.value.text));
        r.gotos += gotos;
        r.lines += u64::from(count_lines(&d.value.text));
        if gotos > 0 {
            r.with_goto += 1;
        }
    }
    r
}

pub(super) fn print_goto_rate(who: &str, rate: &GotoRate) {
    match rate.per_1000() {
        Some(per) => println!(
            "{who} goto: {} in {} lines = {per:.2} per 1000 lines; {} of {} functions carry a goto; {} failed to decompile",
            rate.gotos,
            rate.lines,
            rate.with_goto,
            rate.ok,
            rate.functions - rate.ok
        ),
        None => println!("{who} goto: nothing decompiled"),
    }
}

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
