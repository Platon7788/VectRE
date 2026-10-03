//! Отчёт сверки: разделы с классами расхождений, вердикты против правды,
//! примеры с обеими сторонами; печать таблицей и JSON (`--json`).

use std::collections::BTreeMap;

use serde::Serialize;

use super::truth::Verdict;

/// Пример расхождения: адрес и обе стороны.
#[derive(Debug, Clone, Serialize)]
pub struct Example {
    pub addr: u64,
    pub ida: String,
    pub ours: String,
    pub note: String,
}

/// Счёт вердиктов класса против правды.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct Verdicts {
    /// Правда на стороне IDA.
    pub ida_right: usize,
    /// Правда на стороне VectRE.
    pub ours_right: usize,
    /// Обе стороны правдоподобны (или правда говорит «обе»).
    pub both: usize,
    /// Правды нет.
    pub undecided: usize,
}

/// Чья правда в одном расхождении.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Ida,
    Ours,
    Both,
    Undecided,
}

impl Side {
    /// Расхождение «у IDA есть, у нас нет»: правда о факте IDA решает.
    pub fn of_ida_claim(v: Verdict) -> Side {
        match v {
            Verdict::True => Side::Ida,
            Verdict::False => Side::Ours,
            Verdict::Unknown => Side::Undecided,
        }
    }

    /// Расхождение «у нас есть, у IDA нет».
    pub fn of_our_claim(v: Verdict) -> Side {
        match v {
            Verdict::True => Side::Ours,
            Verdict::False => Side::Ida,
            Verdict::Unknown => Side::Undecided,
        }
    }
}

impl Verdicts {
    pub fn add(&mut self, s: Side) {
        match s {
            Side::Ida => self.ida_right += 1,
            Side::Ours => self.ours_right += 1,
            Side::Both => self.both += 1,
            Side::Undecided => self.undecided += 1,
        }
    }
}

/// Класс расхождений: имя, счёт, вердикты, примеры.
#[derive(Debug, Clone, Serialize)]
pub struct Class {
    pub name: String,
    pub count: usize,
    pub verdicts: Verdicts,
    pub examples: Vec<Example>,
}

/// Классы одного раздела в порядке появления; примеров — не больше `cap`.
#[derive(Debug, Clone)]
pub struct Classes {
    cap: usize,
    order: Vec<String>,
    by_name: BTreeMap<String, Class>,
}

impl Classes {
    pub fn new(cap: usize) -> Self {
        Self { cap, order: Vec::new(), by_name: BTreeMap::new() }
    }

    pub fn add(&mut self, name: &str, side: Side, ex: impl FnOnce() -> Example) {
        let c = self.by_name.entry(name.to_owned()).or_insert_with(|| {
            self.order.push(name.to_owned());
            Class {
                name: name.to_owned(),
                count: 0,
                verdicts: Verdicts::default(),
                examples: Vec::new(),
            }
        });
        c.count += 1;
        c.verdicts.add(side);
        if c.examples.len() < self.cap {
            c.examples.push(ex());
        }
    }

    /// Классы по убыванию счёта (равные — в порядке появления).
    pub fn into_sorted(self) -> Vec<Class> {
        let mut by_name = self.by_name;
        let mut v: Vec<Class> = self.order.iter().filter_map(|n| by_name.remove(n)).collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.count));
        v
    }
}

/// Раздел отчёта.
#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub title: String,
    /// Строки сводки (`ключ`, `значение`) в порядке печати.
    pub summary: Vec<(String, String)>,
    pub classes: Vec<Class>,
}

impl Section {
    pub fn new(title: &str) -> Self {
        Self { title: title.to_owned(), summary: Vec::new(), classes: Vec::new() }
    }

    pub fn line(&mut self, key: &str, value: impl Into<String>) {
        self.summary.push((key.to_owned(), value.into()));
    }
}

/// Весь отчёт: что сравнивали, правда, разделы и плоские метрики (ворота
/// берут из них свои ключи).
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub input: String,
    pub ida: String,
    pub base: u64,
    pub bits: u32,
    pub truth: String,
    pub sections: Vec<Section>,
    pub metrics: BTreeMap<String, f64>,
}

/// Доля с защитой от нуля (`None`, если знаменатель пуст).
pub fn share(num: usize, den: usize) -> Option<f64> {
    (den > 0).then(|| num as f64 / den as f64)
}

/// `0.9731` или `—`.
pub fn fmt_share(v: Option<f64>) -> String {
    v.map_or_else(|| "—".into(), |x| format!("{x:.4}"))
}

impl Report {
    pub fn metric(&mut self, key: &str, v: Option<f64>) {
        if let Some(v) = v {
            self.metrics.insert(key.to_owned(), v);
        }
    }

    pub fn print(&self) {
        println!(
            "compare-ida: {} (base {:#x}, {}-bit), IDA {}; truth: {}",
            self.input, self.base, self.bits, self.ida, self.truth
        );
        for s in &self.sections {
            println!();
            println!("== {} ==", s.title);
            for (k, v) in &s.summary {
                println!("  {k:<34} {v}");
            }
            if s.classes.is_empty() {
                continue;
            }
            println!(
                "  {:<46} {:>8}  {:>9} {:>10} {:>6} {:>10}",
                "class", "count", "IDA right", "ours right", "both", "undecided"
            );
            for c in &s.classes {
                let v = c.verdicts;
                println!(
                    "  {:<46} {:>8}  {:>9} {:>10} {:>6} {:>10}",
                    c.name, c.count, v.ida_right, v.ours_right, v.both, v.undecided
                );
                for e in &c.examples {
                    println!(
                        "      {:#x}  IDA: {}  |  VectRE: {}  {}",
                        e.addr, e.ida, e.ours, e.note
                    );
                }
            }
        }
    }
}
