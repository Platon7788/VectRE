//! Правда, против которой судятся и VectRE, и IDA (IDA — свидетель, не
//! эталон): начала и тела функций из PDB и `.pdata`, и доказательства по
//! байтам — релокация на слоте или в инструкции, строка в байтах.
//!
//! Уровни правды о функциях:
//! - **полная** — PDB с процедурами (корпус): всё, чего нет в PDB, — ложная
//!   функция;
//! - **частичная** — публичные символы и `.pdata` (System32 с PDB Microsoft):
//!   есть в правде — истинная; начало строго внутри известного тела
//!   (процедура с длиной, запись `.pdata`), не кусок — ложная; прочее —
//!   «не проверено»;
//! - **нет** (дамп без символов): всё — «не проверено», доказательства по
//!   байтам и потоку — в `functions.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::Context;
use serde::Serialize;
use vect_symbols::{pdb_functions, pdb_public_functions};

pub use super::proof::Verdict;

/// Уровень правды о функциях.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Full,
    Partial,
    None,
}

/// Правда о функциях образа.
pub struct FuncTruth {
    pub level: Level,
    /// Откуда правда (для отчёта).
    pub source: String,
    /// Начала функций.
    pub starts: BTreeSet<u64>,
    /// Известные тела `[start, end)` по возрастанию (процедуры PDB с
    /// длиной, первичные записи `.pdata`).
    pub extents: Vec<(u64, u64)>,
    /// Начала кусков, которые не функции (фрагменты `.pdata` с
    /// `UNW_FLAG_CHAININFO`): начало там — не ложь, а другой взгляд на тело.
    pub chunks: BTreeSet<u64>,
    /// Имена функций из PDB по началу (процедура — без декорации, публичный
    /// символ — как в PDB): правда об именах в операндах.
    pub names: BTreeMap<u64, Vec<String>>,
}

impl FuncTruth {
    /// Правда из PDB (если есть) и `.pdata` образа.
    pub fn read(
        pdb: Option<&Path>,
        image: &vect_image::Image,
        corpus: bool,
    ) -> anyhow::Result<FuncTruth> {
        let base = image.base();
        let mut starts = BTreeSet::new();
        let mut extents = Vec::new();
        let mut chunks = BTreeSet::new();
        let mut names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        let mut source = Vec::new();
        let mut level = Level::None;
        for b in image.function_bounds_slice() {
            if b.parent.is_none() {
                starts.insert(b.start);
                extents.push((b.start, b.end));
            } else {
                chunks.insert(b.start);
            }
        }
        if !extents.is_empty() {
            source.push(format!(".pdata {} entries", extents.len()));
            level = Level::Partial;
        }
        if let Some(p) = pdb {
            let bytes = fs::read(p).with_context(|| p.display().to_string())?;
            let procs = pdb_functions(&bytes, base)?;
            let publics = pdb_public_functions(&bytes, base)?;
            source.push(format!(
                "{}: {} procedures, {} public functions",
                p.file_name().and_then(|n| n.to_str()).unwrap_or("pdb"),
                procs.len(),
                publics.len()
            ));
            for f in &procs {
                starts.insert(f.addr);
                if f.len > 0 {
                    extents.push((f.addr, f.addr + u64::from(f.len)));
                }
            }
            starts.extend(publics.iter().map(|f| f.addr));
            // Заглушка импорта — публичный символ без процедуры (линкер её
            // не описывает длиной), но тело её известно по байтам: одна
            // `jmp [ячейка IAT]` (6 байт). Без этого «код или нет» судил
            // бы код заглушки ложью, хотя её начало правда знает.
            let iat: BTreeSet<u64> = image.imports_slice().iter().map(|i| i.iat_addr).collect();
            for f in &publics {
                if let Some(end) = import_thunk_end(image, &iat, f.addr) {
                    extents.push((f.addr, end));
                }
            }
            for f in procs.iter().chain(&publics) {
                let v = names.entry(f.addr).or_default();
                if !v.contains(&f.name) {
                    v.push(f.name.clone());
                }
            }
            level = if corpus && !procs.is_empty() { Level::Full } else { Level::Partial };
        }
        extents.sort_unstable();
        extents.dedup();
        if source.is_empty() {
            source.push("none".into());
        }
        Ok(FuncTruth { level, source: source.join("; "), starts, extents, chunks, names })
    }

    /// Известное тело, строго внутри которого лежит `addr`.
    pub fn inside(&self, addr: u64) -> Option<(u64, u64)> {
        let i = self.extents.partition_point(|&(s, _)| s < addr);
        self.extents[..i].iter().rev().take(64).find(|&&(s, e)| s < addr && addr < e).copied()
    }

    /// Покрыт ли `addr` известным телом (включая его начало).
    pub fn covers(&self, addr: u64) -> bool {
        let i = self.extents.partition_point(|&(s, _)| s <= addr);
        self.extents[..i].iter().rev().take(64).any(|&(s, e)| s <= addr && addr < e)
    }

    /// Вердикт «здесь начинается функция».
    pub fn start(&self, addr: u64) -> Verdict {
        if self.starts.contains(&addr) {
            return Verdict::True;
        }
        match self.level {
            Level::Full => Verdict::False,
            _ if self.chunks.contains(&addr) => Verdict::Unknown,
            _ if self.inside(addr).is_some() => Verdict::False,
            _ => Verdict::Unknown,
        }
    }

    /// Истинный конец тела функции с началом `start`, если известен.
    pub fn end_of(&self, start: u64) -> Option<u64> {
        let i = self.extents.partition_point(|&(s, _)| s < start);
        self.extents.get(i).filter(|&&(s, _)| s == start).map(|&(_, e)| e)
    }
}

/// Конец заглушки импорта с началом `addr`: `FF 25 disp32` — `jmp [slot]`,
/// у x86 `disp32` — адрес ячейки, у x64 — смещение от конца инструкции; и
/// ячейка — в IAT образа (`iat`). Иначе `None`.
fn import_thunk_end(image: &vect_image::Image, iat: &BTreeSet<u64>, addr: u64) -> Option<u64> {
    let b = image.bytes_at(addr, 6)?;
    if b[..2] != [0xFF, 0x25] {
        return None;
    }
    let disp = i32::from_le_bytes(b[2..6].try_into().ok()?);
    let end = addr + 6;
    let slot = if image.bits() == 64 {
        end.wrapping_add_signed(i64::from(disp))
    } else {
        u64::from(disp as u32)
    };
    iat.contains(&slot).then_some(end)
}
