//! MEM-1b: правдоподобие областей кода (дизайн 2026-10-05 §2.7e, C8) —
//! обфусцированная или протекторная область (L2Reborn `.smrt0/.smrt2`,
//! VMP `.aaz*`) исключается из межпроцедурного анализа **с
//! доказательством**, и пользователь может переопределить решение.
//!
//! Область — исполняемая секция образа (у дампа — регион модуля). Признаки
//! — по найденным функциям области и их CFG (L1):
//! - **перекрытие** `Σ байт блоков / |∪ блоков|`: блоки разных функций и
//!   одной функции, лежащие друг на друге, — у L2Reborn `.smrt0` 288×, но
//!   и у компиляторного кода до 2,7× (общие хвосты функций, крошечные
//!   секции-переходники) — доказательство, не решение;
//! - **входы в середину инструкции**: начала блоков CFG, которые линейный
//!   разбор покрытых байт видит внутри другой инструкции;
//! - **редкие опкоды** на 1000 инструкций линейного разбора: привилегированные,
//!   недопустимые и те, что компилятор не выпускает (`Insn::odd` —
//!   `in/out/cli/hlt/into/bound/arpl/les/lds/aaa…`);
//! - **веер**: медиана прямых вызовов на функцию области (у протекторов
//!   L2 — 1–4, как у System32: не различает, только доказательство);
//! - сигналы, не решения: нестандартное имя секции, вход образа в ней.
//!
//! Решение `Implausible` — входов в середину инструкции не меньше
//! [`MID_MIN`] начал блоков **и** редких опкодов не меньше [`RARE_MIN`] на
//! 1000, если в области не меньше [`MIN_FUNCTIONS`] функций. Пороги — по
//! калибровке (`cargo xtask measure plausibility`, 2026-10-06): корпус и
//! System32 (571 область, каждая 10-я DLL) — входов внутрь ≤ 0,1 %, редких ≤ 2,5
//! на 1000 (`mf.dll`); протекторы (L2Reborn `.smrt0/.smrt2`, AdenLand VMP
//! `.aaz0/.aaz2`) — 1,7–3,8 % и 10–25 на 1000; `.text` обоих L2 — нет. Запас —
//! впятеро и вдвое у отрицательных, втрое и вдвое у положительных.
//! Безопасность на классификаторе не держится — её держат бюджеты MEM-1a.
//!
//! Последствие исключения ([`excluded_region`]): `signature` функции в
//! исключённой области — её локальная сигнатура, вызов в исключённую
//! область — «неизвестно», вызывающие оттуда — не свидетели; каждое —
//! диагностика `ExcludedRegion` с доказательством. Discovery не меняется
//! (вопрос DISC). Переопределение — вход базы [`ImageInput::region_policy`]
//! (`auto | include | exclude` по началу области; UI хранит его в проекте).

use std::fmt;
use std::sync::Arc;

use vect_disasm::Flow;

use crate::calls_query::direct_calls;
use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource};

/// Порог доли начал блоков внутри инструкций линейного разбора.
pub const MID_MIN: f64 = 0.005;
/// Порог редких опкодов на 1000 инструкций.
pub const RARE_MIN: f64 = 5.0;
/// Меньше функций — признаки не статистика: область не исключается.
pub const MIN_FUNCTIONS: u32 = 16;
/// Область длиннее — не мерится (битовые карты по байтам области).
pub const MEASURE_MAX: u64 = 512 << 20;

/// Решение пользователя об области — вход базы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RegionPolicy {
    /// Как решит классификатор.
    #[default]
    Auto,
    /// Анализировать межпроцедурно, что бы ни решил классификатор.
    Include,
    /// Исключить, что бы ни решил классификатор.
    Exclude,
}

impl RegionPolicy {
    /// Слово в проекте и в UI.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Include => "include",
            Self::Exclude => "exclude",
        }
    }

    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "auto" => Some(Self::Auto),
            "include" => Some(Self::Include),
            "exclude" => Some(Self::Exclude),
            _ => None,
        }
    }
}

/// Признаки области.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegionEvidence {
    pub functions: u32,
    /// Σ длин блоков CFG функций области.
    pub code_bytes: u64,
    /// |∪ блоков| — байт, покрытых хоть одним блоком.
    pub covered_bytes: u64,
    /// Инструкций линейного разбора покрытых байт.
    pub insns: u64,
    /// Из них редких (`odd`) и недопустимых.
    pub rare: u64,
    /// Начал блоков CFG.
    pub block_starts: u64,
    /// Из них — внутри инструкции линейного разбора.
    pub mid_entries: u64,
    /// Медиана прямых вызовов на функцию.
    pub median_fan: u32,
    /// Вход образа в области.
    pub has_entry: bool,
    /// Имя секции из обычных компиляторных (`.text`, `CODE`, `.init` …).
    pub standard_name: bool,
    /// Область не мерилась: длиннее `MEASURE_MAX`.
    pub too_large: bool,
}

impl RegionEvidence {
    /// Перекрытие блоков.
    #[must_use]
    pub fn overlap(&self) -> f64 {
        if self.covered_bytes == 0 {
            1.0
        } else {
            self.code_bytes as f64 / self.covered_bytes as f64
        }
    }

    /// Редких опкодов на 1000 инструкций.
    #[must_use]
    pub fn rare_per_1000(&self) -> f64 {
        if self.insns == 0 { 0.0 } else { self.rare as f64 * 1000.0 / self.insns as f64 }
    }

    /// Доля начал блоков внутри чужих инструкций.
    #[must_use]
    pub fn mid_share(&self) -> f64 {
        if self.block_starts == 0 {
            0.0
        } else {
            self.mid_entries as f64 / self.block_starts as f64
        }
    }

    /// Решение классификатора.
    #[must_use]
    pub fn implausible(&self) -> bool {
        !self.too_large
            && self.functions >= MIN_FUNCTIONS
            && self.mid_share() >= MID_MIN
            && self.rare_per_1000() >= RARE_MIN
    }
}

impl fmt::Display for RegionEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "overlap {:.1}× ({} of {} bytes), {:.2}% block starts inside instructions, \
             {:.1} rare opcodes per 1000, median {} calls per function, {} functions",
            self.overlap(),
            self.code_bytes,
            self.covered_bytes,
            self.mid_share() * 100.0,
            self.rare_per_1000(),
            self.median_fan,
            self.functions
        )?;
        if self.has_entry {
            f.write_str(", image entry inside")?;
        }
        if !self.standard_name {
            f.write_str(", unusual section name")?;
        }
        Ok(())
    }
}

/// Область и решение о ней.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionVerdict {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub evidence: RegionEvidence,
    /// Решение классификатора.
    pub auto_excluded: bool,
    pub policy: RegionPolicy,
    /// Итог: исключена из межпроцедурного анализа.
    pub excluded: bool,
}

impl RegionVerdict {
    /// Строка доказательства для диагностики и листинга.
    #[must_use]
    pub fn proof(&self) -> String {
        let why = match (self.policy, self.auto_excluded) {
            (RegionPolicy::Exclude, _) => "excluded by the user",
            (RegionPolicy::Include, true) => "included by the user despite",
            (RegionPolicy::Include, false) => "included by the user",
            (RegionPolicy::Auto, true) => "excluded automatically",
            (RegionPolicy::Auto, false) => "plausible",
        };
        format!(
            "region {} [{:#x}, {:#x}) {why}: {}",
            self.name, self.start, self.end, self.evidence
        )
    }
}

/// Обычные имена секций кода компиляторов и компоновщиков.
fn standard_name(name: &str) -> bool {
    const NAMES: [&str; 9] =
        [".text", "CODE", ".code", ".init", ".fini", "INIT", "PAGE", ".textbss", "_RDATA"];
    let n = name.trim_end_matches('\0');
    NAMES.iter().any(|s| n.eq_ignore_ascii_case(s) || n.starts_with(".text$"))
        || n.starts_with("PAGE")
}

/// Области образа и решения о них — по возрастанию начала; **L1**, одна на
/// образ: читает CFG и прямые вызовы всех функций (их мемо). Решение
/// пользователя — вход [`ImageInput::region_policy`].
#[salsa::tracked(returns(ref))]
pub fn region_plausibility(db: &dyn Db, img: ImageInput) -> Arc<[RegionVerdict]> {
    let _prof = prof_core::profile_scope!("db::region_plausibility", category = "db");
    let image = img.parsed(db);
    let found = functions(db, img);
    let policy = img.region_policy(db);
    let entry = image.entry_point();
    let mut regions: Vec<_> =
        image.sections().iter().filter(|s| s.executable && s.end > s.start).collect();
    regions.sort_by_key(|s| s.start);
    let mut out = Vec::with_capacity(regions.len());
    for s in regions {
        let lo = found.partition_point(|&a| a < s.start);
        let hi = found.partition_point(|&a| a < s.end);
        let funcs = &found[lo..hi];
        let mut ev = if s.end - s.start > MEASURE_MAX {
            RegionEvidence { too_large: true, ..RegionEvidence::default() }
        } else {
            measure(db, img, s.start, s.end, funcs)
        };
        ev.functions = u32::try_from(funcs.len()).unwrap_or(u32::MAX);
        ev.has_entry = entry.is_some_and(|e| s.contains(e));
        ev.standard_name = standard_name(&s.name);
        let pol = policy.iter().find(|(a, _)| *a == s.start).map_or(RegionPolicy::Auto, |p| p.1);
        let auto_excluded = ev.implausible();
        let excluded = match pol {
            RegionPolicy::Auto => auto_excluded,
            RegionPolicy::Include => false,
            RegionPolicy::Exclude => true,
        };
        out.push(RegionVerdict {
            name: s.name.trim_end_matches('\0').to_owned(),
            start: s.start,
            end: s.end,
            evidence: ev,
            auto_excluded,
            policy: pol,
            excluded,
        });
    }
    out.into()
}

/// Признаки области `[start, end)` по функциям `funcs` (их начала в ней).
fn measure(db: &dyn Db, img: ImageInput, start: u64, end: u64, funcs: &[u64]) -> RegionEvidence {
    let len = usize::try_from(end - start).unwrap_or(0);
    let mut covered = vec![0u64; len.div_ceil(64)];
    let mut starts = vec![0u64; len.div_ceil(64)];
    let set = |bits: &mut [u64], i: usize| bits[i / 64] |= 1 << (i % 64);
    let get = |bits: &[u64], i: usize| bits[i / 64] >> (i % 64) & 1 == 1;
    let mut ev = RegionEvidence::default();
    let mut fans: Vec<u32> = Vec::with_capacity(funcs.len());
    // Отмена (закрытие вкладки, выход, сторож памяти): мемо CFG проб не
    // опрашивает — опрос здесь, на функцию и раз в 4096 инструкций.
    for &f in funcs {
        crate::cancel::poll(db);
        let func = Function::new(db, f);
        fans.push(u32::try_from(direct_calls(db, img, func).len()).unwrap_or(u32::MAX));
        for (_, b) in cfg(db, img, func).blocks() {
            ev.code_bytes += b.end.saturating_sub(b.start);
            let (bs, be) = (b.start.max(start), b.end.min(end));
            if bs >= be {
                continue;
            }
            let (bs, be) = ((bs - start) as usize, (be - start) as usize);
            set(&mut starts, bs);
            for i in bs..be {
                set(&mut covered, i);
            }
        }
    }
    fans.sort_unstable();
    ev.median_fan = fans.get(fans.len() / 2).copied().unwrap_or(0);
    ev.covered_bytes = covered.iter().map(|w| u64::from(w.count_ones())).sum();
    ev.block_starts = starts.iter().map(|w| u64::from(w.count_ones())).sum();
    // Линейный разбор каждой покрытой полосы от её начала.
    let dis = disassembler(img.parsed(db).bits());
    let code = PageSource::new(db, img);
    let mut i = 0usize;
    while i < len {
        if !get(&covered, i) {
            i += 1;
            continue;
        }
        let at = start + i as u64;
        let want = dis.max_insn_len().min(len - i);
        let Some(bytes) =
            (1..=want).rev().find_map(|n| vect_analysis::CodeSource::bytes_at(&code, at, n))
        else {
            i += 1;
            continue;
        };
        let d = dis.decode_insn(&bytes, at);
        ev.insns += 1;
        if ev.insns.is_multiple_of(4096) {
            crate::cancel::poll(db);
        }
        if d.odd || d.flow == Flow::Invalid {
            ev.rare += 1;
        }
        let step = usize::from(d.len).max(1);
        for j in i + 1..(i + step).min(len) {
            if get(&starts, j) {
                ev.mid_entries += 1;
            }
        }
        i += step;
    }
    ev
}

/// Сколько найденных функций образа лежит в исключённых областях (строка
/// переписи `vectre census` и `census` MCP, MEM-1b / MCP-2).
pub fn excluded_function_count(db: &dyn Db, img: ImageInput) -> usize {
    let found = functions(db, img);
    found.iter().filter(|&&f| excluded_region(db, img, f).is_some()).count()
}

/// Исключённая область, в которой лежит `addr`, если есть.
pub fn excluded_region(db: &dyn Db, img: ImageInput, addr: u64) -> Option<&RegionVerdict> {
    let all = region_plausibility(db, img);
    let i = all.partition_point(|r| r.start <= addr).checked_sub(1)?;
    let r = &all[i];
    (addr < r.end && r.excluded).then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_wants_entries_inside_instructions_and_rare_opcodes_together() {
        let normal = RegionEvidence {
            functions: 500,
            code_bytes: 220_000,
            covered_bytes: 100_000,
            insns: 30_000,
            rare: 70,
            block_starts: 9_000,
            mid_entries: 0,
            median_fan: 2,
            ..RegionEvidence::default()
        };
        assert!(!normal.implausible(), "shared tails overlap, 2.3 rare per 1000: {normal}");
        let protector = RegionEvidence { rare: 600, mid_entries: 300, ..normal };
        assert!(protector.implausible(), "{protector}");
        let rare_only = RegionEvidence { rare: 600, ..normal };
        assert!(!rare_only.implausible(), "rare opcodes alone are a signal, not a decision");
        let mid_only = RegionEvidence { mid_entries: 300, ..normal };
        assert!(!mid_only.implausible(), "entries inside instructions alone — the same");
        let tiny = RegionEvidence { functions: 3, ..protector };
        assert!(!tiny.implausible(), "three functions are not statistics");
        assert!(protector.to_string().starts_with("overlap 2.2×"), "{protector}");
        assert!(protector.to_string().contains("3.33% block starts"), "{protector}");
    }

    #[test]
    fn policy_keys_round_trip() {
        for p in [RegionPolicy::Auto, RegionPolicy::Include, RegionPolicy::Exclude] {
            assert_eq!(RegionPolicy::from_key(p.key()), Some(p));
        }
        assert_eq!(RegionPolicy::from_key("bogus"), None);
        assert!(standard_name(".text") && standard_name(".text$mn") && standard_name("PAGELK"));
        assert!(!standard_name(".smrt0") && !standard_name(".aaz1"));
    }
}
